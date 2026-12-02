package controller

import (
	"context"
	"crypto/rand"
	"encoding/gob"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	"golang.org/x/oauth2"
	"gorm.io/gorm"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/util/crypto"
	"github.com/mhsanaei/3x-ui/v3/internal/util/random"
	"github.com/mhsanaei/3x-ui/v3/internal/web/middleware"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service/panel"
	"github.com/mhsanaei/3x-ui/v3/internal/web/session"
)

const (
	oidcStateKey        = "OIDC_STATE"
	oidcPendingKey      = "OIDC_PENDING"
	oidcDiscoveryBudget = 10 * time.Second
	oidcLinkTTL         = 10 * time.Minute
	// Password is stored as a bcrypt digest, so OIDC-created users get an
	// unguessable one instead of an unusable placeholder string.
	oidcRandomPasswordLen = 32
)

// pendingOIDC carries the verified first-login claims between the callback and
// the account-link page; a struct keeps the session gob payload closed.
type pendingOIDC struct {
	Subject   string
	Suggested string
	Email     string
	IssuedAt  int64
}

func init() {
	gob.Register(pendingOIDC{})
}

// OAuthController serves the OIDC SSO login routes and their enable probe.
// Each request re-reads settings so changes apply without a panel restart.
type OAuthController struct {
	BaseController

	settingService service.SettingService
	userService    panel.UserService
}

// NewOAuthController creates a new OAuthController and initializes its routes.
func NewOAuthController(g *gin.RouterGroup) *OAuthController {
	a := &OAuthController{}
	a.initRouter(g)
	return a
}

func (a *OAuthController) initRouter(g *gin.RouterGroup) {
	g.GET("/oauth/login", a.oauthLogin)
	g.GET("/oauth/callback", a.oauthCallback)
	g.GET("/oauth/link", a.linkPage)
	g.POST("/oauth/link/info", middleware.CSRFMiddleware(getRemoteIp), a.linkInfo)
	g.POST("/oauth/link/bind", middleware.CSRFMiddleware(getRemoteIp), a.linkBind)
	g.POST("/oauth/link/register", middleware.CSRFMiddleware(getRemoteIp), a.linkRegister)
	g.POST("/getOidcEnable", middleware.CSRFMiddleware(getRemoteIp), a.getOidcEnable)
}

func (a *OAuthController) getOidcEnable(c *gin.Context) {
	jsonObj(c, a.isOidcConfigured(), nil)
}

func oidcEnv(key string) string {
	return strings.TrimSpace(os.Getenv(key))
}

// oidcSettings merges the DB settings with XUI_OIDC_* env overrides.
func (a *OAuthController) oidcSettings() (issuer, clientID, clientSecret, scopes, usernameClaim string, enabled bool) {
	issuer, _ = a.settingService.GetOidcIssuer()
	clientID, _ = a.settingService.GetOidcClientID()
	clientSecret, _ = a.settingService.GetOidcClientSecret()
	scopes, _ = a.settingService.GetOidcScopes()
	usernameClaim, _ = a.settingService.GetOidcUsernameClaim()
	enabled, _ = a.settingService.GetOidcEnable()

	if v := oidcEnv("XUI_OIDC_ISSUER"); v != "" {
		issuer = v
	}
	if v := oidcEnv("XUI_OIDC_CLIENT_ID"); v != "" {
		clientID = v
	}
	if v := oidcEnv("XUI_OIDC_CLIENT_SECRET"); v != "" {
		clientSecret = v
	}
	if v := oidcEnv("XUI_OIDC_SCOPES"); v != "" {
		scopes = v
	}
	if oidcEnv("XUI_OIDC_ENABLE") == "true" {
		enabled = true
	}
	return issuer, clientID, clientSecret, scopes, usernameClaim, enabled
}

func (a *OAuthController) isOidcConfigured() bool {
	issuer, clientID, clientSecret, _, _, enabled := a.oidcSettings()
	return enabled && issuer != "" && clientID != "" && clientSecret != ""
}

func (a *OAuthController) getOAuthConfig() (*oauth2.Config, *oidc.IDTokenVerifier, error) {
	issuer, clientID, clientSecret, scopesStr, _, _ := a.oidcSettings()
	if issuer == "" || clientID == "" || clientSecret == "" {
		return nil, nil, errors.New("OIDC issuer, client ID and secret must all be set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), oidcDiscoveryBudget)
	defer cancel()
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, nil, fmt.Errorf("OIDC provider discovery failed: %w", err)
	}

	scopes := []string{oidc.ScopeOpenID}
	for _, s := range strings.FieldsFunc(scopesStr, func(r rune) bool { return r == ',' || r == ' ' }) {
		if s != oidc.ScopeOpenID {
			scopes = append(scopes, s)
		}
	}

	endpoint := provider.Endpoint()
	oauthConfig := &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Endpoint:     endpoint,
		Scopes:       scopes,
	}
	// Casdoor drops HTTP/2-lowercased Authorization headers on that chain; send
	// credentials in the body (app must use token_endpoint_auth_method=post).
	oauthConfig.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	return oauthConfig, provider.Verifier(&oidc.Config{ClientID: clientID}), nil
}

func (a *OAuthController) oauthLogin(c *gin.Context) {
	basePath := c.GetString("base_path")
	if !a.isOidcConfigured() {
		a.redirectLoginError(c, basePath, "not_configured")
		return
	}

	oauthConfig, _, err := a.getOAuthConfig()
	if err != nil {
		logger.Warning("OIDC config error:", err)
		a.redirectLoginError(c, basePath, "config")
		return
	}

	state, err := generateOAuthState()
	if err != nil {
		logger.Warning("OIDC state generation error:", err)
		a.redirectLoginError(c, basePath, "state")
		return
	}
	s := sessions.Default(c)
	s.Set(oidcStateKey, state)
	if err := s.Save(); err != nil {
		logger.Warning("OIDC state save error:", err)
		a.redirectLoginError(c, basePath, "state")
		return
	}

	oauthConfig.RedirectURL = a.buildRedirectURI(c, basePath)
	c.Redirect(http.StatusTemporaryRedirect, oauthConfig.AuthCodeURL(state))
}

func (a *OAuthController) oauthCallback(c *gin.Context) {
	basePath := c.GetString("base_path")

	s := sessions.Default(c)
	expectedState, _ := s.Get(oidcStateKey).(string)
	s.Delete(oidcStateKey)
	if err := s.Save(); err != nil {
		logger.Warning("OIDC state cleanup error:", err)
	}

	stateParam := c.Query("state")
	if stateParam == "" || stateParam != expectedState {
		logger.Warning("OIDC state mismatch")
		a.redirectLoginError(c, basePath, "state_mismatch")
		return
	}
	if errMsg := c.Query("error"); errMsg != "" {
		logger.Warning("OIDC provider error:", errMsg)
		a.redirectLoginError(c, basePath, "provider")
		return
	}
	code := c.Query("code")
	if code == "" {
		a.redirectLoginError(c, basePath, "no_code")
		return
	}

	oauthConfig, verifier, err := a.getOAuthConfig()
	if err != nil {
		logger.Warning("OIDC config error:", err)
		a.redirectLoginError(c, basePath, "config")
		return
	}
	oauthConfig.RedirectURL = a.buildRedirectURI(c, basePath)

	ctx, cancel := context.WithTimeout(c.Request.Context(), oidcDiscoveryBudget)
	defer cancel()

	token, err := oauthConfig.Exchange(ctx, code)
	if err != nil {
		logger.Warning("OIDC token exchange error:", err)
		a.redirectLoginError(c, basePath, "token_exchange")
		return
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		a.redirectLoginError(c, basePath, "no_id_token")
		return
	}
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		logger.Warning("OIDC token verification error:", err)
		a.redirectLoginError(c, basePath, "invalid_token")
		return
	}
	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		logger.Warning("OIDC claims parse error:", err)
		a.redirectLoginError(c, basePath, "claims")
		return
	}
	subject, _ := claims["sub"].(string)
	if subject == "" {
		a.redirectLoginError(c, basePath, "no_subject")
		return
	}

	user := &model.User{}
	err = database.GetDB().Where("oidc_subject = ?", subject).First(user).Error
	if err == nil {
		a.loginAndFinish(c, user, "logged in via OIDC")
		return
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		logger.Warning("OIDC user lookup error:", err)
		a.redirectLoginError(c, basePath, "user")
		return
	}

	// Unknown subject: never guess a local account. Park the verified claims in
	// the session and let the user choose link-or-register on /oauth/link.
	s.Set(oidcPendingKey, pendingOIDC{
		Subject:   subject,
		Suggested: oidcSuggestedUsername(claims, subject, a.oidcUsernameClaim()),
		Email:     oidcClaimEmail(claims),
		IssuedAt:  time.Now().Unix(),
	})
	if err := s.Save(); err != nil {
		logger.Warning("OIDC pending save error:", err)
		a.redirectLoginError(c, basePath, "session")
		return
	}
	c.Redirect(http.StatusTemporaryRedirect, basePath+"oauth/link")
}

func (a *OAuthController) loginAndFinish(c *gin.Context, user *model.User, verb string) {
	if err := session.SetLoginUser(c, user); err != nil {
		logger.Warning("OIDC session error:", err)
		a.redirectLoginError(c, c.GetString("base_path"), "session")
		return
	}
	logger.Infof("%s: sub=%q, username=%q", verb, user.OidcSubject, user.Username)
	c.Redirect(http.StatusTemporaryRedirect, c.GetString("base_path")+"panel/")
}

func (a *OAuthController) redirectLoginError(c *gin.Context, basePath, code string) {
	c.Header("Cache-Control", "no-store")
	c.Redirect(http.StatusTemporaryRedirect, basePath+"?error=oidc_"+code)
}

func (a *OAuthController) linkPage(c *gin.Context) {
	if session.IsLogin(c) {
		c.Redirect(http.StatusTemporaryRedirect, c.GetString("base_path")+"panel/")
		return
	}
	if _, ok := a.pending(c); !ok {
		c.Redirect(http.StatusTemporaryRedirect, c.GetString("base_path"))
		return
	}
	serveDistPage(c, "link.html")
}

// pending returns the parked first-login claims unless they are absent or too old.
func (a *OAuthController) pending(c *gin.Context) (pendingOIDC, bool) {
	raw, ok := sessions.Default(c).Get(oidcPendingKey).(pendingOIDC)
	if !ok || raw.Subject == "" {
		return pendingOIDC{}, false
	}
	if time.Now().Unix()-raw.IssuedAt > int64(oidcLinkTTL.Seconds()) {
		return pendingOIDC{}, false
	}
	return raw, true
}

func (a *OAuthController) dropPending(c *gin.Context) {
	s := sessions.Default(c)
	s.Delete(oidcPendingKey)
	if err := s.Save(); err != nil {
		logger.Warning("OIDC pending cleanup error:", err)
	}
}

func (a *OAuthController) oidcUsernameClaim() string {
	claim, _ := a.settingService.GetOidcUsernameClaim()
	if claim == "" {
		claim = "name"
	}
	return claim
}

type oidcLinkInfo struct {
	SuggestedUsername string `json:"suggestedUsername" example:"jane"`
	Email             string `json:"email" example:"jane@example.com"`
	TwoFactorEnable   bool   `json:"twoFactorEnable"`
}

func (a *OAuthController) linkInfo(c *gin.Context) {
	p, ok := a.pending(c)
	if !ok {
		pureJsonMsg(c, http.StatusOK, false, I18nWeb(c, "pages.login.toasts.oidcLinkExpired"))
		return
	}
	tfa, _ := a.settingService.GetTwoFactorEnable()
	jsonObj(c, oidcLinkInfo{SuggestedUsername: p.Suggested, Email: p.Email, TwoFactorEnable: tfa}, nil)
}

type oidcBindForm struct {
	Username      string `json:"username" form:"username"`
	Password      string `json:"password" form:"password"`
	TwoFactorCode string `json:"twoFactorCode" form:"twoFactorCode"`
}

// linkBind attaches the parked subject to an existing password-verified account.
func (a *OAuthController) linkBind(c *gin.Context) {
	p, ok := a.pending(c)
	if !ok {
		pureJsonMsg(c, http.StatusOK, false, I18nWeb(c, "pages.login.toasts.oidcLinkExpired"))
		return
	}
	var form oidcBindForm
	if err := c.ShouldBind(&form); err != nil || form.Username == "" || form.Password == "" {
		pureJsonMsg(c, http.StatusOK, false, I18nWeb(c, "pages.login.toasts.invalidFormData"))
		return
	}
	user, _ := a.userService.CheckUser(form.Username, form.Password, form.TwoFactorCode)
	if user == nil {
		pureJsonMsg(c, http.StatusOK, false, I18nWeb(c, "pages.login.toasts.wrongUsernameOrPassword"))
		return
	}
	if user.OidcSubject != "" {
		pureJsonMsg(c, http.StatusOK, false, I18nWeb(c, "pages.link.toasts.alreadyBound"))
		return
	}
	if err := database.GetDB().Model(user).Update("oidc_subject", p.Subject).Error; err != nil {
		jsonMsg(c, I18nWeb(c, "pages.link.toasts.linkFailed"), err)
		return
	}
	a.dropPending(c)
	if err := session.SetLoginUser(c, user); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.link.toasts.linkFailed"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.link.toasts.linked"), nil)
	logger.Infof("bound OIDC identity on first login: sub=%q, username=%q", p.Subject, user.Username)
}

type oidcRegisterForm struct {
	Username string `json:"username" form:"username"`
}

func (a *OAuthController) linkRegister(c *gin.Context) {
	p, ok := a.pending(c)
	if !ok {
		pureJsonMsg(c, http.StatusOK, false, I18nWeb(c, "pages.login.toasts.oidcLinkExpired"))
		return
	}
	var form oidcRegisterForm
	if err := c.ShouldBind(&form); err != nil {
		pureJsonMsg(c, http.StatusOK, false, I18nWeb(c, "pages.login.toasts.invalidFormData"))
		return
	}
	username := strings.TrimSpace(form.Username)
	if username == "" || len(username) > panel.MaxUsernameLength {
		pureJsonMsg(c, http.StatusOK, false, I18nWeb(c, "pages.login.toasts.emptyUsername"))
		return
	}
	var count int64
	if err := database.GetDB().Model(&model.User{}).Where("username = ?", username).Count(&count).Error; err != nil {
		jsonMsg(c, I18nWeb(c, "pages.link.toasts.linkFailed"), err)
		return
	}
	if count > 0 {
		pureJsonMsg(c, http.StatusOK, false, I18nWeb(c, "pages.link.toasts.nameTaken"))
		return
	}
	hash, err := crypto.HashPasswordAsBcrypt(random.Seq(oidcRandomPasswordLen))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.link.toasts.linkFailed"), err)
		return
	}
	user := &model.User{Username: username, Password: hash, OidcSubject: p.Subject}
	if err := database.GetDB().Create(user).Error; err != nil {
		jsonMsg(c, I18nWeb(c, "pages.link.toasts.linkFailed"), err)
		return
	}
	a.dropPending(c)
	if err := session.SetLoginUser(c, user); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.link.toasts.linkFailed"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.link.toasts.linked"), nil)
	logger.Infof("registered panel user on first OIDC login: sub=%q, username=%q", p.Subject, username)
}

func oidcSuggestedUsername(claims map[string]any, subject, claim string) string {
	suggested, _ := claims[claim].(string)
	if suggested == "" {
		suggested = subject
	}
	if len(suggested) > panel.MaxUsernameLength {
		suggested = suggested[:panel.MaxUsernameLength]
	}
	return suggested
}

func oidcClaimEmail(claims map[string]any) string {
	email, _ := claims["email"].(string)
	return email
}

// buildRedirectURI derives the callback URL from the current request unless
// XUI_OIDC_REDIRECT_URI pins an explicit value.
func (a *OAuthController) buildRedirectURI(c *gin.Context, basePath string) string {
	if uri := oidcEnv("XUI_OIDC_REDIRECT_URI"); uri != "" {
		return uri
	}
	domain := c.Request.Host
	if host := c.GetHeader("X-Forwarded-Host"); host != "" {
		domain = host
	}
	scheme := "https"
	if c.Request.TLS == nil {
		if proto := c.GetHeader("X-Forwarded-Proto"); proto != "" {
			scheme = proto
		} else {
			scheme = "http"
		}
	}
	return fmt.Sprintf("%s://%s%soauth/callback", scheme, domain, basePath)
}

func generateOAuthState() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
