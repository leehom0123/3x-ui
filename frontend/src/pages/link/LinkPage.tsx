import { useCallback, useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button, ConfigProvider, Divider, Form, Input, Typography, message } from 'antd';
import { KeyOutlined, LockOutlined, UserOutlined } from '@ant-design/icons';

import { FormProvider, useForm } from 'react-hook-form';
import { HttpUtil } from '@/utils';
import { FormField, rhfZodValidate } from '@/components/form/rhf';
import { setMessageInstance } from '@/utils/messageBus';
import { useTheme } from '@/hooks/useTheme';
import { LoginFormSchema, TwoFactorCodeSchema } from '@/schemas/login';
import '../login/LoginPage.css';
import './LinkPage.css';

interface LinkInfo {
  suggestedUsername: string;
  email: string;
  twoFactorEnable: boolean;
}

type BindValues = { username: string; password: string; twoFactorCode: string };
type RegisterValues = { username: string };

const basePath = window.X_UI_BASE_PATH || '';

export default function LinkPage() {
  const { t } = useTranslation();
  const { isDark, isUltra, antdThemeConfig } = useTheme();
  const [messageApi, messageContextHolder] = message.useMessage();
  const [info, setInfo] = useState<LinkInfo | null>(null);
  const [binding, setBinding] = useState(false);
  const [registering, setRegistering] = useState(false);

  useEffect(() => {
    setMessageInstance(messageApi);
  }, [messageApi]);

  const bindMethods = useForm<BindValues>({
    defaultValues: { username: '', password: '', twoFactorCode: '' },
  });
  const registerMethods = useForm<RegisterValues>({ defaultValues: { username: '' } });

  useEffect(() => {
    let cancelled = false;
    (async () => {
      const msg = await HttpUtil.post('/oauth/link/info');
      if (cancelled) return;
      if (!msg.success) {
        window.location.href = basePath;
        return;
      }
      const obj = msg.obj as LinkInfo;
      setInfo(obj);
      registerMethods.reset({ username: obj.suggestedUsername || '' });
    })();
    return () => {
      cancelled = true;
    };
  }, [registerMethods]);

  const onSubmitBind = useCallback(
    async (values: BindValues) => {
      setBinding(true);
      try {
        const msg = await HttpUtil.post('/oauth/link/bind', values);
        if (msg.success) window.location.href = basePath + 'panel/';
        else messageApi.error(msg.msg);
      } finally {
        setBinding(false);
      }
    },
    [messageApi],
  );

  const onSubmitRegister = useCallback(
    async (values: RegisterValues) => {
      setRegistering(true);
      try {
        const msg = await HttpUtil.post('/oauth/link/register', values);
        if (msg.success) window.location.href = basePath + 'panel/';
        else messageApi.error(msg.msg);
      } finally {
        setRegistering(false);
      }
    },
    [messageApi],
  );

  const pageClass = useMemo(() => {
    const classes = ['login-app'];
    if (isDark) classes.push('is-dark');
    if (isUltra) classes.push('is-ultra');
    return classes.join(' ');
  }, [isDark, isUltra]);

  return (
    <ConfigProvider theme={antdThemeConfig}>
      {messageContextHolder}
      <main className={pageClass}>
        <div className="login-wrapper">
          <div className="login-card">
            <div className="brand">
              <span className="brand-name">3X-UI</span>
              <span className="brand-accent" aria-hidden="true" />
            </div>
            <h2 className="welcome">
              <b>{t('pages.link.title')}</b>
            </h2>
            <p className="link-intro">
              {info?.email
                ? t('pages.link.intro', { email: info.email })
                : t('pages.link.introNoEmail')}
            </p>

            <FormProvider {...bindMethods}>
              <Form
                layout="vertical"
                className="login-form"
                onFinish={bindMethods.handleSubmit(onSubmitBind)}
              >
                <Divider plain className="link-divider">
                  {t('pages.link.bindTitle')}
                </Divider>
                <p className="link-desc">{t('pages.link.bindDesc')}</p>
                <FormField
                  name="username"
                  label={t('username')}
                  rules={{ validate: rhfZodValidate(LoginFormSchema.shape.username) }}
                >
                  <Input
                    prefix={<UserOutlined aria-hidden />}
                    autoComplete="username"
                    size="large"
                    placeholder={t('username')}
                  />
                </FormField>
                <FormField
                  name="password"
                  label={t('password')}
                  rules={{ validate: rhfZodValidate(LoginFormSchema.shape.password) }}
                >
                  <Input.Password
                    prefix={<LockOutlined aria-hidden />}
                    autoComplete="current-password"
                    size="large"
                    placeholder={t('password')}
                  />
                </FormField>
                {info?.twoFactorEnable && (
                  <FormField
                    name="twoFactorCode"
                    label={t('twoFactorCode')}
                    rules={{ validate: rhfZodValidate(TwoFactorCodeSchema) }}
                  >
                    <Input
                      prefix={<KeyOutlined aria-hidden />}
                      autoComplete="one-time-code"
                      size="large"
                      placeholder={t('twoFactorCode')}
                    />
                  </FormField>
                )}
                <Form.Item className="submit-row">
                  <Button type="primary" htmlType="submit" loading={binding} size="large" block>
                    {t('pages.link.bindButton')}
                  </Button>
                </Form.Item>
              </Form>
            </FormProvider>

            <FormProvider {...registerMethods}>
              <Form
                layout="vertical"
                className="login-form"
                onFinish={registerMethods.handleSubmit(onSubmitRegister)}
              >
                <Divider plain className="link-divider">
                  {t('pages.link.registerTitle')}
                </Divider>
                <p className="link-desc">{t('pages.link.registerDesc')}</p>
                <FormField
                  name="username"
                  label={t('username')}
                  rules={{ validate: rhfZodValidate(LoginFormSchema.shape.username) }}
                >
                  <Input
                    prefix={<UserOutlined aria-hidden />}
                    autoComplete="off"
                    size="large"
                    placeholder={t('username')}
                  />
                </FormField>
                <Form.Item className="submit-row">
                  <Button htmlType="submit" loading={registering} size="large" block>
                    {t('pages.link.registerButton')}
                  </Button>
                </Form.Item>
              </Form>
            </FormProvider>

            <Typography.Link className="link-back" href={basePath}>
              {t('pages.link.backToLogin')}
            </Typography.Link>
          </div>
        </div>
      </main>
    </ConfigProvider>
  );
}
