import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import { ConfigProvider, type ThemeConfig } from 'antd'
import antdEnUS from 'antd/locale/en_US'
import antdZhCN from 'antd/locale/zh_CN'
import antdZhTW from 'antd/locale/zh_TW'
import { useTranslation } from 'react-i18next'
import '@fontsource-variable/sora'
import '@fontsource/ibm-plex-sans/400.css'
import '@fontsource/ibm-plex-sans/500.css'
import '@fontsource/ibm-plex-sans/600.css'
import '@fontsource/ibm-plex-mono/400.css'
import '@fontsource/ibm-plex-mono/500.css'
import App from './App'
import { normalizeLanguage, type Language } from './i18n'
import './index.css'

const ANTD_LOCALES = {
  'zh-CN': antdZhCN,
  en: antdEnUS,
  'zh-TW': antdZhTW,
} satisfies Record<Language, typeof antdZhCN>

const theme: ThemeConfig = {
  token: {
    colorPrimary: '#0B6B5F',
    colorInfo: '#0B6B5F',
    colorSuccess: '#2F7D5B',
    colorWarning: '#B26A00',
    colorError: '#B42318',
    colorTextBase: '#12201C',
    colorText: '#12201C',
    colorTextSecondary: '#51635B',
    colorBgBase: '#F2F6F1',
    colorBgContainer: '#FBFDF9',
    colorBgElevated: '#FFFFFF',
    colorBorder: '#D7E3DA',
    colorBorderSecondary: '#E7EEE8',
    borderRadius: 10,
    borderRadiusLG: 14,
    fontFamily:
      "'IBM Plex Sans', 'PingFang SC', 'PingFang TC', 'Microsoft YaHei', 'Microsoft JhengHei', 'Noto Sans SC', 'Noto Sans TC', sans-serif",
    fontSize: 14,
    controlHeight: 38,
    boxShadow: '0 10px 30px rgba(18,32,28,0.06)',
    boxShadowSecondary: '0 16px 40px rgba(18,32,28,0.10)',
  },
  components: {
    Button: { fontWeight: 600, primaryShadow: 'none' },
    Table: {
      headerBg: '#EDF4ED',
      headerColor: '#52635C',
      rowHoverBg: '#F5F9F4',
      borderColor: '#D7E3DA',
    },
    Tabs: { inkBarColor: '#0B6B5F', itemSelectedColor: '#0B6B5F' },
    Input: { activeShadow: '0 0 0 3px rgba(11,107,95,0.12)' },
    Modal: { titleFontSize: 18 },
    Tag: { defaultBg: '#EDF4ED', defaultColor: '#51635B' },
  },
}

function Root() {
  const { i18n } = useTranslation()
  const language = normalizeLanguage(i18n.resolvedLanguage ?? i18n.language) ?? 'en'
  return (
    <ConfigProvider locale={ANTD_LOCALES[language]} theme={theme}>
      <BrowserRouter>
        <App />
      </BrowserRouter>
    </ConfigProvider>
  )
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
)
