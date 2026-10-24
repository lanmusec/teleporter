import type { ThemeConfig } from 'antd'
import type { Locale } from 'antd/es/locale'
import enUS from 'antd/locale/en_US'
import zhCN from 'antd/locale/zh_CN'
import zhTW from 'antd/locale/zh_TW'
import type { Language } from '../../src/shared/i18n'

export const theme: ThemeConfig = {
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
    Input: { activeShadow: '0 0 0 3px rgba(11,107,95,0.12)' },
    Tag: { defaultBg: '#EDF4ED', defaultColor: '#51635B' },
    Select: { optionSelectedBg: '#E7F2EC' },
  },
}

export const antdLocales: Record<Language, Locale> = {
  'zh-CN': zhCN,
  en: enUS,
  'zh-TW': zhTW,
}
