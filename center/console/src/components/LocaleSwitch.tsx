import { GlobalOutlined } from '@ant-design/icons'
import { Button, Dropdown, type MenuProps } from 'antd'
import { useTranslation } from 'react-i18next'
import {
  LANGUAGES,
  currentLanguage,
  setLanguage,
  type Language,
} from '../i18n'

const SHORT_KEY = {
  'zh-CN': 'locale.shortZhCN',
  en: 'locale.shortEn',
  'zh-TW': 'locale.shortZhTW',
} as const

const LABEL_KEY = {
  'zh-CN': 'locale.zhCN',
  en: 'locale.en',
  'zh-TW': 'locale.zhTW',
} as const

export default function LocaleSwitch() {
  const { t } = useTranslation()
  const language = currentLanguage()
  const items: MenuProps['items'] = LANGUAGES.map((lng) => ({
    key: lng,
    label: t(LABEL_KEY[lng]),
  }))

  return (
    <Dropdown
      trigger={['click']}
      placement="bottomRight"
      menu={{
        items,
        selectedKeys: [language],
        onClick: ({ key }) => void setLanguage(key as Language),
      }}
    >
      <Button
        type="text"
        size="small"
        className="locale-switch"
        icon={<GlobalOutlined />}
        aria-label={t('locale.switch')}
      >
        {t(SHORT_KEY[language])}
      </Button>
    </Dropdown>
  )
}
