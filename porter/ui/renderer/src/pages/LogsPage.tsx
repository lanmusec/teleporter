import { useEffect, useRef } from 'react'
import { Button, Tag } from 'antd'
import { ReloadOutlined } from '@ant-design/icons'
import { PageHeader } from '../components'
import { timeOf } from '../format'
import { useI18n } from '../i18n'
import type { LogEntry } from '../../../src/shared/types'

export default function LogsPage({ logs, onReload }: { logs: LogEntry[]; onReload: () => Promise<void> }) {
  const { t, language } = useI18n()
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    ref.current?.scrollTo({ top: ref.current.scrollHeight })
  }, [logs])

  return (
    <div className="page">
      <PageHeader
        eyebrow="Engine logs"
        title={t('logs.title')}
        description={t('logs.description')}
        actions={
          <Button icon={<ReloadOutlined />} onClick={() => void onReload()}>
            {t('logs.refresh')}
          </Button>
        }
      />
      <div className="log-view" ref={ref}>
        {logs.length === 0 ? (
          <div className="empty-state">{t('logs.empty')}</div>
        ) : (
          logs.map((l, idx) => (
            <div className="log-line" key={`${l.at}-${idx}`}>
              <span className="log-line__time">{timeOf(l.at, language)}</span>
              <Tag color={l.level === 'error' ? 'red' : l.level === 'warn' ? 'gold' : 'default'}>
                {l.level}
              </Tag>
              <span className="log-line__source">{l.source}</span>
              <span className="log-line__message">{l.message}</span>
            </div>
          ))
        )}
      </div>
    </div>
  )
}
