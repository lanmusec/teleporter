import type { ReactNode } from 'react'
import { Card } from 'antd'

interface Props {
  subtitle: string
  width?: number
  children: ReactNode
  footer?: ReactNode
}

// 登录/注册/验证/重置/邀请落地共用外壳。
export default function AuthShell({ subtitle, width = 400, children, footer }: Props) {
  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: 16,
      }}
    >
      <Card style={{ width }}>
        <div style={{ fontSize: 18, fontWeight: 700 }}>teleporter 控制台</div>
        <div className="kicker" style={{ marginBottom: 16 }}>
          {subtitle}
        </div>
        {children}
        {footer && (
          <div className="kicker" style={{ marginTop: 16, display: 'flex', gap: 12, flexWrap: 'wrap' }}>
            {footer}
          </div>
        )}
      </Card>
    </div>
  )
}
