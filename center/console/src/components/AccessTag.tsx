import { Tag } from 'antd'
import { networkAccessLabel } from '../auth-utils'
import type { NetworkAccess } from '../types'

export default function AccessTag({ access }: { access?: NetworkAccess | null }) {
  if (!access) return <span className="kicker">—</span>
  const color = access === 'admin' ? 'purple' : access === 'owner' ? 'blue' : undefined
  return <Tag color={color}>{networkAccessLabel(access)}</Tag>
}
