import { networkAccessLabel } from '../auth-utils'
import type { NetworkAccess } from '../types'

export default function AccessTag({ access }: { access?: NetworkAccess | null }) {
  if (!access) return <span className="kicker">—</span>
  return <span className={`access-tag access-tag--${access}`}>{networkAccessLabel(access)}</span>
}
