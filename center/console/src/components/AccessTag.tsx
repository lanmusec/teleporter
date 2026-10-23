import { useTranslation } from 'react-i18next'
import { networkAccessKey } from '../auth-utils'
import { translate } from '../i18n'
import type { NetworkAccess } from '../types'

export default function AccessTag({ access }: { access?: NetworkAccess | null }) {
  useTranslation()
  if (!access) return <span className="kicker">—</span>
  return (
    <span className={`access-tag access-tag--${access}`}>
      {translate(networkAccessKey(access))}
    </span>
  )
}
