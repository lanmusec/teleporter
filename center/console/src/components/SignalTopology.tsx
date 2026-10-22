function ratio(online: number, total: number): string {
  return `${online}/${total}`
}

export default function SignalTopology({
  networks,
  onlineGateways,
  totalGateways,
  onlineRelays,
  totalRelays,
  pending,
  peerId,
}: {
  networks: number
  onlineGateways: number
  totalGateways: number
  onlineRelays: number
  totalRelays: number
  pending: number
  peerId?: string
}) {
  const idle = networks === 0
  const peer = peerId ? `${peerId.slice(0, 7)}…${peerId.slice(-4)}` : '—'
  return (
    <div className={`signal-map${idle ? ' is-idle' : ''}`}>
      <svg
        className="signal-map__svg"
        viewBox="0 0 900 238"
        role="img"
        aria-label={`控制路径：控制面、${totalRelays} 个中继、${totalGateways} 个网关，${networks} 个组网`}
      >
        <title>私有网络控制路径</title>
        <circle className="signal-halo" cx="450" cy="108" r="96" />
        <path
          className="signal-map__trace signal-map__trace--base"
          d="M140 112H250V90H330V112H450V90H530V112H650V90H760"
        />
        <path
          className="signal-map__trace signal-map__trace--live"
          d="M140 112H250V90H330V112H450V90H530V112H650V90H760"
        />
        <circle className="signal-map__spark" r="3">
          <animateMotion
            dur="5.6s"
            repeatCount="indefinite"
            path="M140 112H250V90H330V112H450V90H530V112H650V90H760"
          />
        </circle>

        <g className="signal-node signal-node--control">
          <circle className="signal-node__ring" cx="140" cy="112" r="17" />
          <circle className="signal-node__core" cx="140" cy="112" r="5" />
          <text className="signal-eyebrow" x="140" y="150" textAnchor="middle">
            CONTROL
          </text>
          <text className="signal-value" x="140" y="168" textAnchor="middle">
            tcenter
          </text>
        </g>

        <g className={`signal-node${onlineRelays > 0 ? ' is-active' : ''}`}>
          <circle className="signal-node__ring" cx="450" cy="112" r="14" />
          <circle className="signal-node__core" cx="450" cy="112" r="4" />
          <text className="signal-eyebrow" x="450" y="150" textAnchor="middle">
            RELAY
          </text>
          <text className="signal-value" x="450" y="168" textAnchor="middle">
            {ratio(onlineRelays, totalRelays)}
          </text>
        </g>

        <g className={`signal-node${onlineGateways > 0 ? ' is-active' : ''}`}>
          <circle className="signal-node__ring" cx="760" cy="112" r="14" />
          <circle className="signal-node__core" cx="760" cy="112" r="4" />
          <text className="signal-eyebrow" x="760" y="150" textAnchor="middle">
            GATEWAYS
          </text>
          <text className="signal-value" x="760" y="168" textAnchor="middle">
            {ratio(onlineGateways, totalGateways)}
          </text>
        </g>

        <g className="signal-branches">
          <circle cx="330" cy="90" r="3" />
          <circle cx="650" cy="90" r="3" />
          <text className="signal-note" x="330" y="76" textAnchor="middle">
            {networks} 组网
          </text>
          <text className="signal-note" x="650" y="76" textAnchor="middle">
            {pending > 0 ? `${pending} 待上线` : '无待上线'}
          </text>
        </g>

        <text className="signal-peer" x="450" y="208" textAnchor="middle">
          PEER {peer}
        </text>
      </svg>
      {idle && (
        <div className="signal-map__idle">
          <span>尚未建立私有通路</span>
          <span className="mono">创建第一个组网后，这里会显示实时控制路径</span>
        </div>
      )}
    </div>
  )
}
