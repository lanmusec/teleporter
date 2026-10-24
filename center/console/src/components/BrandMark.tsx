export default function BrandMark({
  size = 34,
  className = '',
}: {
  size?: number
  className?: string
}) {
  return (
    <svg
      className={`brand-mark ${className}`.trim()}
      width={size}
      height={size}
      viewBox="0 0 40 40"
      fill="none"
      aria-hidden="true"
    >
      <rect x="1" y="1" width="38" height="38" rx="9.5" fill="var(--tp-ink)" />
      <rect
        x="1.5"
        y="1.5"
        width="37"
        height="37"
        rx="9"
        stroke="var(--tp-mint)"
        strokeOpacity="0.12"
      />
      <g fill="none" stroke="var(--tp-mint)" strokeLinecap="round">
        <path d="M23.06 32.74A13.1 13.1 0 0 1 8.83 26.84" strokeWidth="1.4" strokeOpacity="0.62" />
        <path d="M7.26 23.06A13.1 13.1 0 0 1 13.16 8.83" strokeWidth="1.4" strokeOpacity="0.45" />
        <path d="M16.94 7.26A13.1 13.1 0 0 1 31.17 13.16" strokeWidth="1.4" strokeOpacity="0.8" />
        <path d="M32.74 16.94A13.1 13.1 0 0 1 26.84 31.17" strokeWidth="1.4" strokeOpacity="0.45" />
        <path d="M11.4 16.1Q20 14.4 28.6 16.1" strokeWidth="3.4" />
        <path d="M20 16.1V30" strokeWidth="3.4" />
      </g>
      <path
        d="M20 12.7l.95 2.45L23.4 16.1l-2.45.95L20 19.5l-.95-2.45L16.6 16.1l2.45-.95z"
        fill="#FFB44D"
      />
    </svg>
  )
}
