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
      viewBox="0 0 48 48"
      fill="none"
      aria-hidden="true"
    >
      <path
        d="M11 39V24a13 13 0 0 1 26 0v15"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
      />
      <path
        d="M18.5 39V25a5.5 5.5 0 0 1 11 0v14"
        stroke="currentColor"
        strokeOpacity="0.4"
        strokeWidth="1.4"
        strokeLinecap="round"
      />
      <path d="M6 43h36" stroke="currentColor" strokeOpacity="0.2" strokeWidth="1" />
      <circle cx="24" cy="24" r="2.8" fill="currentColor" />
      <circle className="brand-mark__signal" cx="38" cy="10" r="2" fill="var(--tp-amber)" />
    </svg>
  )
}
