export const MAX_DEVICE_NAME_CHARS = 64
export const FALLBACK_DEVICE_NAME = 'My PC'

/** Takes the first hostname label, stripping any .local/domain suffix. */
export function deviceNameFromHostname(hostname: string | undefined): string {
  const first =
    String(hostname ?? '')
      .trim()
      .replace(/\.$/, '')
      .split('.')[0]
      ?.trim() ?? ''
  if (!first || first.toLowerCase() === 'localhost') return FALLBACK_DEVICE_NAME
  return Array.from(first).slice(0, MAX_DEVICE_NAME_CHARS).join('')
}
