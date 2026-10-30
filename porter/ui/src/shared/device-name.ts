import { translate, type Language } from './i18n'

export const MAX_DEVICE_NAME_CHARS = 64
export const MAX_DEVICE_NAME_BYTES = 128
export const FALLBACK_DEVICE_NAME = 'My PC'

/** Takes the first hostname label, stripping any .local/domain suffix, as the default device name for first-time binding. */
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

/** Bind-page prefill: prefer an existing identity; otherwise always use the current hostname. */
export function suggestedDeviceName(
  identityName: string | null | undefined,
  hostname: string,
): string {
  const identity = identityName?.trim()
  if (identity) return Array.from(identity).slice(0, MAX_DEVICE_NAME_CHARS).join('')
  return deviceNameFromHostname(hostname)
}

export function deviceNameError(value: string, language: Language = 'zh-CN'): string | null {
  const name = value.trim()
  if (!name) return translate(language, 'deviceName.required')
  if (Array.from(name).length > MAX_DEVICE_NAME_CHARS) {
    return translate(language, 'deviceName.tooManyChars', { count: MAX_DEVICE_NAME_CHARS })
  }
  if (new TextEncoder().encode(name).length > MAX_DEVICE_NAME_BYTES) {
    return translate(language, 'deviceName.tooManyBytes', { bytes: MAX_DEVICE_NAME_BYTES })
  }
  return null
}
