import { translate, type Language } from './i18n'

export const MAX_DEVICE_NAME_CHARS = 64
export const MAX_DEVICE_NAME_BYTES = 128
export const FALLBACK_DEVICE_NAME = 'My PC'

/** 从主机名取第一段，去掉 .local/域名后缀，作为首次绑定的默认设备名。 */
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

/** 绑定页预填：已有身份优先；否则始终使用当前主机名。 */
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
