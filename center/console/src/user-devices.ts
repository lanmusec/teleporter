export function userDevicesPath(userId: number): string {
  return `/v1/users/${encodeURIComponent(String(userId))}/devices`
}

export function userDevicePath(userId: number, deviceId: number): string {
  return `${userDevicesPath(userId)}/${encodeURIComponent(String(deviceId))}`
}
