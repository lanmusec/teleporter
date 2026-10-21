import { apiErrorCode } from './auth-utils'

// T4 平台运营 API 的公共封装：
// - 所有 /v1/platform/** 调用经 callWithStepUp：403 step_up_required 时弹二次验证，
//   成功后仅重试一次（避免循环）；
// - platform_mfa_required（未启用 TOTP）交给布局展示启用指引。
// 401 仍由 api() 的全局 unauthorizedHandler 处理（invalid_totp 不在登出集合内）。

export type QueryValue = string | number | boolean | undefined | null

export function buildPlatformQuery(params: Record<string, QueryValue>): string {
  const q = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue
    q.set(key, String(value))
  }
  const s = q.toString()
  return s ? `?${s}` : ''
}

export type GrantMode = 'username' | 'user_id'

export interface AdminGrantPayload {
  user_id?: number
  username?: string
}

// 平台管理员授权既可按用户名/邮箱，也可按用户 ID；显式区分，避免数字用户名歧义。
export function adminGrantPayload(mode: GrantMode, raw: string): AdminGrantPayload {
  const value = raw.trim()
  if (!value) throw new Error(mode === 'user_id' ? '请输入用户 ID' : '请输入用户名或邮箱')
  if (mode === 'username') return { username: value }
  const id = Number(value)
  if (!Number.isSafeInteger(id) || id <= 0) throw new Error('用户 ID 必须为正整数')
  return { user_id: id }
}

// 平台 API 的用户可读错误：优先使用后端中文 message，其次按错误码映射。
const PLATFORM_ERROR_TEXT: Record<string, string> = {
  step_up_required: '需要重新进行平台二次验证（有效期 15 分钟）',
  platform_mfa_required: '平台管理员须先启用双因素认证（TOTP）',
  invalid_totp: '动态验证码或恢复码不正确',
  invalid_recovery_code: '动态验证码或恢复码不正确',
  locked: '尝试次数过多，请稍后重试',
  forbidden: '当前账号没有平台管理权限',
  unauthorized: '会话已失效，请重新登录',
  not_found: '平台接口不可用（私有部署不开放平台管理）',
  owner_teams_require_transfer: '目标用户仍是团队所有者：请先移交团队所有权，或改为停用团队',
  platform_admin_protected: '平台管理员不可被禁用，须先撤销其平台权限',
  self_protected: '不能禁用当前登录的平台管理员账号',
  last_platform_admin: '不允许撤销最后一个平台管理员',
  already_platform_admin: '该用户已经是平台管理员',
  user_disabled: '该用户已被禁用，不能授权为平台管理员',
  user_not_found: '用户不存在',
  team_not_found: '团队不存在',
  'invalid_limit/offset': '分页参数无效',
  invalid_limit: '分页参数无效',
  invalid_suspended: '停用状态筛选值无效',
  invalid_scope: '审计范围无效',
  invalid_team_id: '团队 ID 无效',
}

export function platformErrorMessage(err: unknown): string {
  const mapped = PLATFORM_ERROR_TEXT[apiErrorCode(err)]
  if (mapped) return mapped
  return (err as Error)?.message || '平台操作失败'
}

export interface StepUpCallbacks {
  requestStepUp: () => Promise<boolean>
  onMfaRequired: () => void
}

// run 失败且为 step_up_required 时等待用户完成 step-up，然后仅重试一次。
// requestStepUp 返回 false 表示用户取消，原错误继续向上抛。
export async function callWithStepUp<T>(
  run: () => Promise<T>,
  { requestStepUp, onMfaRequired }: StepUpCallbacks,
): Promise<T> {
  try {
    return await run()
  } catch (e) {
    const code = apiErrorCode(e)
    if (code === 'platform_mfa_required') {
      onMfaRequired()
      throw e
    }
    if (code !== 'step_up_required') throw e
    const ok = await requestStepUp()
    if (!ok) throw e
    return run()
  }
}
