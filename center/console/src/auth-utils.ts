import { ApiError } from './api'
import type { AuthUser, Team, TeamMember, TeamRole } from './types'

export const INVITE_TOKEN_KEY = 'teleporter_invite_token'

// 验证/重置/邀请链接统一把令牌放在 URL fragment（#token 或 #token=…），
// 读取后应立即 history.replaceState 移除，避免进入日志/Referrer。
export function parseFragmentToken(hash: string): string {
  const raw = hash.startsWith('#') ? hash.slice(1) : hash
  if (!raw) return ''
  if (raw.includes('token=')) {
    const token = new URLSearchParams(raw).get('token')
    return token ?? ''
  }
  try {
    return decodeURIComponent(raw)
  } catch {
    return raw
  }
}

export function clearFragment(): void {
  if (typeof window === 'undefined') return
  history.replaceState(null, '', window.location.pathname + window.location.search)
}

const LOGIN_ERROR_TEXT: Record<string, string> = {
  invalid_credentials: '邮箱/用户名或密码错误',
  account_disabled: '账号已被禁用，请联系管理员',
  locked: '尝试次数过多，请稍后重试',
  totp_required: '需要动态验证码',
  invalid_totp: '动态验证码不正确',
  invalid_recovery_code: '恢复码不正确',
}

// 认证错误一律给泛化提示，避免账号枚举；未知错误不向外透传后端原文。
export function loginErrorMessage(codeOrMessage: string): string {
  const key = codeOrMessage.trim().toLowerCase().replace(/\s+/g, '_')
  return LOGIN_ERROR_TEXT[key] ?? '登录失败，请稍后重试'
}

// OIDC 回调失败时后端重定向到 /login?oidc_error=<code>；未知 code 统一泛化。
const OIDC_ERROR_TEXT: Record<string, string> = {
  invalid_state: '企业登录请求已失效，请重新发起登录',
  idp_error: '企业身份提供方返回错误，请稍后重试',
  token_exchange: '与企业身份提供方交换令牌失败，请稍后重试',
  invalid_token: '企业身份提供方返回的凭证无效，请重新登录',
  email_unverified: '企业账号邮箱尚未验证，请先完成邮箱验证后重试',
  not_provisioned: '企业账号尚未开通 teleporter 账号，请联系管理员',
  account_exists: '该邮箱已存在本地账号，请先用本地账号登录，再到用户菜单中「绑定企业账号」',
  disabled: '账号已被禁用，请联系管理员',
  link_conflict: '该企业账号已绑定其他 teleporter 账号，请联系管理员',
  internal: '企业登录失败，请稍后重试',
}

export function oidcErrorMessage(code?: string | null): string {
  const key = (code ?? '').trim().toLowerCase().replace(/\s+/g, '_')
  if (!key) return ''
  return OIDC_ERROR_TEXT[key] ?? '企业登录失败，请稍后重试'
}

// 登录后的默认落地页：无可用团队的平台管理员只能进入平台控制台；
// 其余用户（包括有团队的平台管理员）仍进租户控制台。
export function landingPath(
  user: Pick<AuthUser, 'platform_admin'> | null | undefined,
  activeTeam: Pick<Team, 'id'> | null | undefined,
): '/platform' | '/' {
  return !activeTeam && user?.platform_admin === true ? '/platform' : '/'
}

export function roleLabel(role?: TeamRole | null): string {
  switch (role) {
    case 'owner':
      return '主管理员'
    case 'admin':
      return '管理员'
    case 'operator':
      return '运维'
    case 'viewer':
      return '只读'
    default:
      return '—'
  }
}

export function isOwnerRole(role?: TeamRole | null): boolean {
  return role === 'owner'
}

// 组网创建删除 / 令牌签发吊销 / ACL 写 / 节点吊销与覆盖
export function canOperate(role?: TeamRole | null): boolean {
  return role === 'owner' || role === 'admin' || role === 'operator'
}

// 网络默认配置 / 审计 / 私有中继配置
export function canAdmin(role?: TeamRole | null): boolean {
  return role === 'owner' || role === 'admin'
}

// 成员列表响应形状在后端契约中未固定：兼容 user_id/id 与嵌套 user 对象。
export interface RawTeamMember {
  user_id?: number | string
  id?: number | string
  username?: string
  email?: string
  role?: TeamRole
  joined_at?: string
  disabled?: boolean
  user?: { id?: number | string; username?: string; email?: string; disabled?: boolean }
}

function numericID(v: number | string | undefined): number {
  if (typeof v === 'number') return Number.isFinite(v) ? v : 0
  if (typeof v === 'string' && v.trim() !== '') {
    const n = Number(v)
    return Number.isFinite(n) ? n : 0
  }
  return 0
}

export function normalizeMember(raw: RawTeamMember): TeamMember {
  return {
    user_id: numericID(raw.user_id ?? raw.user?.id ?? raw.id),
    username: raw.username ?? raw.user?.username ?? '',
    email: raw.email ?? raw.user?.email,
    role: raw.role ?? 'viewer',
    joined_at: raw.joined_at,
    disabled: raw.disabled ?? raw.user?.disabled,
  }
}

// 当前成员识别：优先用用户 ID；成员形状缺少 ID 时按唯一用户名兜底。
export function isCurrentMember(
  member: Pick<TeamMember, 'user_id' | 'username'>,
  user?: Pick<AuthUser, 'id' | 'username'> | null,
): boolean {
  if (!user) return false
  if (member.user_id > 0 && user.id > 0) return member.user_id === user.id
  return Boolean(member.username && member.username === user.username)
}

export const MAX_PENDING_INVITES = 20
export const MAX_INVITE_USES = 20
export const MAX_API_TOKENS = 5

export function apiErrorCode(err: unknown): string {
  if (!(err instanceof ApiError)) return ''
  return (err.code || '').trim().toLowerCase().replace(/\s+/g, '_')
}

// 邀请角色上限：owner 可授 admin/operator/viewer，admin 仅可授 operator/viewer；永不授 owner。
export function inviteRoleOptions(role?: TeamRole | null): TeamRole[] {
  if (role === 'owner') return ['admin', 'operator', 'viewer']
  if (role === 'admin') return ['operator', 'viewer']
  return []
}

// 邀请明文链接：令牌放 fragment，避免进入 nginx 日志/Referrer。
export function inviteLink(token: string, origin = ''): string {
  return `${origin}/invite#${token}`
}

const INVITE_CREATE_ERROR_TEXT: Record<string, string> = {
  limit_exceeded: `邀请创建失败：待用邀请已达上限（每团队最多 ${MAX_PENDING_INVITES} 个）`,
  forbidden: '仅主管理员或管理员可创建邀请',
  invalid_role: '不能邀请该角色；admin 仅可授 operator/viewer，且不可授 owner',
}

export function inviteCreateErrorMessage(err: unknown): string {
  const mapped = INVITE_CREATE_ERROR_TEXT[apiErrorCode(err)]
  if (mapped) return mapped
  return (err as Error)?.message || '创建邀请失败'
}

const INVITE_ACCEPT_ERROR_TEXT: Record<string, string> = {
  invalid_token: '邀请链接无效或已被撤销',
  invalid_invite: '邀请链接无效或已被撤销',
  invite_invalid: '邀请链接无效或已被撤销',
  expired: '邀请链接已过期',
  invite_expired: '邀请链接已过期',
  token_expired: '邀请链接已过期',
  exhausted: '邀请使用次数已用尽',
  invite_exhausted: '邀请使用次数已用尽',
  token_exhausted: '邀请使用次数已用尽',
  uses_exhausted: '邀请使用次数已用尽',
  limit_exceeded: '无法加入：团队成员数或你加入的团队数已达上限',
  already_member: '你已是该团队成员',
}

export function inviteAcceptErrorMessage(err: unknown): string {
  const mapped = INVITE_ACCEPT_ERROR_TEXT[apiErrorCode(err)]
  if (mapped) return mapped
  return (err as Error)?.message || '邀请链接无效或已过期'
}

export function recoveryCodesText(codes: string[], username?: string): string {
  const who = username ? `（${username}）` : ''
  return [
    `teleporter 双因素认证恢复码${who}`,
    '每个恢复码仅可使用一次，请离线妥善保存。',
    '恢复码为 32 字节随机生成的长字符串（含连字符），请完整复制。',
    '',
    ...codes,
    '',
  ].join('\n')
}

export function saveInviteToken(token: string): void {
  try {
    sessionStorage.setItem(INVITE_TOKEN_KEY, token)
  } catch {
    // 隐私模式等场景下 sessionStorage 不可用：令牌仅保留在本次页面状态中。
  }
}

export function loadInviteToken(): string {
  try {
    return sessionStorage.getItem(INVITE_TOKEN_KEY) ?? ''
  } catch {
    return ''
  }
}

export function clearInviteToken(): void {
  try {
    sessionStorage.removeItem(INVITE_TOKEN_KEY)
  } catch {
    // ignore
  }
}
