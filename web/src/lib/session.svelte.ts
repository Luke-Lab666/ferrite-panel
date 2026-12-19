// 登录状态（Svelte 5 runes）：整个应用共享一份
import { api, ApiError, type Me } from './api'

type State =
  | { status: 'loading' }
  | { status: 'anon'; renamed?: string }
  | { status: 'authed'; me: Me }

export const session = $state<{ value: State }>({ value: { status: 'loading' } })

/** 向后端确认当前是否已登录 */
export async function refresh() {
  try {
    const me = await api<Me>('GET', '/api/auth/me')
    session.value = { status: 'authed', me }
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) {
      session.value = { status: 'anon' }
    } else {
      throw e
    }
  }
}

export async function login(username: string, password: string) {
  await api('POST', '/api/auth/login', { username, password })
  await refresh()
}

export async function loginWithRecoveryCode(username: string, recovery_code: string) {
  await api('POST', '/api/auth/recovery/login', { username, recovery_code })
  await refresh()
}

export async function logout() {
  await api('POST', '/api/auth/logout')
  session.value = { status: 'anon' }
}

/** 只在改名成功后的登录页预填一次，刷新后不保留。 */
export async function changeUsername(new_username: string, current_password: string) {
  await api('POST', '/api/auth/change-username', { new_username, current_password })
  session.value = { status: 'anon', renamed: new_username }
}

/** 改密码；首次改密码会返回恢复码（只显示这一次） */
/** current_password 在“必须改密码”流程中可省略 */
export async function changePassword(current_password: string | undefined, new_password: string) {
  const r = await api<{ recovery_codes: string[] | null }>('POST', '/api/auth/change-password', {
    current_password,
    new_password,
  })
  return r.recovery_codes
}

export async function regenerateRecoveryCodes(password: string) {
  const r = await api<{ recovery_codes: string[] }>('POST', '/api/auth/recovery/regenerate', { password })
  return r.recovery_codes
}
