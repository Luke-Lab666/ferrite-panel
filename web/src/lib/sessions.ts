import { api } from './api'

export type Login = {
  id: string
  current: boolean
  browser: string
  system: string
  method: 'password' | 'passkey' | 'recovery' | 'unknown'
  source: string
  created_at: number
  expires_at: number
}

export type Logins = {
  sessions: Login[]
  others: number
  page: number
  pages: number
  can_revoke: boolean
}

export const methods = { password: '密码', passkey: 'Passkey', recovery: '恢复码', unknown: '未知' }
export const loadLogins = (page: number) => api<Logins>('GET', '/api/auth/sessions?page=' + page)
export const revokeLogins = (target: 'others' | { one: string }, password: string) =>
  api<{ revoked: number }>('POST', '/api/auth/sessions/revoke', { target, password })
