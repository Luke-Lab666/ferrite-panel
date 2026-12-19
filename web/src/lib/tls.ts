// HTTPS 设置：类型与接口调用
import { api } from './api'
import type { Issue } from './wan'

export type TlsMode = 'off' | 'local_ca' | 'acme_cloudflare'

export type TlsConfig = {
  mode: TlsMode
  domain: string
  port: number
  acme: { email: string; token: string; wildcard: boolean }
}

export type CertInfo = {
  subject: string
  issuer: string
  not_before: number
  not_after: number
  names: string[]
  sha256: string
  is_ca: boolean
}

export type TlsStatus = {
  applied: TlsConfig
  running: { mode: TlsMode; domain: string; port: number; origin: string; cert: CertInfo } | null
  pending: { mode: TlsMode; origin: string; deadline_ms: number; previous_mode: TlsMode; previous_origin: string | null } | null
  last_error: string | null
  redirect: string | null
  via_https: boolean
  proxy_origin: string | null
  ca_domain: string | null
}

export const MODE_TEXT: Record<TlsMode, string> = {
  off: '不开启',
  local_ca: '本地证书',
  acme_cloudflare: 'Cloudflare 域名证书',
}

export const getConfig = () =>
  api<{ config: TlsConfig | null; token_set: boolean; suggested: TlsConfig; http_port: number }>('GET', '/api/tls/config')
export const getStatus = () => api<TlsStatus>('GET', '/api/tls/status')
export const save = (cfg: TlsConfig) => api<{ issues: Issue[] }>('POST', '/api/tls/save', cfg)
export const apply = () => api<{ pending: boolean; origin: string | null; deadline_ms: number | null }>('POST', '/api/tls/apply')
export const confirm = () => api<{ origin: string }>('POST', '/api/tls/confirm')
export const rollbackNow = () => api<null>('POST', '/api/tls/rollback-now')

type SiteList = { domains: string[]; revision: string | null }
export type SiteSettings = SiteList & { primary: string; port: number; limit: number; alerts: boolean }
export type SiteState = 'valid' | 'expiring' | 'urgent' | 'tomorrow' | 'expired' | 'not_yet_valid' |
  'name_mismatch' | 'untrusted' | 'invalid' | 'unavailable' | 'timeout' | 'no_roots'
export type SiteReport = {
  checked_at: number
  nginx: 'active' | 'inactive' | 'failed' | 'reloading' | 'activating' | 'deactivating' | null
  sites: { domain: string; state: SiteState; expires_at: number | null; issuer: string | null; fingerprint: string | null }[]
}
export const getSites = () => api<SiteSettings>('GET', '/api/tls/sites')
export const checkSites = () => api<SiteReport>('POST', '/api/tls/sites/check')
export const saveSites = (list: SiteList, password: string) => api<SiteList>('POST', '/api/tls/sites', { ...list, password })

/** 用新的 https 地址打开时，自动确认待确认的 HTTPS 改动（登录后调用一次）。返回确认后的地址，没有可确认的返回 null */
export async function autoConfirm(): Promise<string | null> {
  if (location.protocol !== 'https:') return null
  try {
    const s = await getStatus()
    if (s.pending && s.pending.origin === location.origin) {
      return (await confirm()).origin
    }
  } catch {
    // 确认不了也不影响使用：到时间会自动恢复原设置
  }
  return null
}
