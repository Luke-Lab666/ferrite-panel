// DDNS：类型与接口调用
import { api } from './api'
import type { Issue } from './wan'

export type Family = 'v4' | 'v6'
export type AddrSource = 'wan' | 'external' | 'lan_device'

export type Provider =
  | { kind: 'cloudflare'; token: string }
  | { kind: 'aliyun'; key_id: string; secret: string }
  | { kind: 'dnspod'; key_id: string; secret: string }
  | { kind: 'duckdns'; token: string }
  | { kind: 'custom'; url: string; method: 'GET' | 'POST'; body: string; success_keyword: string; secret: string; allow_http: boolean }

export type ProviderKind = Provider['kind']

export type Entry = {
  name: string
  enabled: boolean
  zone: string
  host: string
  ipv4: boolean
  ipv6: boolean
  v4_source: AddrSource
  v6_source: AddrSource
  /** IPv6 来源是“局域网设备”时，设备地址的后 64 位，如 ::211:32ff:fe00:1 */
  device?: string
  provider: Provider
}

export type DdnsConfig = { interval_min: number; v4_query: string[]; v6_query: string[]; entries: Entry[] }

export const PROVIDER_TEXT: Record<ProviderKind, string> = {
  cloudflare: 'Cloudflare',
  aliyun: '阿里云',
  dnspod: 'DNSPod（腾讯云）',
  duckdns: 'DuckDNS',
  custom: '自定义 URL',
}

export function emptyProvider(kind: ProviderKind): Provider {
  switch (kind) {
    case 'cloudflare':
      return { kind, token: '' }
    case 'aliyun':
    case 'dnspod':
      return { kind, key_id: '', secret: '' }
    case 'duckdns':
      return { kind, token: '' }
    case 'custom':
      return { kind, url: 'https://', method: 'GET', body: '', success_keyword: '', secret: '', allow_http: false }
  }
}

export type Attempt = { at_ms: number; result: 'updated' | 'unchanged' | 'failed'; message: string }

export type FamStatus = {
  family: Family
  source: AddrSource
  addr: string | null
  addr_note: string | null
  record: string | null
  last: Attempt | null
  next_ms: number
  failures: number
  stopped: boolean
}

export type EntryStatus = { name: string; enabled: boolean; provider: string; fqdn: string; families: FamStatus[] }

export type ExtCache = { addr: string | null; at_ms: number; error: string | null }

export type DdnsStatus = {
  wan_iface: string | null
  interval_min: number
  external_v4: ExtCache | null
  external_v6: ExtCache | null
  entries: EntryStatus[]
  tick_ms: number
  server_now_ms: number
}

export type PreviewItem = {
  family: Family
  addr: string | null
  addr_note: string | null
  record: string | null
  action: 'update' | 'unchanged' | 'no_addr' | 'cannot_query' | 'not_found' | 'error'
  message: string
}

export type DdnsPreview = { issues: Issue[]; entries: { name: string; fqdn: string; enabled: boolean; items: PreviewItem[] }[] }

export type HistoryItem = { at_ms: number; entry: string; family: Family; result: string; address: string | null; message: string }

const B = '/api/ddns'
export const getConfig = () =>
  api<{ config: DdnsConfig | null; secret_set: boolean[]; suggested: DdnsConfig; default_v4_query: string[]; default_v6_query: string[] }>(
    'GET',
    `${B}/config`,
  )
export const getStatus = () => api<DdnsStatus>('GET', `${B}/status`)
export const preview = (c: DdnsConfig) => api<DdnsPreview>('POST', `${B}/preview`, c)
export const save = (c: DdnsConfig) => api<{ issues: Issue[] }>('POST', `${B}/save`, c)
export const updateNow = (name: string) => api<({ family: Family } & Attempt)[]>('POST', `${B}/update-now`, { name })
export const getHistory = (name: string) => api<HistoryItem[]>('GET', `${B}/history?name=${encodeURIComponent(name)}`)

export const FAMILY_TEXT: Record<Family, string> = { v4: 'IPv4（A 记录）', v6: 'IPv6（AAAA 记录）' }
export const RESULT_TEXT: Record<string, string> = { updated: '已更新', unchanged: '无需更新', failed: '失败' }
