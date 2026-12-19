// DNS（dnsmasq 的 DNS 转发 + 本地域名）相关的类型与接口调用
import { api } from './api'
import type { ApplyStage, Baseline, ChangeModule, Check, FileDiff, Issue, LastOutcome, PendingInfo } from './wan'

export type UpstreamMode = 'wan' | 'manual'

export type DnsRecord = {
  /** 单段名字（自动补上本地域）或完整域名 */
  name: string
  ip: string
}

export type DnsConfig = {
  enabled: boolean
  /** 本地域，例如 lan */
  domain: string
  /** 路由器自己的名字：名字.本地域 指向路由器的 LAN 地址 */
  router_name: string
  upstream_mode: UpstreamMode
  /** 跟随 WAN 时，WAN 没给 DNS 就用这些 */
  fallback: string[]
  /** 手动模式的上游 */
  servers: string[]
  records: DnsRecord[]
}

/** 上游的实际情况。source：off / manual / pppoe / dhcp / static / fallback / none */
export type UpstreamStatus = { source: string; servers: string[]; changed_at_ms: number }

export const SOURCE_TEXT: Record<string, string> = {
  off: 'DNS 未启用',
  manual: '手动指定',
  pppoe: '来自 PPPoE 拨号（运营商下发）',
  dhcp: '来自 WAN 的 DHCP',
  static: '来自 WAN 的静态配置',
  fallback: 'WAN 没有提供 DNS，正在使用备用 DNS',
  none: 'WAN 没有提供 DNS，也没有备用：外部域名暂时无法解析（本地域名不受影响）',
}

export type DnsPreview = {
  issues: Issue[]
  diff: FileDiff[]
  diff_base: Baseline
  checks: Check[]
  agent_available: boolean
  agent_error: string | null
}

export type DnsStatus = {
  agent_available: boolean
  agent_busy: boolean
  pending: PendingInfo | null
  other_pending: ChangeModule | null
  last: LastOutcome | null
  has_saved: boolean
  has_applied: boolean
  /** 路由器现在是否在提供 DNS；agent 不在线时为 null */
  active: boolean | null
  upstream: UpstreamStatus | null
  /** 路由器的 LAN 地址（设备该用的 DNS） */
  router_ip: string | null
  unapplied_changes: boolean
  compared_with: Baseline
  server_now_ms: number
}

export type DnsApplyResult =
  | { result: 'applied'; change_id: number; deadline_ms: number; checks: Check[] }
  | { result: 'failed'; stage: ApplyStage; message: string; checks: Check[]; rolled_back: boolean }

type SavedConfig = { config: DnsConfig | null; suggested: DnsConfig; revision: string | null }
export const getConfig = () => api<SavedConfig>('GET', '/api/dns/config')
export const getStatus = () => api<DnsStatus>('GET', '/api/dns/status')
export const preview = (cfg: DnsConfig) => api<DnsPreview>('POST', '/api/dns/preview', cfg)
export const save = (cfg: DnsConfig) => api<{ issues: Issue[]; revision: string }>('POST', '/api/dns/save', cfg)
export const apply = (revision: string | null, password: string) =>
  api<DnsApplyResult>('POST', '/api/dns/apply', { acknowledge_risk: true, revision, password })
export const confirm = (change_id: number) => api<{ ok: true }>('POST', '/api/dns/confirm', { change_id })
export const rollbackNow = (change_id: number) => api<{ ok: true }>('POST', '/api/dns/rollback-now', { change_id })

export type Listener = 'adguard_home' | 'dnsmasq' | 'other'
export type Listeners = { udp: Listener[]; tcp: Listener[]; simulated: boolean; adguard_origin?: string }
// 只允许不带路径、密码、参数或片段的独立后台，禁止跳回当前面板。
export function adminOrigin(value: string, httpsOnly = false) {
  try {
    const u = new URL(value)
    if ((u.protocol !== 'https:' && (httpsOnly || u.protocol !== 'http:')) ||
        u.username || u.password || u.pathname !== '/' || u.search || u.hash || u.origin === location.origin) return ''
    return u.origin
  } catch { return '' }
}
export const getListeners = () => api<Listeners>('GET', '/api/dns/listeners')
