// LAN / DHCP 配置相关的类型与接口调用
import { api } from './api'
import type { ApplyStage, Baseline, ChangeModule, Check, FileDiff, Issue, LastOutcome, PendingInfo } from './wan'

export type StaticLease = { mac: string; ip: string; hostname: string }

export type LanConfig = {
  /** 挂到网桥 br-lan 上的网口 */
  members: string[]
  /** 路由器在 LAN 上的地址，CIDR 形式，例如 192.168.50.1/24 */
  address: string
  dhcp: {
    enabled: boolean
    range_start: string
    range_end: string
    lease_minutes: number
    /** 发给设备的 DNS 用路由器自己（需要 DNS 页面已启用）；为 true 时忽略 dns_servers */
    dns_router: boolean
    dns_servers: string[]
    static_leases: StaticLease[]
  }
}

export type LanPreview = {
  issues: Issue[]
  diff: FileDiff[]
  diff_base: Baseline
  /** 改了 LAN 地址：待确认期间新旧地址同时可用，确认后旧地址才去掉 */
  transitional: boolean
  checks: Check[]
  agent_available: boolean
  agent_error: string | null
}

export type LanStatus = {
  agent_available: boolean
  agent_busy: boolean
  pending: PendingInfo | null
  other_pending: ChangeModule | null
  last: LastOutcome | null
  has_saved: boolean
  has_applied: boolean
  unapplied_changes: boolean
  compared_with: Baseline
  server_now_ms: number
}

export type LanApplyResult =
  | { result: 'applied'; change_id: number; deadline_ms: number; checks: Check[]; transitional: boolean }
  | { result: 'failed'; stage: ApplyStage; message: string; checks: Check[]; rolled_back: boolean }

export type DhcpLease = { expires_unix: number; mac: string; ip: string; hostname: string | null }

type SavedConfig = { config: LanConfig | null; suggested: LanConfig; revision: string | null }
export const getConfig = () => api<SavedConfig>('GET', '/api/lan/config')
export const getInterfaces = () => api<{ interfaces: string[]; wan_iface: string | null }>('GET', '/api/lan/interfaces')
export const getStatus = () => api<LanStatus>('GET', '/api/lan/status')
export const getLeases = () => api<{ leases: DhcpLease[]; server_now_unix: number }>('GET', '/api/lan/leases')
export const getLeaseCount = () => api<number>('GET', '/api/lan/lease-count')
export const preview = (cfg: LanConfig) => api<LanPreview>('POST', '/api/lan/preview', cfg)
export const save = (cfg: LanConfig) => api<{ issues: Issue[]; revision: string }>('POST', '/api/lan/save', cfg)
export const apply = (revision: string | null, password: string) =>
  api<LanApplyResult>('POST', '/api/lan/apply', { acknowledge_risk: true, revision, password })
export const confirm = (change_id: number) => api<{ ok: true }>('POST', '/api/lan/confirm', { change_id })
export const rollbackNow = (change_id: number) => api<{ ok: true }>('POST', '/api/lan/rollback-now', { change_id })
