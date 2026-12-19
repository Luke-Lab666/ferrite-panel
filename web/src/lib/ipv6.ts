// IPv6（运营商前缀委派 + 局域网 SLAAC / RA + 防火墙 IPv6 部分）相关的类型与接口调用
import { api } from './api'
import type { ApplyStage, Baseline, ChangeModule, Check, FileDiff, Issue, LastOutcome, PendingInfo } from './wan'

export type V6Proto = 'tcp' | 'udp'

export type PortCfg = { proto: V6Proto; port: number }

export type DeviceCfg = {
  /** 备注，只显示在面板里 */
  name: string
  enabled: boolean
  /** 设备地址的后 64 位，如 ::211:32ff:fe00:1 */
  iid: string
  ports: PortCfg[]
}

export type Ipv6Config = {
  enabled: boolean
  /** 从运营商给的前缀里取第几个 /64 给局域网 */
  subnet_id: number
  /** 想向运营商要多大的前缀（/48~/64）；null = 给多少收多少 */
  pd_prefix_len: number | null
  /** 局域网固定的 ULA 网段；第一次保存时生成，之后不变 */
  ula_prefix: string
  devices: DeviceCfg[]
}

/** 路由器上的实际情况 */
export type Ipv6State = {
  configured: boolean
  radvd_running: boolean
  wan_addrs: string[]
  /** 运营商委派下来的前缀（带长度） */
  delegated: string | null
  lan_prefixes: string[]
  default_route: boolean
  old_prefixes: string[]
  last_change_ms: number | null
}

export type Ipv6Preview = {
  issues: Issue[]
  diff: FileDiff[]
  diff_base: Baseline
  radvd_sample: string | null
  checks: Check[]
  agent_available: boolean
  agent_error: string | null
}

export type Ipv6Status = {
  agent_available: boolean
  agent_busy: boolean
  pending: PendingInfo | null
  other_pending: ChangeModule | null
  last: LastOutcome | null
  has_saved: boolean
  has_applied: boolean
  ipv6: Ipv6State | null
  router_ula: string | null
  unapplied_changes: boolean
  compared_with: Baseline
  server_now_ms: number
}

export type Ipv6ApplyResult =
  | { result: 'applied'; change_id: number; deadline_ms: number; checks: Check[] }
  | { result: 'failed'; stage: ApplyStage; message: string; checks: Check[]; rolled_back: boolean }

type SavedConfig = { config: Ipv6Config | null; suggested: Ipv6Config; revision: string | null; router_ula: string | null; ula_locked: boolean }
export const getConfig = () => api<SavedConfig>('GET', '/api/ipv6/config')
export const getStatus = () => api<Ipv6Status>('GET', '/api/ipv6/status')
export const preview = (cfg: Ipv6Config) => api<Ipv6Preview>('POST', '/api/ipv6/preview', cfg)
export const save = (cfg: Ipv6Config) => api<{ issues: Issue[]; revision: string; config: Ipv6Config }>('POST', '/api/ipv6/save', cfg)
export const apply = (revision: string | null, password: string) =>
  api<Ipv6ApplyResult>('POST', '/api/ipv6/apply', { acknowledge_risk: true, revision, password })
export const confirm = (change_id: number) => api<{ ok: true }>('POST', '/api/ipv6/confirm', { change_id })
export const rollbackNow = (change_id: number) => api<{ ok: true }>('POST', '/api/ipv6/rollback-now', { change_id })

/** 把委派前缀的长度读出来：`240e:1:2::/60` → 60 */
export function prefixLen(delegated: string | null): number | null {
  const m = delegated?.match(/\/(\d+)$/)
  return m ? Number(m[1]) : null
}
