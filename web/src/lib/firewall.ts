// 防火墙（NAT 伪装、端口转发、入站防护）相关的类型与接口调用
import { api } from './api'
import type { ApplyStage, Baseline, ChangeModule, Check, FileDiff, Issue, LastOutcome, PendingInfo } from './wan'

export type ForwardProto = 'tcp' | 'udp' | 'both'

export type ForwardRule = {
  /** 只给人看的名字，不进 nft 规则 */
  name: string
  proto: ForwardProto
  external_port: number
  /** LAN 里的目标设备 */
  internal_ip: string
  internal_port: number
  enabled: boolean
}

/** 对外开放的路由器本机端口（例如路由器上跑的代理服务、Tailscale 直连端口） */
export type OpenPortRule = {
  name: string
  proto: ForwardProto
  port: number
  enabled: boolean
}

export type FirewallConfig = {
  /** 除 lo、br-lan 外额外信任的网口（例如管理口） */
  trusted_ifaces: string[]
  traffic_wan?: string | null
  rule_stats?: boolean
  allow_wan_ping: boolean
  forwards: ForwardRule[]
  /** 后端为空时不返回这些字段，读的时候要给默认值 */
  open_ports?: OpenPortRule[]
  /** 允许转发的网口，可写通配（如 br-*） */
  forward_ifaces?: string[]
  /** 允许转发的网口里的设备可以使用路由器的 DNS（只放行 53） */
  forward_ifaces_dns?: boolean
  /** 强制局域网用路由器的 DNS */
  force_lan_dns?: boolean
}

export type FwPreview = {
  issues: Issue[]
  diff: FileDiff[]
  diff_base: Baseline
  checks: Check[]
  agent_available: boolean
  agent_error: string | null
}

export type FwStatus = {
  agent_available: boolean
  agent_busy: boolean
  pending: PendingInfo | null
  other_pending: ChangeModule | null
  last: LastOutcome | null
  has_saved: boolean
  has_applied: boolean
  /** 内核里现在有没有 Ferrite 的防火墙表；agent 不在线时为 null */
  active: boolean | null
  unapplied_changes: boolean
  compared_with: Baseline
  server_now_ms: number
}

export type FwApplyResult =
  | { result: 'applied'; change_id: number; deadline_ms: number; checks: Check[] }
  | { result: 'failed'; stage: ApplyStage; message: string; checks: Check[]; rolled_back: boolean }

export type FwInterfaces = { interfaces: string[]; wan_ifaces: string[]; lan_members: string[]; lan_net: string | null }

type SavedConfig = { config: FirewallConfig | null; suggested: FirewallConfig; revision: string | null }
export const getConfig = () => api<SavedConfig>('GET', '/api/firewall/config')
export const getInterfaces = () => api<FwInterfaces>('GET', '/api/firewall/interfaces')
export const getStatus = () => api<FwStatus>('GET', '/api/firewall/status')
type Count = { packets: number; bytes: number }
export type RuleTotals = { input: Count; forward: Count; dnat: Count; seconds: number }
export type RuleRow = Count & {
  chain: 'input' | 'forward' | 'prerouting' | 'postrouting'
  tag: string
  idle: boolean
  today: Count
  week: Count
}
export type RuleReport = {
  enabled: boolean
  simulated: boolean
  at: number
  write_error: boolean
  hours: RuleTotals[]
  days: RuleTotals[]
  rows: RuleRow[]
}
export const getRuleStats = () => api<RuleReport>('GET', '/api/firewall/rule-stats')
export const preview = (cfg: FirewallConfig) => api<FwPreview>('POST', '/api/firewall/preview', cfg)
export const save = (cfg: FirewallConfig) => api<{ issues: Issue[]; revision: string }>('POST', '/api/firewall/save', cfg)
export const apply = (revision: string | null, password: string) =>
  api<FwApplyResult>('POST', '/api/firewall/apply', { acknowledge_risk: true, revision, password })
export const confirm = (change_id: number) => api<{ ok: true }>('POST', '/api/firewall/confirm', { change_id })
export const rollbackNow = (change_id: number) => api<{ ok: true }>('POST', '/api/firewall/rollback-now', { change_id })
