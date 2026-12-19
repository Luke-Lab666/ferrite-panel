// WAN 配置相关的类型与接口调用
import { api } from './api'

/** 光猫管理通道的地址获取方式 */
export type ModemAccess = { mode: 'dhcp' } | { mode: 'static'; address: string }

export type WanConfig =
  | { mode: 'dhcp'; iface: string; use_dns: boolean; send_hostname: boolean }
  | { mode: 'static'; iface: string; address: string; gateway: string; dns: string[] }
  | {
      mode: 'pppoe'
      iface: string
      username: string
      password: string
      mtu: number
      service_name: string | null
      use_peer_dns: boolean
      /** 光猫管理通道：拨号网卡同时拿一个光猫网段的地址（后端没开时不返回这个字段） */
      modem?: ModemAccess | null
    }

export type Mode = WanConfig['mode']

export type Issue = { level: 'error' | 'warning'; message: string }
export type Check = { name: string; outcome: 'pass' | 'fail' | 'skipped'; detail: string }
export type FileDiff = { file: string; diff: string }

export type Preview = {
  issues: Issue[]
  diff: FileDiff[]
  /** disk：和磁盘上的真实文件比；panel_record：agent 不在线，和面板记录的上次生效配置比 */
  diff_base: Baseline
  checks: Check[]
  agent_available: boolean
  agent_error: string | null
}

export type Baseline = 'disk' | 'panel_record'
/** 变更属于哪个模块：agent 同一时间只允许一个待确认变更，不分模块 */
export type ChangeModule = 'wan' | 'lan' | 'firewall' | 'dns' | 'journald' | 'ipv6' | 'tailscale' | 'policy' | 'guest' | 'routing' | 'nas' | 'docker'
export const MODULE_TEXT: Record<ChangeModule, string> = { wan: 'WAN', lan: 'LAN', firewall: '防火墙', dns: 'DNS', journald: '日志上限', ipv6: 'IPv6', tailscale: 'Tailscale', policy: '设备策略', guest: '访客网络', routing: '静态与策略路由', nas: '数据卷与共享', docker: '应用与容器' }
export type PendingInfo = {
  change_id: number
  request_id: number
  applied_at_ms: number
  deadline_ms: number
  module: ChangeModule
}
export type LastOutcome = {
  change_id: number
  at_ms: number
  request_id: number
  kind: OutcomeKind
  module: ChangeModule
  /** 回滚类结局：文件和服务是否完全恢复；false 时要提示用户人工检查 */
  clean: boolean
}
export type OutcomeKind = 'confirmed' | 'rolled_back_timeout' | 'rolled_back_manual' | 'rolled_back_interrupted'

export type WanStatus = {
  agent_available: boolean
  /** agent 正在执行应用/确认/回滚（比如另一个标签页刚点了应用） */
  agent_busy: boolean
  pending: PendingInfo | null
  /** 别的模块（比如 LAN）正在等确认：此时本模块不能应用 */
  other_pending: ChangeModule | null
  last: LastOutcome | null
  has_saved: boolean
  has_applied: boolean
  unapplied_changes: boolean
  compared_with: Baseline
  server_now_ms: number
  /** 内核里已有 Ferrite 防火墙表（默认拒绝入站）；仅 WAN 状态接口返回 */
  firewall_active?: boolean
}

export type ApplyStage = 'preflight' | 'write' | 'activate' | 'health'

export type ApplyResult =
  | { result: 'applied'; change_id: number; deadline_ms: number; checks: Check[] }
  | { result: 'failed'; stage: ApplyStage; message: string; checks: Check[]; rolled_back: boolean }

export const STAGE_TEXT: Record<ApplyStage, string> = {
  preflight: '预检',
  write: '写入配置文件',
  activate: '让配置生效',
  health: '应用后检查服务状态',
}

export type SavedConfig = { config: WanConfig | null; password_set: boolean; revision: string | null }
export const getConfig = () => api<SavedConfig>('GET', '/api/wan/config')
export const getInterfaces = () => api<string[]>('GET', '/api/wan/interfaces')
export const getStatus = () => api<WanStatus>('GET', '/api/wan/status')
export const preview = (cfg: WanConfig) => api<Preview>('POST', '/api/wan/preview', cfg)
export const save = (cfg: WanConfig) => api<{ issues: Issue[]; revision: string }>('POST', '/api/wan/save', cfg)
/** revision：用户预览时看到的已保存配置版本号；期间被别处改过，后端会拒绝 */
export const apply = (revision: string | null, password: string, without_firewall = false) =>
  api<ApplyResult>('POST', '/api/wan/apply', { acknowledge_risk: true, revision, password, without_firewall })
/** 必须指明是哪一次变更，迟到的请求不会误伤后来的变更 */
export const confirm = (change_id: number) => api<{ ok: true }>('POST', '/api/wan/confirm', { change_id })
export const rollbackNow = (change_id: number) => api<{ ok: true }>('POST', '/api/wan/rollback-now', { change_id })
