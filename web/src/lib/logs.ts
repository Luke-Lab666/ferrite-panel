// 日志：审计日志、系统日志、journald 占用上限 的类型与接口调用
import { api, ApiError } from './api'
import type { ApplyStage, Baseline, ChangeModule, Check, FileDiff, Issue, LastOutcome, PendingInfo } from './wan'

// ───────── 审计日志 ─────────

export type AuditItem = {
  id: number
  /** 秒 */
  ts: number
  actor: string | null
  action: string
  /** 中文说明 */
  text: string
  category: 'auth' | 'config' | 'apply' | 'system'
  result: 'ok' | 'fail' | 'rollback'
  module: string | null
  ip: string | null
  detail: string | null
}

export const CATEGORY_TEXT: Record<string, string> = { auth: '登录与账号', config: '配置保存', apply: '应用与回滚', system: '系统' }
export const RESULT_TEXT: Record<string, string> = { ok: '成功', fail: '失败', rollback: '已回滚' }
export const AUDIT_MODULE_TEXT: Record<string, string> = { wan: 'WAN', lan: 'LAN', firewall: '防火墙', dns: 'DNS', journald: '日志上限', ddns: 'DDNS', bark: 'Bark 通知', ipv6: 'IPv6', tailscale: 'Tailscale', nas: '数据卷与共享', docker: '应用与容器' }

export type AuditFilter = {
  from_ms?: number
  to_ms?: number
  category?: string
  result?: string
  module?: string
  actor?: string
  q?: string
}

/** 去掉空值，拼成查询串 */
export function qs(params: Record<string, string | number | undefined | null>): string {
  const p = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') p.set(k, String(v))
  }
  return p.toString()
}

export const getAudit = (f: AuditFilter, before_id?: number, limit = 50) =>
  api<{ items: AuditItem[]; next_before_id: number | null }>('GET', `/api/logs/audit?${qs({ ...f, before_id, limit })}`)

// ───────── 系统日志 ─────────

export type LogSource = 'panel' | 'agent' | 'dnsmasq' | 'pppoe' | 'network' | 'firewall' | 'ipv6' | 'kernel'
export const SOURCES: { id: LogSource; label: string }[] = [
  { id: 'pppoe', label: 'PPPoE 拨号（pppd）' },
  { id: 'dnsmasq', label: 'DHCP / DNS（dnsmasq）' },
  { id: 'network', label: '网络（systemd-networkd，含 IPv6 前缀委派）' },
  { id: 'ipv6', label: 'IPv6 路由通告（radvd）' },
  { id: 'firewall', label: '防火墙开机加载' },
  { id: 'kernel', label: '内核' },
  { id: 'agent', label: 'Ferrite agent' },
  { id: 'panel', label: 'Ferrite 面板' },
]
export const PRIORITY_TEXT = ['紧急', '警报', '严重', '错误', '警告', '注意', '信息', '调试']

export type JournalEntry = { ts_us: number; priority: number; ident: string; pid: number | null; message: string; cursor: string }

export type SystemFilter = { source: LogSource; priority: number; q?: string; since_ms?: number; until_ms?: number }

export const getSystem = (f: SystemFilter, before_us?: number) =>
  api<{ entries: JournalEntry[]; truncated: boolean; next_before_us: number | null }>(
    'GET',
    `/api/logs/system?${qs({ ...f, before_us, limit: 200 })}`,
  )

export const streamUrl = (f: SystemFilter, cursor?: string) =>
  `/api/logs/system/stream?${qs({ source: f.source, priority: f.priority, q: f.q, cursor })}`

// ───────── 导出 ─────────

/** 下载导出文件；失败时把后端的中文提示抛出来（不跳转页面） */
export async function download(url: string): Promise<void> {
  let resp: Response
  try {
    resp = await fetch(url, { credentials: 'same-origin' })
  } catch {
    throw new ApiError(0, 'network', '无法连接后端，请检查 panel 是否在运行')
  }
  if (!resp.ok) {
    const data = await resp.json().catch(() => null)
    throw new ApiError(resp.status, data?.error ?? 'unknown', data?.message ?? `导出失败（${resp.status}）`)
  }
  const name = /filename="([^"]+)"/.exec(resp.headers.get('content-disposition') ?? '')?.[1] ?? 'ferrite-export.txt'
  const blob = await resp.blob()
  const a = document.createElement('a')
  a.href = URL.createObjectURL(blob)
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(a.href), 1000)
}

export const tzOffset = () => -new Date().getTimezoneOffset()

// ───────── journald 占用上限 ─────────

export type JournaldConfig = { max_use_mb: number | null }

export type JournaldStatus = {
  agent_available: boolean
  agent_busy: boolean
  pending: PendingInfo | null
  other_pending: ChangeModule | null
  last: LastOutcome | null
  has_saved: boolean
  has_applied: boolean
  current_mb: number | null
  usage_bytes: number | null
  persistent: boolean | null
  unapplied_changes: boolean
  compared_with: Baseline
  server_now_ms: number
}

export type JournaldPreview = {
  issues: Issue[]
  diff: FileDiff[]
  diff_base: Baseline
  checks: Check[]
  agent_available: boolean
  agent_error: string | null
}

export type JournaldApplyResult =
  | { result: 'applied'; change_id: number; deadline_ms: number; checks: Check[] }
  | { result: 'failed'; stage: ApplyStage; message: string; checks: Check[]; rolled_back: boolean }

const J = '/api/logs/journald'
export const jGetConfig = () =>
  api<{ config: JournaldConfig | null; suggested: JournaldConfig; revision: string | null }>('GET', `${J}/config`)
export const jGetStatus = () => api<JournaldStatus>('GET', `${J}/status`)
export const jPreview = (c: JournaldConfig) => api<JournaldPreview>('POST', `${J}/preview`, c)
export const jSave = (c: JournaldConfig) => api<{ issues: Issue[]; revision: string }>('POST', `${J}/save`, c)
export const jApply = (revision: string | null, password: string) =>
  api<JournaldApplyResult>('POST', `${J}/apply`, { acknowledge_risk: true, revision, password })
export const jConfirm = (change_id: number) => api<{ ok: true }>('POST', `${J}/confirm`, { change_id })
export const jRollback = (change_id: number) => api<{ ok: true }>('POST', `${J}/rollback-now`, { change_id })

/** datetime-local 输入框的值 → 毫秒；空 → undefined */
export const localToMs = (v: string) => (v ? new Date(v).getTime() : undefined)

export const fmtTime = (ms: number) => new Date(ms).toLocaleString('zh-CN', { hour12: false })

// 旧审计记录可能只提供操作代号。界面补充可读文案，原记录和导出保持原样。
const changeActions: Record<string, string> = {
  saved: '保存配置', apply_requested: '发起应用', applied_pending: '已应用，等待确认',
  apply_failed: '应用失败', apply_confirmed: '变更已确认生效', rollback_manual: '已立即回滚',
  rollback_timeout: '超时未确认，已自动回滚', rollback_interrupted: '应用中断，已自动回滚',
  apply_not_completed: '应用未完成', confirm_clicked: '点击确认', rollback_clicked: '点击立即回滚',
}

export function auditTitle(item: AuditItem) {
  if (item.text !== item.action) return item.text
  const match = /^(routing|guest)_(.+)$/.exec(item.action)
  if (!match || !Object.hasOwn(changeActions,match[2])) return item.text
  return (match[1] === 'routing' ? '静态与策略路由' : '访客网络') + ' · ' + changeActions[match[2]]
}
