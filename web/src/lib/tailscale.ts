import { api } from './api'
import type { PendingInfo, LastOutcome, ChangeModule, Check } from './wan'

export type Prefs = {
  accept_dns: boolean
  accept_routes: boolean
  routes: string[]
  advertise_exit: boolean
  exit_node: string | null
  allow_lan: boolean
}
export type Draft = { prefs: Prefs; revision: string }
export type Peer = {
  name: string
  os: string
  ips: string[]
  online: boolean | null
  last_seen: string | null
  link: 'direct' | 'derp' | 'peer_relay' | 'offline' | 'unknown'
  exit_option: boolean
  selected: boolean
}
export type Status = {
  live: {
    installed: boolean
    service: { running: boolean; enabled: boolean } | null
    backend: string
    version: string
    local: Peer | null
    peers: Peer[]
    prefs: Prefs | null
    approved: string[] | null
    exit_approved: boolean | null
  }
  lan: string | null
  remote: boolean
  pending: PendingInfo | null
  other_pending: ChangeModule | null
  busy: boolean
  last: LastOutcome | null
  server_now_ms: number
}
export const actions = { start: '启动', stop: '停止', restart: '重启', enable: '开启自启', disable: '关闭自启' }
export type Action = keyof typeof actions
export const links = { direct: '直连', derp: 'DERP 中继', peer_relay: '设备中继', offline: '离线', unknown: '未知' }
export const states: Record<string, string> = {
  Running: '已登录', Starting: '连接中', NeedsLogin: '需要登录', NeedsMachineAuth: '等待设备审批',
  Stopped: '已断开', Unavailable: '暂不可用', NoState: '未初始化', InUseOtherUser: '其他用户正在使用',
}
export type Preview = { preview_id: string | null; diff: string; checks: Check[] }

const base = '/api/tailscale/'
type Summary = { installed: boolean; running: boolean | null; online: boolean | null; backend: string }
export async function connectionSummary() {
  const s = await api<Summary>('GET', base + 'summary')
  if (!s.installed) return { label:'未安装', attention:false }
  if (s.running === false) return { label:'已停止', attention:true }
  if (s.backend === 'Running') {
    if (s.online == null) return { label:states.Running, attention:false }
    return { label:s.online ? '已连接' : '离线', attention:!s.online }
  }
  return { label:states[s.backend] ?? '未知', attention:s.backend !== 'Starting' }
}
export async function connectionLabel() {
  return (await connectionSummary()).label
}
export const getStatus = () => api<Status>('GET', base + 'status')
export const getDraft = () => api<Draft | null>('GET', base + 'config')
export const save = (prefs: Prefs, revision?: string) => api<Draft>('POST', base + 'save', { prefs, revision })
export const preview = (action?: Action, revision?: string) => api<Preview>('POST', base + 'preview', { action, revision })
export const apply = (preview_id: string) =>
  api<{ status: 'applied' | 'failed'; checks: Check[]; message?: string; rolled_back?: boolean }>(
    'POST', base + 'apply', { preview_id, acknowledge_risk: true })
export const decide = (keep: boolean, change_id: number) =>
  api('POST', base + (keep ? 'confirm' : 'rollback-now'), { change_id })
export const account = (action: 'login' | 'logout') =>
  api<{ login_url: string | null }>('POST', base + 'account', { action, acknowledge_risk: true })

export function exitIP(peer: Peer) {
  return peer.ips.find(ip => !ip.includes(':')) ?? peer.ips[0]
}
