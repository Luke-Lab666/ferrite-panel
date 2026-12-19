import { api } from './api'
export type Pair = { up: number; down: number }
export type Station = {
  mac: string
  alias: string
  hostname: string | null
  named_lease?: boolean
  reservation?: { ip: string; hostname: string }
  vendor?: string
  online: boolean | null
  last_seen: number | null
  addresses: string[]
  port: string | null
  today: Pair
  month: Pair
  rate: Pair | null
}
export type Report = {
  date: string
  wan: string | null
  last: number | null
  fresh: boolean
  truncated: boolean
  storage_error: boolean
  rows: Station[]
}
export type History = {
  days: Record<string, Pair>
  months: Record<string, Pair>
  events: { at: number; online: boolean }[] | null
}
export type Echo = { sent: number; received: number; avg_ms: number | null }
export type Measurement = {
  at: number
  speed: boolean
  dns_ms: number | null
  has_a: boolean
  has_aaaa: boolean
  ipv4: Echo | null
  ipv6: Echo | null
  down_bps: number | null
  up_bps: number | null
}

const base = '/api/traffic/'
export const overview = () => api<Report>('GET', base + 'status')
export const history = (mac: string | null) => api<History>('POST', base + 'history', { mac })
export const rename = (mac: string, alias: string, previous: string) => api<{alias:string}>('POST', base + 'alias', {mac, alias, previous})
export const clear = (password: string) => api('POST', base + 'clear', { password, acknowledge: true })
export const checks = () => api<Measurement[]>('GET', base + 'quality')
export const test = (speed: boolean) => api<Measurement>('POST', base + 'quality', {speed, acknowledge:true})
type Identity = Pick<Station,'mac'|'alias'|'hostname'|'named_lease'|'reservation'|'vendor'>
export function deviceName(row: Identity, lease?: {ip:string; hostname:string|null; fixed?:string}) {
  if (row.mac === 'unassigned') return { name:'未归属', source:'' }
  if (row.alias) return { name:row.alias, source:'手动别名' }
  const current = lease ? lease.hostname : row.named_lease !== false && row.hostname
  if (current) return { name:current, source:'DHCP 租约' }
  const pin = lease?.fixed || (!lease || row.reservation?.ip === lease.ip ? row.reservation?.hostname : '')
  if (pin) return { name:pin, source:'静态分配' }
  if (row.hostname) return { name:row.hostname, source:'同一 MAC 的历史名称' }
  const suffix = row.mac.slice(-8).replaceAll(':','').toUpperCase()
  const local = (parseInt(row.mac.slice(0,2),16) & 2) !== 0
  if (!local && row.vendor) return { name:row.vendor+' · '+suffix, source:'网卡厂商与 MAC 尾号' }
  return { name:(local?'私有地址设备':'局域网设备')+' · '+suffix, source:'MAC 尾号，未上报名称' }
}
export const display = (row: Station) => deviceName(row).name
export const presence = (online: boolean | null) => online == null ? '未知' : online ? '在线' : '推测离线'
export const clock = (at: number) => new Date(at * 1000).toLocaleString('zh-CN', { hour12:false })
export type Point = { at: number; interface: string | null; carrier: boolean | null; errors: number | null; drops: number | null }
export const links = () => api<Point[]>('GET', base + 'link')
