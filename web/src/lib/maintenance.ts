import { api } from './api'
import type { HostInfo } from './live.svelte'

export const repeats = { once: '仅一次', daily: '每 24 小时', weekly: '每 7 天' }
export const outcomes = {
  skipped: '已错过，未执行', blocked: '安全检查拦截', failed: '系统拒绝或超时',
  requested: '已请求系统重启', simulated: '已模拟执行', cancelled: '已取消',
}
export type Schedule = { at: number; repeat: keyof typeof repeats }
export type Plan = {
  state: {
    revision: number
    next: Schedule | null
    last: { at: number; outcome: keyof typeof outcomes } | null
  }
  simulated: boolean
}
export type Port = {
  name: string
  state: string
  speed_mbps: number | null
  duplex: 'full' | 'half' | null
  mtu: number | null
  rx_errors: number | null
  tx_errors: number | null
  rx_dropped: number | null
  tx_dropped: number | null
}
type Hardware = {
  host: HostInfo
  sample: { cpu: number; memory: number | null; temperature: number | null; uptime: number; load: number[] } | null
  storage: { capacity: number; available: number } | null
  ports: Port[]
  timezone: string | null
  frequency_mhz: number | null
  ntp: boolean | null
  synchronized: boolean | null
  server_now: number
}
export type Status = { hardware: Hardware; reboot: Plan | null; secure: boolean; remote: boolean }
const base = '/api/maintenance/'
export const read = () => api<Status>('GET', base + 'status')
export const wake = (mac: string, password: string) =>
  api<{ simulated: boolean }>('POST', base + 'wake', { mac, password, acknowledge: true })
export const schedule = (next: Schedule | null, revision: number, password: string) =>
  api<Plan>('POST', base + 'reboot', { action: next ? 'schedule' : 'cancel', next, revision, password, acknowledge: true })

export async function download() {
  const result = await api<{ format: number }>('GET', base + 'diagnostics')
  if (result?.format !== 1) throw new Error('未收到可用的诊断摘要。')
  const url = URL.createObjectURL(new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' }))
  const link = document.createElement('a')
  link.href = url
  link.download = 'ferrite-diagnostics-' + Date.now() + '.json'
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 30000)
}
