import { deviceName, overview, presence } from './traffic'
import { getConfig, getLeases, getStatus } from './lan'
import { getStatus as getTailscale, links, states } from './tailscale'
import { deviceIcon } from './deviceIcon'

export type Source = 'lan' | 'tailscale'
export type Device = {
  id: string
  name: string
  addresses: string[]
  identifier: string
  state: string
  info: string
  last?: string | null
  activity?: string
  nameSource?: string
  alias?: string
  hostname?: string | null
  vendor?: string
  icon: ReturnType<typeof deviceIcon>
}

export function leaseTime(expires: number, now: number) {
  if (expires === 0) return '永久'
  const seconds = Math.floor(expires-now)
  if (seconds <= 0) return '已过期'
  return [Math.floor(seconds/3600),Math.floor(seconds/60)%60,seconds%60]
    .map(value=>String(value).padStart(2,'0')).join(':')
}

export async function loadDevices(source: Source): Promise<{ rows: Device[]; note: string }> {
  if (source === 'tailscale') {
    const { live } = await getTailscale()
    const note = !live.installed ? '未检测到 Tailscale 客户端' : live.backend !== 'Running'
      ? states[live.backend] ?? '状态未知' : ''
    return {
      note,
      rows: live.peers.map(p => ({
        id: JSON.stringify([p.ips, p.name]), name: p.name || '未命名节点', addresses: p.ips, identifier: p.os || '—',
        state: p.online == null ? '未知' : p.online ? '在线' : '离线', info: links[p.link] ?? '未知',
        last: p.last_seen, icon: deviceIcon(p.name + ' ' + p.os),
      })),
    }
  }
  const [result, config, status, report] = await Promise.all([
    getLeases(), getConfig().catch(() => null), getStatus().catch(() => null), overview().catch(() => null),
  ])
  const stats = new Map(report?.rows.map(r => [r.mac.toLowerCase(), r]))
  const synced = !!(config?.config && status?.agent_available && status.has_applied && !status.unapplied_changes && !status.pending)
  const fixed = new Map(config?.config?.dhcp.static_leases.map(l => [l.mac.toLowerCase(), l]))
  return {
    note: synced ? '' : '静态分配与生效配置尚未核实，暂不标注分配方式。',
    rows: result.leases.map(l => {
      const pin = fixed.get(l.mac.toLowerCase())
      const stat = stats.get(l.mac.toLowerCase())
      const fixedName = synced && pin?.ip === l.ip ? pin.hostname : ''
      const { name, source:nameSource } = deviceName(stat ?? {mac:l.mac,alias:'',hostname:null}, {
        ip:l.ip, hostname:l.hostname, fixed:fixedName,
      })
      return {
        id: l.mac + '/' + l.ip, name, nameSource, addresses: [l.ip], identifier: l.mac,
        alias:stat?.alias, hostname:l.hostname, vendor:stat?.vendor,
        state: !synced ? '未核实' : pin ? pin.ip === l.ip ? '固定' : '待续租' : '动态',
        info: leaseTime(l.expires_unix, result.server_now_unix), icon: deviceIcon(l.hostname || name),
        activity: presence(stat?.online ?? null),
      }
    }),
  }
}
