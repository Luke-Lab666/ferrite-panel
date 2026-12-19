import { api } from './api'

export const modules = {
  wan: 'WAN', lan: 'LAN / DHCP', dns: 'DNS', firewall: '防火墙', ipv6: 'IPv6',
  journald: '日志上限', tailscale: 'Tailscale', tls: 'HTTPS', ddns: '动态 DNS', bark: 'Bark 通知',
}
export const kinds = { manual: '手动备份', automatic: '自动备份', imported: '文件导入', previous: '恢复前快照' }
export type Module = keyof typeof modules
export type Item = {
  id: number
  created_at: number
  version: string
  kind: keyof typeof kinds
  modules: Module[]
  bytes: number
}
export type Catalog = { automatic: boolean; items: Item[]; secure: boolean; version: string }
export type Preview = {
  module: Module
  changed: boolean
  current: string | null
  target: string
  fields: string[]
  notice: string
  token: string | null
}

const base = '/api/backups/'
export const list = () => api<Catalog>('GET', base + 'list')
export const create = () => api<{ id: number }>('POST', base + 'create')
export const policy = (enabled: boolean) => api('POST', base + 'policy', { enabled })
export const preview = (id: number, module: Module) => api<Preview>('POST', base + 'preview', { id, module })
export const restore = (token: string, password: string, acknowledge: boolean) =>
  api<{ previous: number | null }>('POST', base + 'restore', { token, password, acknowledge })
export const remove = (id: number, password: string) => api('POST', base + 'delete', { id, password })
export async function upload(file: File, password: string, passphrase: string) {
  if (!file.size || file.size > 1_400_000) throw new Error('请选择小于 1.4 MB 的 Ferrite 加密备份。')
  return api<{ id: number }>('POST', base + 'import', { file: await file.text(), password, passphrase })
}

export async function download(id: number, password: string, passphrase: string) {
  const result = await api<{ file: string }>('POST', base + 'export', { id, password, passphrase })
  if (!result.file?.startsWith('FERRITE1.')) throw new Error('未收到有效的加密文件。')
  const url = URL.createObjectURL(new Blob([result.file], { type: 'application/octet-stream' }))
  const a = document.createElement('a')
  a.href = url
  a.download = 'ferrite-config-' + id + '-' + Date.now() + '.ferrite'
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 30000)
}

const fields: Record<string, string> = {
  mode: '模式', iface: '网口', use_dns: '上游 DNS', send_hostname: '主机名上报', username: '拨号账号',
  password: '拨号密码', mtu: 'MTU', service_name: '服务名称', use_peer_dns: '运营商 DNS', modem: '光猫管理',
  address: '地址', gateway: '网关', dns: 'DNS', members: '网桥成员', dhcp: 'DHCP 设置', enabled: '启用状态',
  domain: '域名', router_name: '路由器名称', upstream_mode: '上游模式', fallback: '备用解析', servers: '上游地址',
  records: '解析记录', trusted_ifaces: '信任网口', allow_wan_ping: '外网 Ping', forwards: '端口转发',
  open_ports: '开放端口', forward_ifaces: '允许转发网口', forward_ifaces_dns: '转发网口 DNS', force_lan_dns: '强制 DNS',
  subnet_id: '子网编号', pd_prefix_len: '委派前缀长度', ula_prefix: 'ULA 前缀', devices: '设备配置',
  max_use_mb: '日志占用上限', accept_dns: '接受 DNS', accept_routes: '接受路由', routes: '发布网段',
  advertise_exit: '提供出口', exit_node: '出口节点', allow_lan: '本地访问', port: '端口', acme: '证书申请设置',
  entries: '域名记录', interval_min: '更新间隔', v4_query: 'IPv4 查询地址', v6_query: 'IPv6 查询地址',
}
export const fieldName = (key: string) => fields[key] ?? key
