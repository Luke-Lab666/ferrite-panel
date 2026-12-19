import {
  Bell, BookOpen, BrickWall, ChartNoAxesCombined, Earth, Fingerprint, Globe, LayoutDashboard, LockKeyhole,
  MonitorSmartphone, Network, Orbit, ScrollText, Settings, ShieldCheck, Waypoints, Blocks, UsersRound, HardDrive, Boxes,
} from '@lucide/svelte'

// 侧栏、手机菜单、设置索引和浏览器历史共用同一份路由定义。
export const modules = {
  wan: { label: '互联网', description: 'WAN · 拨号与上网方式', icon: Globe, load: () => import('./Wan.svelte') },
  lan: { label: '局域网', description: 'LAN · 网桥与 DHCP', icon: Network, load: () => import('./Lan.svelte') },
  guest: { label: '访客网络', description: 'VLAN · 地址池与访问隔离', icon: ShieldCheck, load: () => import('./Guest.svelte') },
  routing: { label: '静态与策略路由', description: 'IPv4 · 下游网关与来源分流', icon: Waypoints, load: () => import('./Routing.svelte') },
  ipv6: { label: 'IPv6', description: '前缀委派与路由通告', icon: Waypoints, load: () => import('./Ipv6.svelte') },
  dns: { label: 'DNS', description: '域名解析与上游服务', icon: BookOpen, load: () => import('./Dns.svelte') },
  ddns: { label: '动态 DNS', description: 'DDNS · 域名与地址同步', icon: Earth, load: () => import('./Ddns.svelte') },
  tailscale: { label: 'Tailscale', description: '连接、服务与子网路由', icon: Orbit, load: () => import('./Tailscale.svelte') },
  bark: { label: '通知', description: 'Bark · 设备与事件订阅', icon: Bell, load: () => import('./Bark.svelte') },
  firewall: { label: '防火墙', description: '访问规则与端口转发', icon: BrickWall, load: () => import('./Firewall.svelte') },
  https: { label: 'HTTPS', description: '管理域名与证书', icon: LockKeyhole, load: () => import('./HttpsCard.svelte') },
  access: { label: '账号与权限', description: '只读账号与访问来源', icon: UsersRound, load: () => import('./Access.svelte') },
  account: { label: '账号安全', description: '登录会话、Passkey 与恢复码', icon: Fingerprint, load: () => import('./Account.svelte') },
} as const

export type ModuleId = keyof typeof modules
export const groups = {
  network: ['wan', 'lan', 'guest', 'routing', 'ipv6', 'dns'],
  services: ['ddns', 'tailscale', 'bark'],
  security: ['firewall', 'https', 'account', 'access'],
} as const satisfies Record<string, readonly ModuleId[]>
export type GroupId = keyof typeof groups
export const groupIds = Object.keys(groups) as GroupId[]
export const sections = [
  { title: '监控', items: [
    { id: 'overview', label: '总览', icon: LayoutDashboard },
    { id: 'devices', label: '设备', icon: MonitorSmartphone },
    { id: 'traffic', label: '流量', icon: ChartNoAxesCombined },
  ] },
  { title: '配置', items: [
    { id: 'network', label: '网络', icon: Network },
    { id: 'services', label: '服务', icon: Blocks },
    { id: 'security', label: '安全', icon: ShieldCheck },
  ] },
  { title: '管理', items: [
    { id: 'apps', label: '应用', icon: Boxes },
    { id: 'storage', label: '存储', icon: HardDrive },
    { id: 'logs', label: '日志', icon: ScrollText },
    { id: 'system', label: '系统', icon: Settings },
  ] },
] as const
type NavTab = (typeof sections)[number]['items'][number]
export const tabs = sections.flatMap<NavTab>(section => section.items)
export const shortcuts: readonly string[] = ['overview', 'devices', 'network', 'apps']
export const moreTabs = tabs.filter(tab => !shortcuts.includes(tab.id))

export const settingsGroups = {
  network: [
    { title: '连接方式', items: ['wan', 'lan', 'ipv6'] },
    { title: '网络管理', items: ['guest', 'routing', 'dns'] },
  ],
  services: [
    { title: '域名与远程访问', items: ['ddns', 'tailscale'] },
    { title: '消息通知', items: ['bark'] },
  ],
  security: [
    { title: '访问保护', items: ['firewall', 'https'] },
    { title: '身份与权限', items: ['account', 'access'] },
  ],
} as const satisfies Record<GroupId, { title:string; items:readonly ModuleId[] }[]>

export type TabId = (typeof tabs)[number]['id']
export type View = TabId | ModuleId | 'backups' | 'maintenance' | 'nas' | 'setup' | 'help' | 'router'
export function route(hash: string): View {
  const id = hash.slice(1)
  if (id === 'setup' || id.startsWith('setup/')) return 'setup'
  if (id === 'help' || id === 'router') return id
  if (id === 'backups' || id === 'maintenance' || id === 'nas') return id
  if (Object.hasOwn(modules, id)) return id as ModuleId
  return tabs.find(t => t.id === id)?.id ?? 'overview'
}
export function groupOf(view: View): GroupId | undefined {
  if (view === 'router') return 'network'
  return groupIds.find(k => k === view || groups[k].some(id => id === view))
}
export function settingsFor(id: GroupId) {
  return tabs.find(t => t.id === id)!
}
