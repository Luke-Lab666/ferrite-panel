// 网口规划只保留在当前登录页面内，不写入 URL、浏览器存储或已保存配置。
import { createContext } from 'svelte'
import type { Mode } from './wan'

export type PortPlan = {
  management: string
  wan: string
  mode: Mode
  lan: string[]
}
export type Guide = { plan?: PortPlan }
export const [guide, setGuide] = createContext<Guide>()
export const modes: Record<Mode, string> = { dhcp: 'DHCP', static: '静态 IP', pppoe: 'PPPoE 拨号' }

export function planIssue(plan: PortPlan, interfaces: string[]): string {
  const ports = [plan.management,plan.wan,...plan.lan]
  if (!plan.management || !plan.wan || !plan.lan.length) return '请分别选择管理口、上网口和至少一个局域网口。'
  if (new Set(ports).size !== ports.length) return '同一网口不能同时承担多个角色。'
  if (ports.some(name => !interfaces.includes(name))) return '网口清单有变化，请重新核对接线。'
  if (plan.lan.length > 8) return '局域网最多选择 8 个网口。'
  return ''
}
