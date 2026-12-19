import { api } from './api'

export type Target = { name: string; sequence: number }
export const usage = {
  root: '系统根目录', boot: '启动分区', swap: '交换空间', system: '系统目录', mounted: '已挂载', unmounted: '未见挂载',
}
export type Volume = {
  name: string
  kind: string
  depth: number
  size: number
  read_only: boolean
  filesystem: string | null
  usage: keyof typeof usage
  space: { total: number; used: number; available: number } | null
}
export type Disk = {
  name: string
  model: string | null
  transport: string | null
  rotational: boolean | null
  removable: boolean
  read_only: boolean
  size: number
  system: boolean
  volumes: Volume[]
  target: Target | null
}
export type Inventory = { disks: Disk[]; root_known: boolean; smartctl: boolean; simulated: boolean; at: number }
export const health = {
  passed: ['检测通过', '本次读取未发现 SMART 告警。'],
  warning: ['需要关注', '部分指标或历史记录出现异常。建议核对备份和厂商诊断结果。'],
  failed: ['健康异常', '设备报告故障或关键属性越限。请优先保护重要数据并排查磁盘。'],
  standby: ['待机中', '已跳过本次读取，可在磁盘正常工作时重试。'],
  unsupported: ['已跳过', '无法核实电源状态，已停止读取以保护休眠磁盘。'],
  unknown: ['无法判定', '设备返回的信息不足，无法判断健康状态。'],
} as const
export type Smart = {
  at: number
  simulated: boolean
  health: keyof typeof health
  celsius: number | null
  hours: number | null
  cycles: number | null
  reallocated: number | null
  pending: number | null
  uncorrectable: number | null
  wear: number | null
  spare: number | null
  media_errors: number | null
  critical_warning: number | null
}
export const getDisks = () => api<Inventory>('GET', '/api/storage/disks')
export const readSmart = (target: Target) => api<Smart>('POST', '/api/storage/smart', target)
