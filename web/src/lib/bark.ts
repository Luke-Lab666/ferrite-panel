import { api } from './api'

export const events = {
  wan: 'WAN 断线与恢复',
  ipv4: '公网 IPv4 变化',
  ipv6: 'IPv6 前缀变化',
  ddns: 'DDNS 失败与恢复',
  rollback: '配置自动回滚',
  login: '登录失败触发限速',
  passkey: '新增 Passkey',
  agent: 'Agent 离线与恢复',
  quota: '设备流量达到配额',
  resources: 'CPU、内存、温度、磁盘空间告警与恢复',
  tailscale: 'Tailscale 服务、授权、离线、状态读取异常与恢复',
  docker: 'Docker 服务及受管容器异常与恢复',
  certificate: '站点证书到期、校验异常与恢复（仅可信代理模式）',
}

export type Topic = keyof typeof events
export const topics = Object.keys(events) as Topic[]
export const lengths = { AES128: 16, AES192: 24, AES256: 32 } as const
export type Encryption = {
  algorithm: keyof typeof lengths
  mode: 'GCM' | 'CBC' | 'ECB'
  encryption_key: string
}
export type Device = {
  name: string
  server: string
  device_key: string
  events: Topic[]
  show_addresses: boolean
  encryption?: Encryption
}

export function canKeep(device: Device, previous?: Device) {
  return !device.device_key && !!device.encryption && !!previous?.encryption
    && device.encryption.algorithm === previous.encryption.algorithm
    && device.encryption.mode === previous.encryption.mode
}

export function keyProblem(device: Device, previous?: Device) {
  const encryption = device.encryption
  if (!encryption) return ''
  const key = encryption.encryption_key
  const size = lengths[encryption.algorithm]
  if (!key && canKeep(device,previous)) return ''
  if (key && key === device.device_key) return '请使用独立的加密密钥，不能与设备 Key 相同。'
  if (key.length !== size || !/^[!-~]+$/.test(key)) return '请输入 '+size+' 位可见 ASCII 字符，不含空格。'
  return ''
}

export type Config = { enabled: boolean; devices: Device[]; revision?: string }
export type History = {
  id: number
  at_ms: number
  device: string
  title: string
  summary: string
  attempts: number
  due: number | null
  result: string
}

export const getConfig = () => api<Config>('GET', '/api/bark/config')
export const save = (cfg: Config) => api<Config>('POST', '/api/bark/save', cfg)
export const test = (name: string, revision?: string) => api<number>('POST', '/api/bark/test', { name, revision })
export const history = () => api<History[]>('GET', '/api/bark/history')
