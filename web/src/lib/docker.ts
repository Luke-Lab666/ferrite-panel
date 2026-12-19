import { api } from './api'
import type { Check, LastOutcome, PendingInfo, ChangeModule } from './wan'

export type Service = {
  image: string
  digest: string
  running: boolean
  revision: number
  network: string
  port: number
  target: number
  volume: string
  mount: string
  memory: number
  cpu: number
  restart: boolean
  /** 加固运行：只读根文件系统、nobody 用户 */
  hardened?: boolean
  environment: Record<string, string>
}
export type Config = { services: Record<string, Service> }
type Resource = { name: string; managed: boolean }
export type Container = Resource & { id: string; image: string; state: string; unhealthy: boolean }
export type Image = { tag: string; digest: string; bytes: number; owned: boolean; used: boolean }
type Live = {
  version: string | null
  lan: string | null
  epoch: number
  simulated: boolean
  containers: Container[]
  images: Image[]
  networks: Resource[]
  volumes: Resource[]
  config: Config
  previous: Config | null
}
export type Status = {
  live: Live
  draft: { revision: string | null; config: Config }
  protected: boolean
  pending: PendingInfo | null
  other_pending: ChangeModule | null
  last: LastOutcome | null
  server_now_ms: number
}
export type Plan = { id: string | null; before: Config; after: Config; checks: Check[] }
export type Sample = {
  cpu: number | null
  memory: number
  limit: number
  rx: number
  tx: number
  read: number
  write: number
  logs: string[]
}
export type Action =
  | { action: 'pull'; tag: string }
  | { action: 'remove_image'; tag: string; digest: string }
  | { action: 'remove_network'; name: string }
  | { action: 'copy_volume'; source: string; destination: string }
  | { action: 'restart'; container: string }
  | { action: 'terminal'; container: string; command: 'identity' | 'uptime' | 'disk' }

const root = '/api/docker/'
const post = <T>(path: string, data: unknown) => api<T>('POST', root + path, data)
export const status = () => api<Status>('GET', root + 'status')
export const sample = (container: string) => post<Sample>('sample', { container })
export const action = (task: Action, password: string) =>
  post<{ summary: string }>('action', { task, password, acknowledge: true })
export const save = (config: Config, revision: string | null) =>
  post<{ revision: string }>('save', { config, revision })
export const preview = (revision: string) => post<Plan>('preview', { revision })
export const apply = (preview_id: string, password: string) =>
  post<{ status: string; checks: Check[]; rolled_back?: boolean; message?: string }>('apply', {
    preview_id,
    password,
    acknowledge: true,
  })
export const decide = (change_id: number, keep: boolean) => post(keep ? 'confirm' : 'rollback-now', { change_id })
export const mounts = [
  '/data',
  '/config',
  '/app/data',
  '/var/lib/data',
  '/srv',
  '/usr/share/nginx/html',
  '/pastebin',
  '/app/backend/data',
  '/home/node/.n8n',
]
export const environments: Record<string, string[]> = {
  TZ: ['Asia/Shanghai', 'Asia/Tokyo', 'UTC', 'Europe/London', 'America/New_York'],
  LANG: ['C', 'C.UTF-8', 'zh_CN.UTF-8', 'en_US.UTF-8'],
  LOG_LEVEL: ['warn', 'info', 'error'],
}
export type Template = {
  name: string
  title: string
  category: string
  image: string
  port: number
  target: number
  mount: string
  memory: number
  description: string
}
export const store: Template[] = [
  {
    name: 'it-tools',
    title: 'IT-Tools',
    category: '工具',
    image: 'corentinth/it-tools:latest',
    port: 18081,
    target: 80,
    mount: '',
    memory: 128,
    description: '编码、格式转换和开发工具。计算在浏览器中完成。',
  },
  {
    name: 'uptime-kuma',
    title: 'Uptime Kuma',
    category: '监控',
    image: 'louislam/uptime-kuma:1',
    port: 18082,
    target: 3001,
    mount: '/app/data',
    memory: 512,
    description: '服务可用性监控。在原后台创建管理员并添加监测目标。',
  },
  {
    name: 'nginx',
    title: 'NGINX',
    category: '网站',
    image: 'nginxinc/nginx-unprivileged:stable-alpine',
    port: 18083,
    target: 8080,
    mount: '/usr/share/nginx/html',
    memory: 128,
    description: '以非特权用户运行独立静态站点，页面文件使用专属卷。',
  },
  {
    name: 'stirling-pdf',
    title: 'Stirling PDF',
    category: '工具',
    image: 'stirlingtools/stirling-pdf:latest',
    port: 18084,
    target: 8080,
    mount: '',
    memory: 1024,
    description: '本地 PDF 工具，启动较慢。建议仅在需要时开启，工作文件不持久化。',
  },
]
export function defaults(name: string, template?: Template): Service {
  return {
    image: template?.image ?? '',
    digest: '',
    running: true,
    revision: 1,
    network: name || 'none',
    port: template?.port ?? 0,
    target: template?.target ?? 0,
    volume: template?.mount ? name : '',
    mount: template?.mount ?? '',
    memory: template?.memory ?? 256,
    cpu: 50,
    restart: false,
    hardened: false,
    environment: { TZ: 'Asia/Shanghai' },
  }
}
export const validName = (s: string) => /^[a-z][a-z0-9-]{0,29}$/.test(s) && !s.endsWith('-')
export function download(content: string, file: string) {
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([content], { type: 'text/plain;charset=utf-8' }))
  a.download = file
  a.click()
  setTimeout(() => URL.revokeObjectURL(a.href), 1000)
}
