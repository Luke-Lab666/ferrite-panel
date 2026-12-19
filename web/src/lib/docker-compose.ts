// 浏览器只映射受限 Compose 字段。未知指令直接拒绝，原 YAML 不发送给 agent。
import { parseDocument, stringify } from 'yaml'
import { defaults, validName, type Config, type Image } from './docker'

// 加固运行固定用 nobody，与 agent 一致
const HARDENED_USER = '65534:65534'

export function encode(config: Config) {
  const networks: Record<string, object> = {},
    volumes: Record<string, object> = {}
  const services = Object.fromEntries(
    Object.entries(config.services).map(([key, a]) => {
      if (a.network !== 'none') networks[a.network] = {}
      if (a.volume) volumes[a.volume] = {}
      return [
        key,
        {
          image: a.image,
          ...(a.network === 'none' ? { network_mode: 'none' } : { networks: [a.network] }),
          ...(a.port ? { ports: [a.port + ':' + a.target] } : {}),
          ...(a.volume ? { volumes: [a.volume + ':' + a.mount] } : {}),
          mem_limit: a.memory + 'm',
          cpus: a.cpu / 100,
          restart: a.restart ? 'unless-stopped' : 'no',
          ...(a.hardened ? { read_only: true, user: HARDENED_USER } : {}),
          environment: a.environment,
          'x-ferrite-running': a.running,
        },
      ]
    }),
  )
  return stringify({ services, networks, volumes })
}
function requireValid(v: unknown): asserts v {
  if (!v) throw Error('请核对受限 Compose 格式。只支持单个 TCP 端口、独占命名卷、独立网络和预设环境变量。')
}
function mapping(value: unknown, keys?: string[]): Record<string, unknown> {
  requireValid(value && typeof value === 'object' && !Array.isArray(value))
  if (keys) requireValid(Object.keys(value).every((k) => keys.includes(k)))
  return value as Record<string, unknown>
}
function first(v: unknown) {
  requireValid(Array.isArray(v) && v.length === 1 && typeof v[0] === 'string')
  return v[0] as string
}
export function decode(raw: string, images: Image[], current: Config): Config {
  requireValid(raw.length <= 16384 && !raw.includes('$'))
  let doc
  try {
    const parsed = parseDocument(raw, { schema: 'core', uniqueKeys: true })
    requireValid(!parsed.errors.length && !parsed.warnings.length)
    doc = parsed.toJS({ maxAliasCount: 0 })
  } catch {
    throw Error('YAML 格式错误，请检查重复键、缩进和别名。')
  }
  const root = mapping(doc, ['services', 'networks', 'volumes'])
  for (const group of [root.networks, root.volumes]) {
    for (const [n, v] of Object.entries(mapping(group ?? {}))) {
      requireValid(validName(n))
      if (v !== null) mapping(v, [])
    }
  }
  const services: Config['services'] = {}
  for (const [key, value] of Object.entries(mapping(root.services))) {
    requireValid(validName(key))
    const r = mapping(value, [
      'image',
      'network_mode',
      'networks',
      'ports',
      'volumes',
      'mem_limit',
      'cpus',
      'environment',
      'restart',
      'read_only',
      'user',
      'x-ferrite-running',
    ])
    const a = defaults(key)
    const i = images.find((i) => i.tag === r.image && i.tag)
    if (!i) throw Error('项目中的镜像需要先在镜像页拉取。')
    a.image = i.tag
    a.digest = current.services[key]?.image === a.image ? current.services[key].digest : i.digest
    a.revision = current.services[key]?.revision ?? 1
    if (r.network_mode !== undefined) {
      requireValid(r.network_mode === 'none' && r.networks === undefined)
      a.network = 'none'
    } else a.network = r.networks === undefined ? 'default' : first(r.networks)
    if (r.ports !== undefined) {
      const ports = first(r.ports)
      requireValid(/^\d{1,5}:\d{1,5}$/.test(ports))
      ;[a.port, a.target] = ports.split(':').map(Number)
    }
    if (r.volumes !== undefined) {
      const parts = first(r.volumes).split(':')
      requireValid(parts.length === 2 && validName(parts[0]))
      ;[a.volume, a.mount] = parts
    }
    if (r.mem_limit !== undefined) {
      requireValid(typeof r.mem_limit === 'string' && /^\d+m$/.test(r.mem_limit))
      a.memory = Number.parseInt(r.mem_limit)
    }
    if (r.cpus !== undefined) {
      requireValid(typeof r.cpus === 'number')
      a.cpu = Math.round(100 * r.cpus)
    }
    if (r.restart !== undefined) {
      requireValid(r.restart === 'no' || r.restart === 'unless-stopped')
      a.restart = r.restart === 'unless-stopped'
    }
    if (r.read_only !== undefined || r.user !== undefined) {
      // 只接受整套加固设置，不允许任意用户
      requireValid(r.read_only === true && r.user === HARDENED_USER)
      a.hardened = true
    }
    if (r['x-ferrite-running'] !== undefined) {
      requireValid(typeof r['x-ferrite-running'] === 'boolean')
      a.running = r['x-ferrite-running']
    }
    a.environment = mapping(r.environment ?? {}, ['TZ', 'LANG', 'LOG_LEVEL']) as Record<string, string>
    services[key] = a
  }
  requireValid(Object.keys(services).length > 0)
  return { services }
}
