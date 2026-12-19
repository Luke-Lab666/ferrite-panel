// 概览实时数据：通过 SSE 接收后端每秒推送的系统指标
import { refresh } from './session.svelte'

export type IfaceSample = {
  name: string
  rx_bytes_per_sec: number
  tx_bytes_per_sec: number
  rx_total: number
  tx_total: number
}

export type Sample = {
  ts: number
  cpu: number
  cpu_cores: number[]
  mem_used: number
  mem_total: number
  swap_used: number
  swap_total: number
  load: [number, number, number]
  uptime: number
  temp_c: number | null
  ifaces: IfaceSample[]
}

export type HostInfo = {
  hostname: string | null
  os: string | null
  kernel: string | null
  arch: string
  cpu_brand: string
  cpu_cores: number
  mem_total: number
  version: string
}

/** 只保留最近 120 个点（每秒 1 个，即 2 分钟） */
export const HISTORY_LEN = 120

class Live {
  version = $state('')
  // raw：数组整体替换，不做深层代理，120 个点每秒更新开销很小
  samples = $state.raw<Sample[]>([])
  status = $state<'connecting' | 'live' | 'reconnecting'>('connecting')
}

export const live = new Live()

/** 开始接收；返回停止函数（组件销毁时调用） */
export function startLive(): () => void {
  let es: EventSource | null = null
  let stopped = false
  let retryTimer: ReturnType<typeof setTimeout> | undefined

  const connect = () => {
    if (stopped || document.hidden || es) return
    live.status = 'connecting'
    const source = new EventSource('/api/overview/stream')
    es = source

    // 刚连上：先收到最近 120 秒的历史
    source.addEventListener('history', (ev) => {
      if (es !== source) return
      live.samples = JSON.parse((ev as MessageEvent).data).slice(-HISTORY_LEN)
      live.status = 'live'
    })

    // 之后每秒一个新点：追加到末尾，超出窗口就丢掉最旧的
    source.addEventListener('sample', (ev) => {
      if (es !== source) return
      const s: Sample = JSON.parse((ev as MessageEvent).data)
      const keep = live.samples.length >= HISTORY_LEN ? live.samples.slice(live.samples.length - HISTORY_LEN + 1) : live.samples
      live.samples = [...keep, s]
      live.status = 'live'
    })

    source.onerror = () => {
      if (es !== source) return
      live.status = 'reconnecting'
      // CLOSED 表示浏览器放弃了自动重连（比如会话过期返回 401）：
      // 先确认登录状态（过期会自动回到登录页），仍然登录着就 3 秒后手动重连
      if (source.readyState === EventSource.CLOSED && !stopped) {
        source.close()
        es = null
        refresh()
          .catch(() => {})
          .finally(() => {
            if (!stopped && !document.hidden && !es) retryTimer = setTimeout(connect, 3000)
          })
      }
    }
  }

  const disconnect = () => {
    clearTimeout(retryTimer)
    es?.close()
    es = null
    live.status = 'connecting'
  }
  const visible = () => document.hidden ? disconnect() : connect()
  document.addEventListener('visibilitychange', visible)
  connect()
  return () => {
    stopped = true
    document.removeEventListener('visibilitychange', visible)
    disconnect()
    live.samples = []
  }
}
