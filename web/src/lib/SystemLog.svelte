<script lang="ts">
  import { Download, LoaderCircle, Radio, Search } from '@lucide/svelte'
  import { onMount } from 'svelte'
  import {
    PRIORITY_TEXT,
    SOURCES,
    download,
    getSystem,
    localToMs,
    qs,
    streamUrl,
    tzOffset,
    type JournalEntry,
    type LogSource,
    type SystemFilter,
  } from './logs'

  // 系统日志：只能看白名单里的几个来源，内容已经过脱敏
  const MAX_KEEP = 1000
  const LEVELS = [
    { v: 7, label: '全部' },
    { v: 6, label: '信息及以上' },
    { v: 4, label: '警告及以上' },
    { v: 3, label: '错误及以上' },
  ]

  let source = $state<LogSource>('pppoe')
  let priority = $state(6)
  let since = $state('')
  let until = $state('')
  let q = $state('')

  let entries = $state<JournalEntry[]>([])
  let nextBefore = $state<number | null>(null)
  let truncated = $state(false)
  let loading = $state(false)
  let error = $state('')
  let follow = $state(false)
  let applied: SystemFilter = { source: 'pppoe', priority: 6 }
  let es: EventSource | null = null

  function buildFilter(): SystemFilter {
    return { source, priority, q: q.trim(), since_ms: localToMs(since), until_ms: localToMs(until) }
  }

  async function load(more = false) {
    loading = true
    error = ''
    try {
      if (!more) {
        stopFollow()
        applied = buildFilter()
      }
      const r = await getSystem(applied, more ? (nextBefore ?? undefined) : undefined)
      entries = more ? [...entries, ...r.entries] : r.entries
      nextBefore = r.next_before_us
      truncated = r.truncated
    } catch (e) {
      error = e instanceof Error ? e.message : String(e)
    } finally {
      loading = false
    }
  }

  function startFollow() {
    stopFollow()
    error = ''
    // 实时跟随不看时间段：从列表里最新一条之后开始接
    es = new EventSource(streamUrl(applied, entries[0]?.cursor), { withCredentials: true })
    es.addEventListener('entries', (ev) => {
      const fresh = JSON.parse((ev as MessageEvent).data) as JournalEntry[]
      // 推送是按时间先后来的，列表是最新在前
      entries = [...fresh.reverse(), ...entries].slice(0, MAX_KEEP)
      if (entries.length >= MAX_KEEP) nextBefore = entries[entries.length - 1].ts_us
    })
    es.addEventListener('error', (ev) => {
      const data = (ev as MessageEvent).data
      if (typeof data === 'string' && data) error = JSON.parse(data)
    })
    follow = true
  }

  function stopFollow() {
    es?.close()
    es = null
    follow = false
  }

  async function exportAs(format: 'txt' | 'json') {
    error = ''
    try {
      await download(`/api/logs/system/export?${qs({ ...buildFilter(), format, tz: tzOffset() })}`)
    } catch (e) {
      error = e instanceof Error ? e.message : String(e)
    }
  }

  onMount(() => {
    load()
    return stopFollow
  })

  const fmtUs = (us: number) => new Date(us / 1000).toLocaleString('zh-CN', { hour12: false })
  const prioCls = (p: number) => (p <= 3 ? 'text-red-400' : p === 4 ? 'text-amber-300' : p === 7 ? 'text-slate-500' : 'text-slate-300')
  const ctl = 'mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 text-sm text-slate-100 outline-none focus:border-sky-500'
</script>

<div class="space-y-4">
  <form class="grid gap-3 rounded-xl border border-slate-800 bg-slate-900 p-4 text-sm sm:grid-cols-2 lg:grid-cols-3" onsubmit={(e) => { e.preventDefault(); load() }}>
    <label class="block"><span class="text-slate-400">来源</span>
      <select class={ctl} bind:value={source} aria-label="日志来源">
        {#each SOURCES as s (s.id)}<option value={s.id}>{s.label}</option>{/each}
      </select></label>
    <label class="block"><span class="text-slate-400">级别</span>
      <select class={ctl} bind:value={priority} aria-label="日志级别">
        {#each LEVELS as l (l.v)}<option value={l.v}>{l.label}</option>{/each}
      </select></label>
    <label class="block"><span class="text-slate-400">关键字</span><input class={ctl} bind:value={q} maxlength="64" autocomplete="off" aria-label="日志关键字" /></label>
    <label class="block"><span class="text-slate-400">开始时间</span><input class={ctl} type="datetime-local" bind:value={since} aria-label="开始时间" /></label>
    <label class="block"><span class="text-slate-400">结束时间</span><input class={ctl} type="datetime-local" bind:value={until} aria-label="结束时间" /></label>
    <div class="flex flex-wrap items-end gap-2">
      <button type="submit" class="flex items-center gap-1 whitespace-nowrap rounded-md bg-sky-600 px-3 py-1.5 font-medium hover:bg-sky-500 disabled:opacity-50" disabled={loading}>
        {#if loading}<LoaderCircle size={14} class="animate-spin" />{:else}<Search size={14} />{/if}查询
      </button>
      <button type="button" class="flex items-center gap-1 whitespace-nowrap rounded-md border px-2.5 py-1.5 {follow ? 'border-emerald-600 bg-emerald-950 text-emerald-300' : 'border-slate-600 hover:bg-slate-800'}" aria-pressed={follow} onclick={() => (follow ? stopFollow() : startFollow())}>
        <Radio size={14} />{follow ? '跟随中' : '实时跟随'}
      </button>
      <button type="button" class="flex items-center gap-1 whitespace-nowrap rounded-md border border-slate-600 px-2.5 py-1.5 hover:bg-slate-800" onclick={() => exportAs('txt')}><Download size={14} />TXT</button>
      <button type="button" class="flex items-center gap-1 whitespace-nowrap rounded-md border border-slate-600 px-2.5 py-1.5 hover:bg-slate-800" onclick={() => exportAs('json')}><Download size={14} />JSON</button>
    </div>
  </form>
  <p class="text-xs text-slate-500">只读，不能删除。密码、密钥等内容显示为 ******。实时跟随不受时间段限制，最多保留最新 {MAX_KEEP} 条；导出最多 1 万条。</p>

  {#if error}<p class="rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert">{error}</p>{/if}
  {#if truncated}<p class="text-xs text-amber-300">这段时间日志太多，只扫描了其中一部分；缩小时间段或换关键字能看得更全。</p>{/if}

  <div class="max-h-[60vh] overflow-y-auto rounded-xl border border-slate-800 bg-slate-900 font-mono text-xs" data-testid="system-log">
    {#each entries as e (e.cursor)}
      <div class="system-row flex gap-3 border-b border-slate-800 px-3 py-1">
        <span class="whitespace-nowrap tabular-nums text-slate-500">{fmtUs(e.ts_us)}</span>
        <span class="w-8 shrink-0 {prioCls(e.priority)}">{PRIORITY_TEXT[e.priority] ?? e.priority}</span>
        <span class="shrink-0 text-sky-300">{e.ident}{e.pid !== null ? `[${e.pid}]` : ''}</span>
        <span class="whitespace-pre-wrap break-all {prioCls(e.priority)}">{e.message}</span>
      </div>
    {:else}
      <p class="px-3 py-6 text-center font-sans text-sm text-slate-500">{loading ? '加载中…' : '没有符合条件的日志'}</p>
    {/each}
  </div>
  {#if nextBefore !== null && !follow}
    <button class="rounded-md border border-slate-600 px-4 py-1.5 text-sm hover:bg-slate-800 disabled:opacity-50" disabled={loading} onclick={() => load(true)}>加载更早的日志</button>
  {/if}
</div>
