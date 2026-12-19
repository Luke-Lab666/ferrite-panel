<script lang="ts">
  import { Earth, Eye, LoaderCircle, Plus, Save } from '@lucide/svelte'
  import DdnsEntryForm from './DdnsEntryForm.svelte'
  import DdnsStatusCard from './DdnsStatusCard.svelte'
  import * as ddns from './ddns'
  import { emptyProvider, FAMILY_TEXT, type DdnsConfig, type DdnsPreview, type DdnsStatus, type Entry, type ExtCache, type PreviewItem, type Provider } from './ddns'

  // 一行表单 + 它对应的已保存内容（用来判断留空的密钥会不会沿用）
  type Row = { e: Entry; saved: { name: string; provider: Provider } | null; secretSet: boolean }

  let loadError = $state('')
  let status = $state<DdnsStatus | null>(null)
  let clockOffset = $state(0)
  let now = $state(Date.now())
  let interval = $state(5)
  let v4Text = $state('')
  let v6Text = $state('')
  let defaults = $state<{ v4: string[]; v6: string[] }>({ v4: [], v6: [] })
  let rows = $state<Row[]>([])
  let savedJson = $state('')
  let busy = $state<'' | 'preview' | 'save'>('')
  let message = $state<{ kind: 'ok' | 'error'; text: string } | null>(null)
  let previewResult = $state<DdnsPreview | null>(null)
  let previewFor = $state('')

  const lines = (s: string) => s.split(/\s+/).filter(Boolean)
  const err = (e: unknown) => (e instanceof Error ? e.message : String(e))

  function buildConfig(): DdnsConfig {
    return { interval_min: Number(interval) || 0, v4_query: lines(v4Text), v6_query: lines(v6Text), entries: rows.map((r) => r.e) }
  }
  const formJson = $derived(JSON.stringify(buildConfig()))
  const dirty = $derived(formJson !== savedJson)

  function origin(u: string) {
    try {
      return new URL(u.trim()).origin
    } catch {
      return null
    }
  }
  /** 留空的密钥保存时会不会沿用旧值（规则和后端 keep_secrets_from 一致） */
  function secretKept(r: Row): boolean {
    const o = r.saved?.provider
    const p = r.e.provider
    if (!r.secretSet || !o || r.saved?.name !== r.e.name.trim() || o.kind !== p.kind) return false
    if ((p.kind === 'aliyun' || p.kind === 'dnspod') && (o.kind === 'aliyun' || o.kind === 'dnspod')) return p.key_id === o.key_id
    if (p.kind === 'custom' && o.kind === 'custom') return origin(p.url) !== null && origin(p.url) === origin(o.url)
    return true
  }

  function fill(cfg: DdnsConfig, secretSet: boolean[]) {
    interval = cfg.interval_min
    v4Text = cfg.v4_query.join('\n')
    v6Text = cfg.v6_query.join('\n')
    rows = cfg.entries.map((e, i) => ({ e: structuredClone(e), saved: { name: e.name, provider: structuredClone(e.provider) }, secretSet: !!secretSet[i] }))
  }

  async function loadConfig() {
    const r = await ddns.getConfig()
    defaults = { v4: r.default_v4_query, v6: r.default_v6_query }
    if (r.config) {
      fill(r.config, r.secret_set)
      savedJson = JSON.stringify(buildConfig())
    } else {
      if (!savedJson) fill(r.suggested, [])
      savedJson = ''
    }
  }

  async function refreshStatus() {
    try {
      const s = await ddns.getStatus()
      clockOffset = s.server_now_ms - Date.now()
      status = s
    } catch (e) {
      loadError = err(e)
    }
  }

  $effect(() => {
    Promise.all([loadConfig(), refreshStatus()]).catch((e) => (loadError = err(e)))
    const poll = setInterval(refreshStatus, 5000)
    const tick = setInterval(() => (now = Date.now()), 1000)
    return () => {
      clearInterval(poll)
      clearInterval(tick)
    }
  })

  async function doPreview(keepMessage = false) {
    busy = 'preview'
    if (!keepMessage) message = null
    try {
      previewResult = await ddns.preview(buildConfig())
      previewFor = formJson
    } catch (e) {
      message = { kind: 'error', text: err(e) }
    } finally {
      busy = ''
    }
  }

  async function doSave() {
    busy = 'save'
    message = null
    try {
      const r = await ddns.save(buildConfig())
      await loadConfig()
      await refreshStatus()
      const warn = r.issues.filter((i) => i.level === 'warning').map((i) => i.message)
      message = { kind: 'ok', text: '已保存，启用的条目会按设置自动检查和更新' + (warn.length ? `。提醒：${warn.join('；')}` : '') }
    } catch (e) {
      message = { kind: 'error', text: err(e) }
    } finally {
      busy = ''
    }
  }

  function addEntry() {
    const e: Entry = { name: '', enabled: true, zone: '', host: '', ipv4: true, ipv6: false, v4_source: 'wan', v6_source: 'wan', device: '', provider: emptyProvider('cloudflare') }
    rows = [...rows, { e, saved: null, secretSet: false }]
  }

  const badge = $derived.by(() => {
    if (!savedJson) return { text: '尚未保存', cls: 'bg-slate-800 text-slate-300' }
    if (dirty) return { text: '有未保存的修改', cls: 'bg-amber-900 text-amber-200' }
    return { text: '已保存', cls: 'bg-emerald-900 text-emerald-200' }
  })

  // 后端的说明已经写清楚了要做什么，这里只配颜色；查询失败加个前缀
  const ACTION: Record<PreviewItem['action'], { prefix: string; cls: string }> = {
    update: { prefix: '', cls: 'text-sky-300' },
    unchanged: { prefix: '', cls: 'text-emerald-400' },
    no_addr: { prefix: '', cls: 'text-amber-300' },
    cannot_query: { prefix: '', cls: 'text-slate-300' },
    not_found: { prefix: '', cls: 'text-red-300' },
    error: { prefix: '查询失败：', cls: 'text-red-300' },
  }

  function extLine(label: string, c: ExtCache | null) {
    if (!c) return `${label}：还没有查询过`
    const when = new Date(c.at_ms).toLocaleTimeString('zh-CN', { hour12: false })
    return `${label}：${c.addr ?? '没查到'}${c.error ? `（${c.error}）` : ''}，${when} 查询`
  }

  const input =
    'mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-sky-500'
</script>

<div class="mx-auto max-w-4xl space-y-6 p-6">
  <div class="flex items-center gap-3">
    <h2 class="flex items-center gap-2 text-xl font-semibold"><Earth size={20} />动态域名（DDNS）</h2>
    <span class="rounded-full px-2.5 py-0.5 text-xs {badge.cls}" data-testid="ddns-badge">{badge.text}</span>
  </div>
  <p class="text-sm text-slate-400">
    公网地址变了，自动把域名改过去。由面板直接调用服务商的 HTTPS 接口，不改动这台机器的网络设置。
    密钥只保存在面板里（文件权限 0600），页面和日志里不会显示。
  </p>

  {#if loadError}<p class="rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert">{loadError}</p>{/if}

  <!-- 运行状态 -->
  {#if status}
    <section class="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-5 text-sm" data-testid="ddns-runtime">
      <div class="space-y-1 text-slate-300">
        <p>WAN 接口：{#if status.wan_iface}<span class="font-mono">{status.wan_iface}</span>{:else}<span class="text-amber-300">还没有保存 WAN 设置，「WAN 接口」来源检测不到地址</span>{/if}</p>
        <p class="text-xs text-slate-500">
          WAN 接口上的地址每 {Math.round(status.tick_ms / 1000)} 秒检查一次；外部查询每 {status.interval_min} 分钟一次；地址不变时每 24 小时向服务商核对一次记录。
        </p>
        {#if status.external_v4 || status.external_v6}
          <p class="text-xs text-slate-400" data-testid="ddns-external">{extLine('外部查询 IPv4', status.external_v4)}；{extLine('IPv6', status.external_v6)}</p>
        {/if}
      </div>
      {#each status.entries as s (s.name)}
        <DdnsStatusCard {s} serverNow={now + clockOffset} blocker={dirty ? '有未保存的修改，请先保存（立即更新用的是已保存的配置）' : ''} onchanged={refreshStatus} />
      {:else}
        <p class="text-slate-500">还没有保存任何 DDNS 条目。</p>
      {/each}
    </section>
  {/if}

  {#if message}
    <p class="rounded-md px-3 py-2 text-sm {message.kind === 'ok' ? 'bg-emerald-950 text-emerald-300' : 'bg-red-950 text-red-300'}" role={message.kind === 'error' ? 'alert' : 'status'}>
      {message.text}
    </p>
  {/if}

  <!-- 表单 -->
  <section class="space-y-5 rounded-xl border border-slate-800 bg-slate-900 p-5">
    <div class="flex items-center justify-between">
      <p class="text-sm text-slate-300">域名（最多 8 条）</p>
      <button class="flex items-center gap-1 rounded-md border border-slate-600 px-2.5 py-1 text-xs hover:bg-slate-800 disabled:opacity-40" disabled={rows.length >= 8} onclick={addEntry}>
        <Plus size={14} />添加
      </button>
    </div>
    {#each rows as r, i (r)}
      <DdnsEntryForm bind:entry={r.e} index={i} secretKept={secretKept(r)} onremove={() => (rows = rows.filter((x) => x !== r))} />
    {:else}
      <p class="text-sm text-slate-500">还没有条目，点「添加」开始。</p>
    {/each}

    <div class="border-t border-slate-800 pt-4">
      <label class="block max-w-xs text-sm"><span class="text-slate-300">外部查询间隔（分钟，1～60）</span>
        <input class={input} type="number" min="1" max="60" bind:value={interval} aria-label="外部查询间隔" /></label>
      <details class="mt-3 text-sm">
        <summary class="cursor-pointer text-slate-400">外部查询地址（高级，一般不用改）</summary>
        <p class="mt-2 text-xs text-slate-500">每行一个 https 地址，返回内容必须只有一个公网地址。按顺序尝试，第一个成功就用。留空 = 用内置列表。</p>
        <div class="mt-2 grid gap-4 sm:grid-cols-2">
          <label class="block"><span class="text-slate-300">IPv4</span>
            <textarea class="{input} font-mono text-xs" rows="4" bind:value={v4Text} placeholder={defaults.v4.join('\n')} aria-label="IPv4 外部查询地址"></textarea></label>
          <label class="block"><span class="text-slate-300">IPv6</span>
            <textarea class="{input} font-mono text-xs" rows="4" bind:value={v6Text} placeholder={defaults.v6.join('\n')} aria-label="IPv6 外部查询地址"></textarea></label>
        </div>
      </details>
    </div>

    <div class="flex flex-wrap items-center gap-3 border-t border-slate-800 pt-4">
      <button class="flex items-center gap-1.5 rounded-md border border-slate-600 px-4 py-2 hover:bg-slate-800 disabled:opacity-50" disabled={busy !== ''} onclick={() => doPreview()}>
        {#if busy === 'preview'}<LoaderCircle size={16} class="animate-spin" />{:else}<Eye size={16} />{/if}预览
      </button>
      <button class="flex items-center gap-1.5 rounded-md bg-sky-600 px-4 py-2 font-medium hover:bg-sky-500 disabled:opacity-50" disabled={busy !== '' || !dirty} onclick={doSave}>
        {#if busy === 'save'}<LoaderCircle size={16} class="animate-spin" />{:else}<Save size={16} />{/if}保存
      </button>
      <span class="text-xs text-slate-500">预览只读：检测地址、向服务商查询现在的记录，不做修改。</span>
    </div>
  </section>

  <!-- 预览结果 -->
  {#if previewResult}
    <section class="space-y-4 rounded-xl border border-slate-800 bg-slate-900 p-5 text-sm" data-testid="ddns-preview">
      <div class="flex items-center justify-between">
        <h3 class="font-semibold">预览</h3>
        {#if previewFor !== formJson}<span class="text-xs text-amber-300">表单已修改，这份预览已过期，请重新预览</span>{/if}
      </div>
      {#if previewResult.issues.length}
        <ul class="space-y-1">
          {#each previewResult.issues as i, k (k)}
            <li class={i.level === 'error' ? 'text-red-300' : 'text-amber-300'}>{i.level === 'error' ? '错误' : '提醒'}：{i.message}</li>
          {/each}
        </ul>
      {/if}
      {#each previewResult.entries as pe (pe.name)}
        <div class="rounded-lg border border-slate-800 p-3">
          <p class="font-medium">{pe.name} <span class="font-mono text-slate-400">{pe.fqdn}</span>{#if !pe.enabled}<span class="ml-2 text-xs text-slate-500">（未启用）</span>{/if}</p>
          {#each pe.items as it (it.family)}
            <div class="mt-2 grid gap-1 sm:grid-cols-[9rem_1fr]">
              <span class="text-slate-400">{FAMILY_TEXT[it.family]}</span>
              <div>
                <p>
                  检测到 {#if it.addr}<span class="font-mono">{it.addr}</span>{:else}<span class="text-slate-500">—</span>{/if}
                  {#if it.addr_note}<span class="text-amber-300">（{it.addr_note}）</span>{/if}
                  ，服务商记录 {#if it.record}<span class="font-mono">{it.record}</span>{:else}<span class="text-slate-500">—</span>{/if}
                </p>
                <p class={ACTION[it.action].cls}>{ACTION[it.action].prefix}{it.message}</p>
              </div>
            </div>
          {/each}
        </div>
      {/each}
    </section>
  {/if}
</div>
