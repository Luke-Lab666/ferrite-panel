<script lang="ts">
  import { onMount } from 'svelte'
  import { RefreshCw } from '@lucide/svelte'
  import { getRuleStats, type RuleReport, type RuleRow } from './firewall'
  import { formatBytes, formatUptime } from './format'

  const metrics = [
    { key: 'input', title: '入站拦截', color: 'var(--hot)' },
    { key: 'forward', title: '转发拦截', color: 'var(--graphite)' },
    { key: 'dnat', title: '端口转发', color: 'var(--up)' },
  ] as const
  const chains = { input: '入站', forward: '转发', prerouting: '目标转换', postrouting: '源转换' }
  const names: Record<string, string> = {
    established: '已建立或相关连接', invalid: '无效连接丢弃', default: '默认拒绝', trusted: '信任区放行',
    icmp6: '必要的 ICMPv6', dhcp: 'DHCP 回包', dhcp6: 'DHCPv6 回包', ping: 'IPv4 回显请求',
    ping6: 'IPv6 回显请求', mss: 'TCP MSS 修正', lan: '主网上网', bridge: '主网设备互访',
  }
  function title(row: RuleRow) {
    const [kind, a, b, c] = row.tag.split(' ')
    switch (kind) {
      case 'open': return '本机开放 · ' + a.toUpperCase() + ' ' + b
      case 'resolver': return b + ' 访问本机 DNS · ' + a.toUpperCase()
      case 'from': return '允许来自 ' + a
      case 'to': return '主网访问 ' + a
      case 'target': return '放行已映射目标 · ' + a.toUpperCase() + ' ' + b
      case 'dnat': return a.toUpperCase() + ' ' + b + ' → ' + c
      case 'masq': return '出口地址伪装 · ' + a
      case 'dns4': case 'dns6': return 'IPv' + kind.slice(-1) + ' DNS 重定向 · ' + a.toUpperCase()
      case 'v6': return 'IPv6 设备 ' + b.padStart(16,'0').match(/.{4}/g)?.join(':') + ' · ' + a.toUpperCase() + ' ' + c.split(',').join(', ')
      default: return names[kind] ?? '其他规则'
    }
  }
  const integer = (n: number) => n.toLocaleString('zh-CN')
  const clock = new Intl.DateTimeFormat('zh-CN', { timeZone: 'Asia/Shanghai', hour12:false, hour:'2-digit', minute:'2-digit', second:'2-digit' })
  const date = new Intl.DateTimeFormat('zh-CN', { timeZone:'Asia/Shanghai', month:'numeric', day:'numeric' })
  let data = $state.raw<RuleReport>()
  let busy = $state(false)
  let error = $state('')
  let period = $state<'today'|'week'>('today')
  let metric = $state<number>(0)
  let focus = $state<number | null>(null)
  let filter = $state('all')
  let page = $state(0)
  const size = 8
  const active = $derived(metrics[metric])
  const buckets = $derived((period === 'today' ? data?.hours : data?.days) ?? [])
  const series = $derived(buckets.map((v, i) => ({
    value:v[active.key], seconds:v.seconds,
    label:period === 'today' ? String(i).padStart(2,'0')+':00' : date.format(((data?.at ?? 0) - (6-i)*86400)*1000),
  })))
  const peak = $derived(Math.max(1, ...series.map(v => v.value.packets)))
  const selected = $derived(series[focus ?? series.length - 1])
  const coverage = $derived(buckets.reduce((sum, v) => sum + v.seconds, 0))
  const totals = $derived(metrics.map(m => ({
    ...m, packets:buckets.reduce((sum,v) => sum + v[m.key].packets,0),
    bytes:buckets.reduce((sum,v) => sum + v[m.key].bytes,0),
  })))
  const idle = $derived(data?.rows.filter(r => r.idle).length ?? 0)
  const rows = $derived((data?.rows ?? []).filter(r => {
    if (filter === 'idle') return r.idle
    if (filter === 'dnat') return r.tag.startsWith('dnat ')
    if (filter === 'drop') return r.tag === 'default' || r.tag === 'invalid'
    return filter === 'all' || filter === r.chain
  }).sort((a,b) => b[period].packets - a[period].packets || b.packets - a.packets))
  async function read() {
    if (busy) return
    busy = true
    error = ''
    try {
      data = await getRuleStats()
      focus = null
      page = 0
    } catch (e) {
      data = undefined
      error = e instanceof Error ? e.message : String(e)
    } finally {
      busy = false
    }
  }
  onMount(() => { void read() })
</script>

<div class="stats" style:--accent={active.color}>
  <div class="titlebar">
    <div class="period">
      {#each ['today','week'] as const as key}
        <button aria-pressed={period === key} onclick={() => { period = key; focus = null; page = 0 }}>
          {key === 'today' ? '今日' : '近七天'}
        </button>
      {/each}
    </div>
    <button class="control" disabled={busy} onclick={read}><RefreshCw size={14} />刷新计数</button>
  </div>
  {#if error}
    <p role="alert">{error}</p>
  {:else if data}
    <div class="titlebar dim">
      <span class:good={data.enabled}><i class="dot"></i> {data.simulated ? '模拟环境 · ' : ''}{data.enabled ? '正在记录' : '当前未启用'}</span>
      <span>北京时间 {clock.format(data.at * 1000)} 更新</span>
    </div>
    {#if data.write_error}<p role="alert">写入历史失败，重启后可能丢失近期计数。</p>{/if}
    {#if data.enabled || data.days.some(d => d.seconds > 0)}
      <div class="summary">
        {#each totals as item, i}
          <button style:--tone={item.color} aria-pressed={metric === i} onclick={() => { metric = i; focus = null }}>
            <span><i class="dot"></i> {item.title}</span>
            <strong>{coverage ? integer(item.packets) : '—'}</strong>
            <small>{coverage ? formatBytes(item.bytes) : '暂无样本'}</small>
          </button>
        {/each}
      </div>
      <div class="plot">
        <div class="titlebar">
          <h4>{active.title} · {active.key === 'dnat' ? '首包' : '包数'}</h4>
          <span class="dim">已观测 {formatUptime(coverage)}</span>
        </div>
        <div class="bars" role="group" aria-label={active.title + '趋势'}>
          {#each series as point, i}
            <button class:chosen={selected === point} class:missing={!point.seconds}
              aria-label={point.label + (point.seconds ? '，' + integer(point.value.packets) + ' 包' : '，未采样')}
              onclick={() => focus = i} onfocus={() => focus = i} onmouseenter={() => focus = i}>
              <i style:height={point.value.packets ? Math.max(3,point.value.packets/peak*100)+'%' : '2px'}></i>
            </button>
          {/each}
        </div>
        <div class="axis">
          <span>{series[0]?.label}</span>
          {#if series.length > 2}<span>{series[Math.floor(series.length/2)].label}</span>{/if}
          {#if series.length > 1}<span>{series.at(-1)?.label}</span>{/if}
        </div>
        {#if selected}
          <p class="readout" aria-live="polite">{selected.label} · {selected.seconds ?
            integer(selected.value.packets) + ' 包 · ' + formatBytes(selected.value.bytes) : '未采样'}</p>
        {/if}
      </div>
      <p class="dim">拦截包含无效连接和默认拒绝。端口转发只统计触发 DNAT 的首包。灰色虚线表示未采样，重载或中断后从新基线继续。</p>
      {#if data.enabled}
        <div class="titlebar">
          <h4>生效规则 · {rows.length}</h4>
          <select class="control" aria-label="筛选生效规则" bind:value={filter} onchange={() => page = 0}>
            <option value="all">全部规则</option>
            <option value="drop">拦截规则</option>
            <option value="dnat">端口转发</option>
            <option value="idle">连续七天未命中（{idle}）</option>
            {#each Object.entries(chains) as [key, label]}
              <option value={key}>{label}链</option>
            {/each}
          </select>
        </div>
        <div class="row headers dim">
          <span>规则 / 链</span><span>{period === 'today' ? '今日' : '近七天'}增量</span><span>内核累计</span>
        </div>
        {#each rows.slice(page*size,(page+1)*size) as row (row.chain+':'+row.tag)}
          <div class="row entry">
            <div><strong>{title(row)}</strong>
              <div class="sub">{chains[row.chain]}{#if row.idle}<span class="quiet">连续七天未命中</span>{/if}</div>
            </div>
            {#each [row[period],row] as count,i}
              <div class="number">
                <span class="mobile">{i ? '内核累计' : period === 'today' ? '今日增量' : '近七天增量'}</span>
                <strong>{i || coverage ? integer(count.packets)+' 包' : '—'}</strong>
                <small>{i || coverage ? formatBytes(count.bytes) : '暂无样本'}</small>
              </div>
            {/each}
          </div>
        {:else}
          <p class="dim">没有符合条件的规则。</p>
        {/each}
        {#if rows.length > size}
          <div class="titlebar">
            <button class="control" disabled={!page} onclick={() => page--}>上一页</button>
            <span>{page+1} / {Math.ceil(rows.length/size)}</span>
            <button class="control" disabled={(page+1)*size>=rows.length} onclick={() => page++}>下一页</button>
          </div>
        {/if}
        <p class="dim">只显示已生效的主表规则。内核累计从规则加载算起，同一包可能命中多条规则。未命中仅供排查，不会自动删除。</p>
      {/if}
    {:else}
      <p class="dim">当前没有统计记录。勾选后请保存并预览，确认应用防火墙后开始采集。</p>
    {/if}
  {:else}
    <p class="dim" role="status">正在读取生效规则…</p>
  {/if}
</div>

<style>
  .stats {display:grid;grid-template-columns:minmax(0,1fr);gap:var(--s3);border-top:1px solid var(--line);padding-top:14px;font-size:var(--text);line-height:1.55;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
  h4,strong {font-weight:620;color:var(--ink)}
  button:disabled {opacity:.48}
  .period {display:flex;gap:3px;border-radius:var(--radius);padding:3px;background:var(--chip)}
  .period button {padding:6px 14px;color:var(--dim);border-radius:8px;font-weight:550;font-size:var(--sm)}
  .period button[aria-pressed=true] {background:var(--sheet);color:var(--ink);box-shadow:0 0 0 1px var(--line)}
  .summary {display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
  .summary button {display:grid;text-align:left;align-content:start;font-size:var(--sm);color:var(--body);border-bottom:2px solid var(--line);padding:var(--s3)}
  .summary button[aria-pressed=true] {border-color:var(--tone);background:color-mix(in srgb,var(--tone) 6%,var(--sheet))}
  .summary strong {font-size:clamp(18px,2vw,24px);letter-spacing:-.025em}
  .summary i {color:var(--tone)}
  .plot {padding:var(--s3) 0}
  .bars {height:98px;display:flex;gap:clamp(2px,.45vw,8px);background:repeating-linear-gradient(0deg,var(--line) 0px 1px,transparent 1px 32px);margin-top:var(--s2)}
  .bars button {min-width:0;flex:1;display:flex;align-items:end;justify-content:center;border-radius:5px 5px 0 0}
  .bars i {display:block;max-width:48px;width:100%;background:var(--accent);opacity:.55;border-radius:4px 4px 0 0}
  .bars .chosen {background:color-mix(in srgb,var(--accent) 8%,transparent)}
  .bars .chosen i {opacity:1}
  .bars .missing i {border-bottom:2px dashed var(--dim);background:none}
  .axis,.sub,small,.mobile {font-size:var(--xs);color:var(--dim)}
  .axis {display:flex;justify-content:space-between;margin-top:6px}
  .readout {margin-top:5px;color:var(--body);font-size:var(--sm)}
  .control {max-width:100%}
  .row {display:grid;grid-template-columns:minmax(0,2fr) repeat(2,minmax(0,1fr));gap:10px;align-items:center}
  .headers span:not(:first-child),.number {text-align:right}
  .entry {border-top:1px solid var(--rule);padding-top:10px}
  .sub {margin-top:3px}
  .quiet {margin-left:9px;color:var(--honey)}
  .mobile {display:none}
  small {display:block}
  [role=alert] {color:var(--danger)}
  @media(max-width:720px) {
    .period button {padding:9px 12px}
    .headers {display:none}
    .entry {grid-template-columns:repeat(2,minmax(0,1fr));border-top:1px solid var(--line);padding:var(--s3) 0}
    .entry>div:first-child {grid-column:1/-1}
    .mobile {display:block}
    .number {text-align:left;font-size:var(--sm)}
    .plot {padding:9px}
    .summary {gap:5px}
    .summary button {padding:9px;font-size:var(--xs)}
  }
  @media(max-width:455px) {
    .summary {grid-template-columns:minmax(0,1fr)}
    .summary button {display:flex;align-items:center;gap:6px 10px;flex-wrap:wrap;padding:10px}
    .summary strong {font-size:16px;margin-left:auto}
    .summary small {flex-basis:64px;text-align:right}
  }
</style>
