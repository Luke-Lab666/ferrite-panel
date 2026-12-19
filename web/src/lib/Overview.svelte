<script lang="ts">
  import { onMount } from 'svelte'
  import { ChartSpline, ArrowDown, ArrowUp, ArrowUpRight, Clock3, Globe, Network, Orbit, ChevronRight, Waypoints, TriangleAlert, ChevronDown } from '@lucide/svelte'
  import gateway from '../assets/gateway.svg'
  import { api } from './api'
  import { session } from './session.svelte'
  import Chart from './Chart.svelte'
  import TrafficPlot from './TrafficPlot.svelte'
  import { formatBitrate, formatBytes, formatClock, formatUptime } from './format'
  import { live, startLive, type HostInfo } from './live.svelte'
  import { getStatus as ipv6, type Ipv6Status } from './ipv6'
  import { getLeaseCount } from './lan'
  import { connectionLabel } from './tailscale'
  import { auditTitle, getAudit, AUDIT_MODULE_TEXT, CATEGORY_TEXT, type AuditItem } from './logs'

  const admin = $derived(session.value.status==='authed' && session.value.me.role==='admin')
  let info = $state.raw<HostInfo | null>(null)
  let v6 = $state.raw<Ipv6Status | null>(null)
  let leases = $state<number | null>(null)
  let vpn = $state('读取中')
  let events = $state.raw<AuditItem[] | null>(null)
  let logError = $state(false)
  let seconds = $state(120)
  let visible = $state(!document.hidden)
  let expanded = $state(false)
  let showDetails = $state(false)
  let detailed = $state(false)
  let chosen = $state('')
  const latest = $derived(live.samples.at(-1))
  const v6state = $derived.by(() => {
    const s = v6?.ipv6
    if (!s) return '暂不可用'
    if (!s.configured) return '未启用'
    if (!s.radvd_running) return '通告未运行'
    return s.lan_prefixes.length ? '前缀正常' : '缺少前缀'
  })
  const ifaces = $derived(latest?.ifaces ?? [])
  const ppp = $derived(ifaces.find(i => i.name === 'pppoe-wan'))
  const iface = $derived.by(() => {
    if (chosen && ifaces.some(i => i.name === chosen)) return chosen
    return ppp?.name ?? [...ifaces].sort((a,b)=>b.rx_total+b.tx_total-a.rx_total-a.tx_total)[0]?.name ?? ''
  })
  const current = $derived(ifaces.find(i => i.name === iface))
  // 将当前接口放在首行，避免接口较多时图表与可见列表脱节。
  const ordered = $derived(current ? [current, ...ifaces.filter(i=>i!==current)] : ifaces)
  const used = $derived(latest?.mem_total ? latest.mem_used / latest.mem_total * 100 : null)
  const resources = $derived([
    { name:'CPU', value:latest?.cpu, unit:'%' },
    { name:'内存', value:used, unit:'%' },
    { name:'温度', value:latest?.temp_c, unit:' °C' },
  ])
  const links = $derived([
    { name:'互联网', icon:Globe, url:'wan', text:ppp ? 'PPPoE 接口可见' : '查看 WAN', good:!!ppp },
    { name:'IPv6', icon:Waypoints, url:'ipv6', text:v6state, good:v6state==='前缀正常' },
    { name:'局域网', icon:Network, url:'devices', text:leases == null?'暂不可用':leases+' 份租约', good:false },
    { name:'Tailscale', icon:Orbit, url:'tailscale', text:vpn, good:vpn==='已连接' },
  ])
  function pickIface(value: string) {
    chosen = value
    try { localStorage.setItem('ferrite.iface', value) } catch { /* 本次选择仍然可用 */ }
  }
  function eventTime(ts: number) {
    const d = new Date(ts*1000)
    return d.toDateString()===new Date().toDateString() ? formatClock(ts*1000)
      : d.toLocaleString('zh-CN',{ month:'numeric',day:'numeric',hour:'2-digit',minute:'2-digit',hour12:false })
  }

  onMount(() => {
    try { chosen = localStorage.getItem('ferrite.iface') ?? '' } catch { /* 使用自动选择 */ }
    const stop = startLive()
    let stopped = false
    let loading = false
    let timer: ReturnType<typeof setTimeout>
    api<HostInfo>('GET','/api/overview/info').then(x => { info=x; live.version=x.version }).catch(()=>{})
    async function update() {
      if (!admin || stopped || document.hidden || loading) return
      loading = true
      await Promise.all([
        ipv6().then(r => v6=r).catch(()=>v6=null),
        getLeaseCount().then(n=>leases=n).catch(()=>leases=null),
        getAudit({},undefined,4).then(r=>{events=r.items; logError=false}).catch(()=>logError=true),
        connectionLabel().then(label => vpn=label).catch(()=>vpn='暂不可用'),
      ])
      loading = false
      if (!stopped && !document.hidden) timer=setTimeout(update,30000)
    }
    function visibility() {
      visible = !document.hidden
      clearTimeout(timer)
      if (visible) void update()
    }
    document.addEventListener('visibilitychange',visibility)
    void update()
    return () => {
      stopped=true
      clearTimeout(timer)
      document.removeEventListener('visibilitychange',visibility)
      stop()
    }
  })
</script>

{#snippet rate(up: boolean, bytes?: number)}
  {@const parts = bytes == null ? ['—',''] : formatBitrate(bytes).split(' ')}
  <div>
    <div class="rate-label" class:up>
      {#if up}<ArrowUp size={17}/>上传{:else}<ArrowDown size={17}/>下载{/if}
    </div>
    <strong class="speed">{parts[0]}</strong> <span class="unit">{parts[1]}</span>
  </div>
{/snippet}

<div class="page-heading">
  <h1>网络总览</h1>
  <span class="uptime dim"><Clock3 size={16}/>{latest ? '已运行 '+formatUptime(latest.uptime) : '等待数据'}</span>
</div>
<div class="overview-grid" class:limited={!admin}>
  <section class="traffic">
    <div class="titlebar">
      <h2>实时流量</h2>
      <div class="selectors">
        <select class="control" aria-label="选择网卡" value={iface} onchange={e=>pickIface(e.currentTarget.value)}>
          {#each ifaces as i (i.name)}<option value={i.name}>{i.name}</option>{:else}<option>等待网卡</option>{/each}
        </select>
        <div class="segments" role="group" aria-label="时间范围">
          {#each [60,120] as n}
            <button aria-pressed={seconds===n} onclick={()=>seconds=n}>{n/60} 分钟</button>
          {/each}
        </div>
      </div>
    </div>
    <div class="rates">
      {@render rate(false,current?.rx_bytes_per_sec)}
      {@render rate(true,current?.tx_bytes_per_sec)}
    </div>
    {#if visible && iface}
      {#if detailed}<Chart {iface} {seconds}/>{:else}<TrafficPlot {iface} {seconds}/>{/if}
    {:else}
      <div class="empty dim">等待网络接口数据…</div>
    {/if}
    <div class="totals dim">
      <span>累计下载 <b>{current?formatBytes(current.rx_total):'—'}</b></span>
      <span>累计上传 <b>{current?formatBytes(current.tx_total):'—'}</b></span>
      <button class="more-link" aria-pressed={detailed} aria-label={detailed?'简洁图表':'详细图表'} onclick={()=>detailed=!detailed}>
        <span>{detailed?'简洁图表':'详细图表'}</span><ChartSpline size={17}/>
      </button>
    </div>
  </section>

  <section class="gateway">
    <div class="titlebar"><h2>主网关</h2>
      <span class="state-label" class:good={live.status==='live'}>{live.status==='live'?'在线':live.status==='connecting'?'连接中':'重连中'}</span>
    </div>
    <div class="model">
      <img src={gateway} alt="网关示意图" width="300" height="152"/>
      <div><strong>{info?.cpu_brand || info?.hostname || 'Ferrite'}</strong>
        <div class="dim">{info ? [info.cpu_cores+' 核',formatBytes(info.mem_total),info.os].filter(Boolean).join(' · ') : '正在读取主机信息…'}</div>
      </div>
    </div>
    <div class="resources">
      {#each resources as metric}
        <div class="resource">
          <span>{metric.name}</span>
          <span class="meter-track" aria-hidden="true"><span style:width={Math.min(100,Math.max(0,metric.value??0))+'%'}></span></span>
          <b>{metric.value==null?'—':Math.round(metric.value)+metric.unit}</b>
        </div>
      {/each}
    </div>
  </section>

  {#if admin}
    <section class="status">
      <div class="titlebar"><h2>网络状态</h2><a href="#router" class="more-link">路由状态<ArrowUpRight size={15}/></a></div>
      {#each links as item}
        <a class="line" href={'#'+item.url} data-testid={item.url==='ipv6'?'overview-ipv6':undefined}>
          <item.icon size={18}/><span>{item.name}</span>
          <span class="result" class:state-label={item.good || item.url==='ipv6' || item.url==='tailscale'} class:good={item.good}>{item.text}</span>
          <ChevronRight size={16}/>
        </a>
      {/each}
    </section>
  {/if}
  <section class="interfaces">
    <div class="titlebar"><h2>接口流量</h2>{#if admin}<a class="more-link" href="#traffic">流量详情<ArrowUpRight size={15}/></a>{/if}</div>
    <table class="data-table" aria-label="接口流量">
      <thead><tr><th>接口</th><th>下载</th><th>上传</th><th>累计下载</th><th>累计上传</th></tr></thead>
      <tbody>
        {#each expanded ? ordered : ordered.slice(0,6) as i (i.name)}
          <tr>
            <td><button aria-pressed={i.name===iface} onclick={()=>pickIface(i.name)}>{i.name}</button></td>
            <td><ArrowDown size={14}/>{formatBitrate(i.rx_bytes_per_sec)}</td>
            <td><ArrowUp size={14}/>{formatBitrate(i.tx_bytes_per_sec)}</td>
            <td>{formatBytes(i.rx_total)}</td><td>{formatBytes(i.tx_total)}</td>
          </tr>
        {/each}
      </tbody>
    </table>
    {#if ifaces.length>6}<button class="more-link" aria-expanded={expanded} onclick={()=>expanded=!expanded}>{expanded?'收起接口':'全部接口（'+ifaces.length+'）'}</button>{/if}
  </section>
  {#if admin}
    <section class="recent">
      <div class="titlebar"><h2>最近事件</h2><a class="more-link" href="#logs">全部日志<ArrowUpRight size={15}/></a></div>
      {#if logError}<p class="dim">审计日志暂时不可用</p>
      {:else if !events}<p class="dim">正在读取…</p>
      {:else}
        {#each events as event (event.id)}
          <div class="line">
            <time class="dim">{eventTime(event.ts)}</time>
            <span title={AUDIT_MODULE_TEXT[event.module??''] ?? CATEGORY_TEXT[event.category]}>
              {#if event.result!=='ok'}<span class="attention"><TriangleAlert size={14}/> 注意</span>{/if}
              {auditTitle(event)}
            </span>
          </div>
        {:else}<p class="dim">暂无事件</p>{/each}
      {/if}
    </section>
  {/if}
</div>

<details bind:open={showDetails}>
  <summary class="titlebar"><h2>系统详情</h2><ChevronDown size={18}/></summary>
  {#if showDetails}
    <dl class="facts">
      {#each [
        ['主机名',info?.hostname],['内核',info?.kernel],['架构',info?.arch],
        ['负载 · 1 / 5 / 15 分钟',latest?.load.map(v=>v.toFixed(2)).join(' / ')],
        ['内存已用 / 可用',latest?formatBytes(latest.mem_used)+' / '+formatBytes(latest.mem_total-latest.mem_used):null],
        ['交换分区',latest?.swap_total?formatBytes(latest.swap_used)+' / '+formatBytes(latest.swap_total):'未启用'],
        ...(admin ? [
          ['IPv6 运营商委派',v6?.ipv6?.delegated],['局域网前缀',v6?.ipv6?.lan_prefixes.map(p=>p+'/64').join('、')],
          ['本地地址 ULA',v6?.router_ula],['最近前缀变化',v6?.ipv6?.last_change_ms?new Date(v6.ipv6.last_change_ms).toLocaleString('zh-CN'):null]
        ] : [])
      ] as row}
        <div><dt class="dim">{row[0]}</dt><dd>{row[1] || '—'}</dd></div>
      {/each}
    </dl>
    <div class="flex flex-wrap gap-4 my-4">
      {#each latest?.cpu_cores??[] as percent,i}<span>CPU {i} · {percent.toFixed(1)}%</span>{/each}
    </div>
  {/if}
</details>

<style>
  .overview-grid { display:grid; grid-template-columns:minmax(0,2.05fr) minmax(300px,1fr); grid-template-areas:"plot gateway" "interfaces network" "interfaces recent"; grid-template-rows:auto auto 1fr; position:relative; }
  .overview-grid::after { content:""; position:absolute; inset-block:0; right:max(300px,32.787%); border-right:1px solid var(--rule); }
  .overview-grid section { display:flex; flex-direction:column; min-width:0; }
  .traffic { grid-area:plot; padding-bottom:var(--s8); }
  .gateway { grid-area:gateway; }
  .interfaces { grid-area:interfaces; }
  .status { grid-area:network; padding-bottom:var(--s6); }
  .recent { grid-area:recent; }
  .traffic,.interfaces { margin-right:var(--gutter); }
  .gateway,.status,.recent { margin-left:var(--gutter); }
  .interfaces,.status,.recent,details { border-top:1px solid var(--line); padding-top:var(--s6); }
  .uptime,.rate-label,.selectors,.rates,.totals,.line { display:flex; align-items:center; gap:var(--s2); }
  .selectors { gap:var(--s3); }
  .selectors select { padding-right:var(--s7); width:9.5em; text-overflow:ellipsis; overflow:hidden; }
  .rates { gap:var(--s14); margin:var(--s6) 0 var(--s3); }
  .rate-label { gap:var(--s1); margin-bottom:var(--s1); font-size:var(--sm); font-weight:580; color:var(--hot); }
  .rate-label.up { color:var(--up); }
  .speed { font-size:var(--number); line-height:1.15; font-weight:590; letter-spacing:-.035em; }
  .unit { margin-left:var(--s1); color:var(--dim); }
  .totals { gap:var(--s6); flex-wrap:wrap; margin-top:var(--s5); }
  .totals b { font-weight:550; padding-left:var(--s1); }
  .totals button,.result { margin-left:auto; }
  .model { margin-top:var(--s3); text-align:center; flex:1; display:flex; flex-direction:column; justify-content:center; gap:var(--s2); }
  .model img { width:min(212px,75%); height:auto; margin:auto auto 0; }
  .model>div { margin-bottom:auto; }
  .model strong { display:block; font-size:var(--md); margin-bottom:var(--s1); }
  .resources { margin:var(--s6) 0 var(--s7); display:grid; gap:var(--s4); }
  .resource { display:grid; grid-template-columns:var(--s10) 1fr var(--s12); gap:var(--s3); align-items:center; font-size:var(--sm); }
  .resource b { text-align:right; font-weight:540; }
  .status .titlebar,.recent .titlebar { margin-bottom:var(--s2); }
  .line { gap:var(--s3); min-height:var(--s10); }
  .line :global(svg) { color:var(--dim); }
  .line:hover span:first-of-type { color:var(--hot); }
  .result { font-size:var(--sm); text-align:right; }
  .recent time { flex:none; width:5em; font:var(--xs)/1.4 var(--mono); }
  .interfaces .titlebar { margin-bottom:var(--s4); }
  .interfaces>button { margin:var(--s4) auto 0; }
  .interfaces table { font-size:var(--sm); }
  .interfaces td:first-child { font-family:var(--mono); }
  td button { text-align:left; color:var(--ink); }
  td button:hover,td button[aria-pressed=true] { color:var(--hot); }
  td :global(svg) { display:none; }
  td:not(:first-child),th:not(:first-child) { text-align:right; white-space:nowrap; }
  details { margin-top:var(--s6); }
  summary::-webkit-details-marker { display:none; }
  details[open] summary :global(svg) { transform:rotate(180deg); }
  .facts { display:grid; grid-template-columns:repeat(auto-fit,minmax(min(100%,225px),1fr)); gap:var(--s5); margin-top:var(--s5); }
  .empty { min-height:200px; display:grid; place-items:center; }
  @media(min-width:761px) {
    table :is(th,td) { padding-inline:var(--s2); }
    table td { height:var(--s14); }
  }
  @media(max-width:1100px) {
    .overview-grid { grid-template-columns:repeat(2,minmax(0,1fr)); grid-template-areas:"plot plot" "gateway network" "interfaces interfaces" "recent recent"; gap:var(--gap); grid-template-rows:auto; }
    .overview-grid.limited { grid-template-areas:"plot plot" "gateway gateway" "interfaces interfaces"; }
    .overview-grid::after { display:none; }
    .overview-grid section { margin:0; padding-bottom:0; }
    .gateway { border-top:1px solid var(--line); padding-top:var(--s6); }
    .model { flex-direction:row; align-items:center; justify-content:flex-start; gap:var(--s4); text-align:left; }
    .model img { width:32%; margin:0; max-width:148px; }
    .model>div { margin:0; min-width:0; }
    .resources { margin:var(--s5) 0 0; gap:var(--s3); }
  }
  @media(max-width:760px) {
    .overview-grid,.overview-grid.limited { display:flex; flex-direction:column; gap:var(--s6); }
    .uptime { font-size:var(--xs); gap:var(--s1); }
    .selectors { flex:1; gap:var(--s2); justify-content:flex-end; min-width:0; }
    .selectors select { width:min(46%,9em); padding-inline:var(--s2) var(--s6); font:var(--xs)/1.5 var(--mono); }
    .segments button { font-size:var(--xs); min-height:var(--s9); }
    .rates { margin:var(--s5) 0 var(--s2); gap:var(--s4); }
    .rates>div { flex:1; }
    .unit { margin:0; font-size:var(--sm); }
    .totals { margin-top:var(--s2); font-size:var(--xs); gap:var(--s2); justify-content:space-between; }
    .totals button span { display:none; }
    .totals button { margin:0; justify-content:center; }
    .totals b { padding:0; }
    .line { min-height:var(--s11); }
    .interfaces .titlebar { margin-bottom:var(--s2); }
    table tr { grid-template-columns:minmax(0,1fr) auto auto; padding:0; }
    table td { font-size:var(--xs); }
    td button { min-height:var(--s11); }
    td:nth-child(n+4) { display:none; }
    td :global(svg) { display:inline; color:var(--hot); }
    td:nth-child(3) :global(svg) { color:var(--up); }
  }
  @media(max-width:380px) {
    .selectors { gap:var(--s1); }
    .selectors select { padding-left:var(--s1); } .segments button { padding-inline:var(--s1); }
    .totals { gap:var(--s1); }
    .totals b { display:block; }
    .uptime { max-width:53%; }
  }
</style>
