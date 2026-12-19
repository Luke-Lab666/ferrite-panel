<script lang="ts">
  import { onMount } from 'svelte'
  import { Activity, Gauge, X } from '@lucide/svelte'
  import { checks, test, clock, links, type Point, type Echo, type Measurement } from './traffic'
  import { formatBitrate } from './format'
  let points = $state.raw<Point[]>([])
  let stale = $state(false)
  const last = $derived(points.at(-1))
  const drops = $derived(points.reduce((sum,p)=>sum+(p.drops??0),0))
  const errors = $derived(points.reduce((sum,p)=>sum+(p.errors??0),0))
  const measured = $derived(points.filter(p=>p.drops!=null && p.errors!=null).length)
  const summary = (p:Point) => !p.interface ? '未发现主表默认路由或无法读取' : p.carrier===false ? '链路断开' :
    p.errors==null || p.drops==null ? '等待连续采样' : '接口丢弃 '+p.drops+' · 错误 '+p.errors
  let results = $state.raw<Measurement[]>([])
  let dialog: HTMLDialogElement
  let speed = $state(false)
  let running = $state(false)
  let error = $state('')
  let loading = $state(true)
  const current = $derived(results[0])
  const latency = (e: Echo | null) => e?.avg_ms != null ? e.avg_ms.toFixed(1)+' ms' : e ? '无响应' : '不可用'
  const loss = (e: Echo | null) => e ? '丢包 '+Math.round(100*(1-e.received/e.sent))+'% · 收到 '+e.received+'/'+e.sent : '请检查网络与 ping 权限'
  const rate = (bps: number | null) => bps == null ? '未完成' : formatBitrate(bps/8)
  const fields = $derived(current ? [
    ['IPv4 往返', latency(current.ipv4), loss(current.ipv4)],
    ['IPv6 往返', latency(current.ipv6), loss(current.ipv6)],
    ['系统解析', current.dns_ms == null ? '失败' : current.dns_ms+' ms',
      current.dns_ms == null ? '未取得地址' : [current.has_a?'A':'',current.has_aaaa?'AAAA':''].filter(Boolean).join(' / ')],
  ] : [])
  onMount(() => {
    checks().then(v => results=v).catch(e=>error=e.message).finally(()=>loading=false)
    let polling=false
    const refresh=async()=>{
      if(document.hidden || polling) return
      polling=true
      try {points=await links();stale=false} catch {stale=true} finally {polling=false}
    }
    void refresh()
    const timer=setInterval(refresh,30000)
    document.addEventListener('visibilitychange',refresh)
    return ()=>{clearInterval(timer);document.removeEventListener('visibilitychange',refresh)}
  })
  function open(withSpeed:boolean) {
    speed=withSpeed
    dialog.showModal()
  }
  async function run() {
    if (running) return
    dialog.close()
    running=true
    error=''
    try { results = [await test(speed), ...results].slice(0,20) }
    catch(e) { error = e instanceof Error ? e.message : '检查失败' }
    finally { running=false }
  }
</script>

<section class="surface padded">
  <div class="titlebar"><h2>出口链路</h2><span class="dim">{last?.interface ?? '未识别出口'} · 最近一小时</span></div>
  {#if stale}<p role="alert">采样暂不可用，以下为上次数据。</p>{/if}
  {#if last}
    <p>{summary(last)} <span class="dim">· {clock(last.at)}</span></p>
    <div class="spark" aria-label="链路观察记录">
      {#each points as p}
        <span class:bad={p.carrier===false} class:warn={p.drops||p.errors}
          class:normal={p.drops===0 && p.errors===0 && p.carrier===true}
          title={clock(p.at)+' · '+(p.interface||'未知')+' · '+summary(p)}></span>
      {/each}
    </div>
    <p class="dim">有效区间 {measured} · 累计接口丢弃 {measured?drops:'—'} · 累计错误 {measured?errors:'—'}</p>
  {:else}<p class="dim">等待 Linux 接口采样。</p>{/if}
  <p class="dim">每 30 秒只读检查 IPv4 主路由表的默认出口。绿色为正常，橙色为丢弃或错误，红色为断开，灰色为缺少连续数据。接口计数与下方的 ICMP 丢包率分别统计。</p>
</section>
<section class="surface padded">
  <div class="titlebar">
    <h2>连接质量</h2>
    <div class="actions">
      <button class="control" disabled={loading||running} onclick={()=>open(false)}><Activity size={16}/>检查连接</button>
      <button class="control" disabled={loading||running} onclick={()=>open(true)}><Gauge size={16}/>限量测速</button>
    </div>
  </div>
  <p class="dim">从路由器检查 IPv4、IPv6 和系统域名解析。每次只在确认后连接 Cloudflare，结果仅反映当时到该服务的路径。</p>
  {#if running}<p class="good" role="status">正在{speed?'测速':'检查连接'}，预计 40 秒内完成…</p>{/if}
  {#if error}<p role="alert">{error}</p>{/if}
  {#if current}
    <div class="metrics">
      {#each fields as row}
        <div><span class="dim">{row[0]}</span><strong>{row[1]}</strong><span class="dim">{row[2]}</span></div>
      {/each}
    </div>
    {#if current.speed}
      <div class="actions"><b>↓ {rate(current.down_bps)}</b><b>↑ {rate(current.up_bps)}</b></div>
    {/if}
    <p class="dim">最近检查于 {clock(current.at)}。无响应可能是 ICMP 受限。测速包含握手和传输开销，仅供估算。</p>
  {:else if !loading && !running}
    <p class="dim">本次面板启动后尚无结果。</p>
  {/if}
</section>
{#if results.length}
  <section class="surface padded">
    <div class="titlebar"><h2>检查记录</h2><span class="dim">仅在内存中保留最近 20 次</span></div>
    <table class="adaptive">
      <thead><tr><th>时间</th><th>IPv4</th><th>IPv6</th><th>解析</th><th>下载 / 上传</th></tr></thead>
      <tbody>{#each results as r}
        <tr>
          <td data-label="时间">{clock(r.at)}</td>
          <td data-label="IPv4"><span>{latency(r.ipv4)}<small>{loss(r.ipv4)}</small></span></td>
          <td data-label="IPv6"><span>{latency(r.ipv6)}<small>{loss(r.ipv6)}</small></span></td>
          <td data-label="解析">{r.dns_ms==null?'失败':r.dns_ms+' ms'}</td>
          <td data-label="下载 / 上传">{r.speed?rate(r.down_bps)+' / '+rate(r.up_bps):'未测速'}</td>
        </tr>
      {/each}</tbody>
    </table>
  </section>
{/if}
<dialog class="surface padded" bind:this={dialog} aria-label="确认外部请求">
  <div class="titlebar"><h2>{speed?'限量测速':'检查连接'}</h2><button class="icon-action" aria-label="关闭" onclick={()=>dialog.close()}><X size={17}/></button></div>
  <p>路由器将解析 speed.cloudflare.com，并向 Cloudflare 的 IPv4 和 IPv6 DNS 地址各发送最多 5 次回显请求。对方可见你的公网 IP。</p>
  {#if speed}<p>还将下载 8 MiB、上传 2 MiB 的测试数据。另有协议开销，可能短暂占用上网带宽。</p>{/if}
  <p class="dim">全机每分钟最多一次。离开页面后测试可能继续运行。</p>
  <div class="actions"><button class="control" onclick={()=>dialog.close()}>返回</button><button class="control primary" onclick={run}>{speed?'确认测速':'确认检查'}</button></div>
</dialog>

<style>
  section {margin-top:var(--gap)}
  .spark {display:grid;grid-template-columns:repeat(120,minmax(0,1fr));gap:1px;margin:14px 0;background:var(--canvas)}
  .spark span {height:34px;background:var(--line);border-radius:2px}
  .spark .normal {background:var(--up)}
  .spark .warn {background:var(--hot)}
  .spark .bad {background:var(--danger)}
  .actions {display:flex;gap:10px;align-items:center;flex-wrap:wrap}
  .metrics {display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:var(--gap);margin:20px 0}
  .metrics div {padding-block:var(--s3);border-bottom:1px solid var(--rule)}
  strong {font-size:clamp(23px,2vw,30px);display:block;margin:4px 0}
  p {margin:12px 0;line-height:1.7}
  b {color:var(--down)}
  b+b {color:var(--green)}
  table {width:100%;margin-top:var(--s3);font-size:var(--text)}
  th,td {padding:12px 6px;text-align:left;border-top:1px solid var(--rule)}
  th,small {color:var(--dim);font-weight:500}
  small {display:block}
  dialog {width:min(450px,calc(100% - 24px));max-height:90dvh;margin:auto;color:var(--ink)}
  dialog::backdrop {background:var(--scrim)}
  dialog .actions {justify-content:flex-end}
  [role=alert] {color:var(--danger)}
  button:disabled {opacity:.55}
  @media(max-width:680px) { .metrics {grid-template-columns:1fr} }
</style>
