<script lang="ts">
  import { onMount } from 'svelte'
  import { Cable, ChevronRight, RefreshCw, Search, X } from '@lucide/svelte'
  import { deviceIcon } from './deviceIcon'
  import UsageChart from './UsageChart.svelte'
  import Quality from './Quality.svelte'
  import { clear, clock, deviceName, display, history, overview, presence, rename, type History, type Report, type Station, type Pair } from './traffic'
  import { formatBitrate, formatBytes } from './format'
  const policyPage = () => import('./Policy.svelte')
  let view = $state('设备用量')
  let report = $state.raw<Report>()
  let trend = $state.raw<History>()
  let detail = $state.raw<History>()
  let picked = $state.raw<Station>()
  let alias = $state('')
  let period = $state<'today'|'month'>('today')
  let sort = $state<'total'|'down'|'up'>('total')
  let query = $state('')
  let page = $state(0)
  let error = $state('')
  let notice = $state('')
  let problem = $state('')
  let busy = $state(false)
  let saving = $state(false)
  let pass = $state('')
  let checked = $state(false)
  let modal: HTMLDialogElement
  let erase: HTMLDialogElement
  let request = 0
  const rows = $derived(report?.rows ?? [])
  const devices = $derived(rows.filter(r=>r.mac!=='unassigned'))
  const online = $derived(devices.filter(r=>r.online))
  const sum = (key: 'today'|'month'|'rate') => rows.reduce((t,r)=>({down:t.down+(r[key]?.down??0),up:t.up+(r[key]?.up??0)}),{down:0,up:0})
  const usage = $derived(sum(period))
  const live = $derived(sum('rate'))
  const running = $derived(report?.fresh && report?.wan)
  const total = (p: Pair) => p.down+p.up
  const metric = (r: Station) => sort==='total'?total(r[period]):r[period][sort]
  const found = $derived(rows.filter(r=>[display(r),r.hostname??'',r.vendor??'',r.mac,r.port??'',...r.addresses].some(s=>s.toLowerCase().includes(query.trim().toLowerCase()))).sort((a,b)=>metric(b)-metric(a)))
  const pages = $derived(Math.max(1, Math.ceil(found.length/12)))
  const index = $derived(Math.min(page,pages-1))
  const visible = $derived(found.slice(index*12,index*12+12))
  const groups = $derived.by(()=>{
    const map = new Map<string, Station[]>()
    for (const r of devices) {
      const name = r.port || '端口未知'
      const list = map.get(name) ?? []
      list.push(r)
      map.set(name,list)
    }
    return Array.from(map.entries()).sort(([a],[b])=>a.localeCompare(b))
  })
  const desc = (e:unknown) => e instanceof Error ? e.message : '读取失败'
  async function refresh() {
    if (busy) return
    busy=true
    try {
      const [state,h] = await Promise.all([overview(),history(null)])
      report=state
      trend=h
      error=''
    } catch(e) {error=desc(e)}
    finally {busy=false}
  }
  onMount(()=>{
    void refresh()
    const poll = () => {if(!document.hidden && !modal.open && !erase.open && view!=='连接质量') void refresh()}
    document.addEventListener('visibilitychange',poll)
    const timer=setInterval(poll,15000)
    return ()=>{ clearInterval(timer);document.removeEventListener('visibilitychange',poll) }
  })
  async function select(row:Station) {
    const n=++request
    picked=row
    detail=undefined
    alias=row.alias
    problem=notice=''
    modal.showModal()
    try {
      const h=await history(row.mac)
      if(n===request) detail=h
    } catch(e) {if(n===request) problem=desc(e)}
  }
  async function save(e:SubmitEvent) {
    e.preventDefault()
    if(!picked||saving) return
    saving=true
    problem=''
    try {
      await rename(picked.mac,alias,picked.alias)
      modal.close()
      notice='设备别名已保存。'
      await refresh()
    } catch(e) {problem=desc(e)}
    finally {saving=false}
  }
  async function reset(e:SubmitEvent) {
    e.preventDefault()
    if(!checked||!pass||saving) return
    saving=true
    try {
      await clear(pass)
      erase.close()
      notice='已清空流量统计，别名和上下线记录已保留。'
      await refresh()
    } catch(e) {problem=desc(e)}
    finally {saving=false;pass='';checked=false}
  }
</script>

{#snippet dot(r:Station)}
  <span class="state-label" class:good={r.online}>{presence(r.online)}
  </span>
{/snippet}
<div class="page-heading">
  <h1>流量与连接</h1>
  {#if view!=='连接质量'}
    <div class="line dim">
      {#if report?.last}{clock(report.last).split(' ').at(-1)} 更新{/if}
      <button aria-label="刷新流量" class="icon-action" disabled={busy} onclick={refresh}><RefreshCw size={16}/></button>
    </div>
  {/if}
</div>
<div class="tab-strip">
  {#each ['设备用量','端口拓扑','连接质量','设备策略'] as name}
    <button aria-pressed={view===name} onclick={()=>{view=name;notice='';if(name!=='连接质量') void refresh()}}>{name}</button>
  {/each}
</div>
{#if view==='连接质量'}
  <Quality/>
{:else if view==='设备策略'}
  {#await policyPage()}
    <p class="dim">正在加载设备策略…</p>
  {:then module}
    <module.default {report}/>
  {:catch}
    <p role="alert">设备策略加载失败，请刷新。</p>
  {/await}
{:else}
  {#if error}<p role="alert">{error}</p>{/if}
  {#if notice}<p class="good" role="status">{notice}</p>{/if}
  {#if report}
    {#if report.storage_error}<p role="alert">统计存储异常，历史数据可能不完整。请检查系统盘和面板日志。</p>{/if}
    {#if report.truncated}<p role="alert">设备或计数集合已达上限，部分设备和流量可能未计入。</p>{/if}
    {#if !report.fresh}
      <p class="hint">当前未收到有效采样，请检查 br-lan、执行服务和待确认变更。历史用量仍可查看。</p>
    {:else if !report.wan}
      <p class="hint">流量统计未启用。可在防火墙选择统计出口并核对变更。<a class="more-link" href="#firewall">防火墙设置 <ChevronRight size={14}/></a></p>
    {/if}
    {#if view==='设备用量'}
      <div class="summary">
        <div><span class="dim">在线设备</span><strong>{report.fresh?online.length:'—'} <small>/ {devices.length}</small></strong></div>
        {#each ['down','up'] as dir}
          {@const key=dir==='down'?'down':'up'}
          {@const amount=formatBytes(usage[key]).split(' ')}
          <div>
            <span class="dim">{period==='today'?'今日':'本月'}{key==='down'?'下载':'上传'}</span>
            <strong>{amount[0]} <small>{amount[1]}</small></strong>
          </div>
        {/each}
      </div>
      <section aria-label="设备用量">
        <div class="toolbar">
          <label class="search-field"><Search size={16}/><input type="search" aria-label="搜索流量设备" placeholder="搜索设备" bind:value={query} oninput={()=>page=0}/></label>
          <select class="control" aria-label="流量排序" bind:value={sort} onchange={()=>page=0}>
            <option value="total">总量优先</option><option value="down">下载优先</option><option value="up">上传优先</option>
          </select>
          <div class="segments" role="group" aria-label="统计周期">
            {#each ['today','month'] as p}
              <button aria-pressed={period===p} onclick={()=>{period=p==='today'?'today':'month';page=0}}>{p==='today'?'今日':'本月'}</button>
            {/each}
          </div>
        </div>
        <table class="data-table" aria-label="设备用量排行">
          <thead><tr><th>设备名称</th><th>活动状态</th><th>桥端口</th><th>下载</th><th>上传</th><th>用量占比</th></tr></thead>
          <tbody>
            {#each visible as r (r.mac)}
              {@const share=total(usage)?100*total(r[period])/total(usage):0}
              {@const Icon=deviceIcon(r.hostname||display(r))}
              <tr>
                <td class="name"><button class="identity" aria-label={'查看用量 '+display(r)} onclick={()=>select(r)}>
                  <Icon size={19}/><span>{display(r)}</span>
                </button></td>
                <td class="active">{#if r.mac==='unassigned'}—{:else}{@render dot(r)}{/if}</td>
                <td class="dim port">{r.port??'—'}</td>
                <td class="download"><span>下载</span>{formatBytes(r[period].down)}</td>
                <td class="upload"><span>上传</span>{formatBytes(r[period].up)}</td>
                <td class="ratio"><span class="share"><span class="meter-track"><span style:width={share+'%'}></span></span>{share.toFixed(1)}%</span></td>
              </tr>
            {/each}
          </tbody>
        </table>
        {#if !visible.length}<p class="dim">{query?'没有匹配的设备':'暂无设备记录。可从有效租约或网桥邻居中自动识别。'}</p>{/if}
        <div class="titlebar dim">
          <span>共 {found.length} 项</span>
          {#if pages>1}
            <div class="line">
              <button class="control" disabled={!index} onclick={()=>page=index-1}>上一页</button>
              {index+1} / {pages}
              <button class="control" disabled={index+1===pages} onclick={()=>page=index+1}>下一页</button>
            </div>
          {/if}
          <button class="more-link danger" disabled={saving||busy||report.storage_error} onclick={()=>{problem=notice='';erase.showModal()}}>清空用量</button>
        </div>
        <div class="titlebar outlet">
          <span class="dim">统计出口　{report.wan??'未启用'}{#if running}　下载 {formatBitrate(live.down)}　上传 {formatBitrate(live.up)}{/if}</span>
          <a href="#firewall" class="more-link">防火墙设置<ChevronRight size={14}/></a>
        </div>
        <p class="dim">只计所选 WAN 与 br-lan 之间的转发流量。按 MAC 合并 IPv4 和 IPv6。地址冲突、换主或缺少映射时列为未归属。初次采样、重载或中断后重新建立基线，期间用量可能少计。</p>
        <p class="dim">邻居可达或近期有转发活动时标记在线。连续约 3 分钟无活动推测离线，休眠设备可能误判。仅持有租约时状态未知。</p>
      </section>
      {#if trend}
        <section class="surface padded block"><UsageChart history={trend} today={report.date}/></section>
      {/if}
    {:else}
      <section class="surface padded block">
        <div class="titlebar"><h2>局域网拓扑</h2><span class="dim">br-lan · {devices.length} 台设备</span></div>
        <p class="dim">根据网桥转发表归类。交换机或无线接入点后的设备会显示在同一端口，无法推断下级连接。</p>
        <div class="ports">
          {#each groups as [port,list]}
            <div class="branch">
              <div class="line"><span class="icon-tile"><Cable size={18}/></span><b>{port}</b><small>{list.length} 台</small></div>
              {#each list as row}
                <button class="node" onclick={()=>select(row)}><span>{display(row)}</span>{@render dot(row)}</button>
              {/each}
            </div>
          {:else}<span class="dim">等待局域网设备活动</span>{/each}
        </div>
      </section>
    {/if}
  {:else if busy}<p class="dim">正在读取设备记录…</p>{/if}
{/if}
<dialog class="surface padded" bind:this={modal} aria-label="设备用量详情" oncancel={e=>{if(saving)e.preventDefault()}}>
  {#if picked}
    <div class="titlebar"><h2>{display(picked)}</h2><button class="icon-action" aria-label="关闭用量详情" disabled={saving} onclick={()=>modal.close()}><X size={17}/></button></div>
    {#if picked.mac!=='unassigned'}
      <p class="dim">{picked.mac} · {picked.port??'端口未知'} · {presence(picked.online)}</p>
      <p>{picked.addresses.join('、') || '暂无当前地址'}</p>
      <p class="dim">{period==='today'?'今日':'本月'}用量占比 {total(usage)?(100*total(picked[period])/total(usage)).toFixed(1):'0.0'}%</p>
      {#if picked.rate}<p class="dim">实时下载 {formatBitrate(picked.rate.down)}　上传 {formatBitrate(picked.rate.up)}</p>{/if}
      <form class="line" onsubmit={save}>
        <input class="control" aria-label="设备别名" maxlength="32" placeholder="填写别名，留空恢复原名" bind:value={alias}/>
        <button class="control primary" disabled={saving||alias.trim()===picked.alias}>保存别名</button>
      </form>
      <p class="dim">名称来源　{deviceName(picked).source}</p>
      {#if picked.hostname}<p class="dim">{picked.named_lease===false?'历史主机名':'租约主机名'}　{picked.hostname}</p>{/if}
      {#if picked.vendor}<p class="dim">网卡厂商　{picked.vendor}，仅供辨认，可能与设备品牌不同。</p>{/if}
      <p class="dim">最近活动　{picked.last_seen?clock(picked.last_seen):'未知'}</p>
    {/if}
    {#if problem}<p role="alert">{problem}</p>{/if}
    {#if detail&&report}
      <UsageChart history={detail} today={report.date}/>
      {#if picked.mac!=='unassigned'}
        <h3>上下线记录</h3>
        {#each detail.events??[] as e}
          <div class="titlebar dim"><span class:good={e.online}>{e.online?'上线':'推测离线'}</span>{clock(e.at)}</div>
        {:else}<span class="dim">尚未观察到活动</span>{/each}
      {/if}
    {/if}
  {/if}
</dialog>
<dialog class="surface padded erase" bind:this={erase} aria-label="清空用量" onclose={()=>{pass='';checked=false}} oncancel={e=>{if(saving)e.preventDefault()}}>
  <form onsubmit={reset}>
    <h3>清空全部流量用量</h3>
    <p>将删除所有设备的日月用量并重新计数，操作无法撤销。保留别名、上下线记录和防火墙设置。</p>
    <label>当前管理员密码<input class="control" type="password" autocomplete="current-password" bind:value={pass} required/></label>
    <label class="line"><input type="checkbox" bind:checked={checked}/>确认删除全部用量</label>
    {#if problem}<p role="alert">{problem}</p>{/if}
    <div class="titlebar"><button type="button" class="control" disabled={saving} onclick={()=>erase.close()}>返回</button>
      <button class="control danger" disabled={saving||!pass||!checked}>确认清空</button></div>
  </form>
</dialog>
<style>
  .line,.node { display:flex; align-items:center; gap:var(--s2); min-width:0; }
  .summary { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); margin:var(--s8) 0; padding-bottom:var(--s7); border-bottom:1px solid var(--rule); }
  .summary div+div { border-left:1px solid var(--line); padding-left:var(--s6); }
  .summary strong { display:block; font-size:var(--xl); line-height:1.25; letter-spacing:-.035em; margin-top:var(--s2); }
  small { color:var(--dim); font-size:var(--sm); font-weight:450; letter-spacing:0; }
  .segments { margin-left:auto; }
  .outlet { margin-top:var(--s5); }
  .block { margin-top:var(--gap); }
  .hint { padding:var(--s3); background:var(--chrome); }
  table { margin:var(--s4) 0; }
  th:nth-child(n+4),td:nth-child(n+4) { text-align:right; white-space:nowrap; }
  .identity { max-width:285px; }
  .identity span,.node>span:first-child { min-width:0; }
  .download span,.upload span { display:none; }
  .share { display:grid; grid-template-columns:minmax(36px,86px) 4.5em; align-items:center; justify-content:end; }
  .share .meter-track span { background:var(--brand); }
  .ports { display:grid; gap:var(--gap); margin-top:var(--gap); }
  p {line-height:1.65;font-size:var(--text);margin-top:11px}
  .danger,[role=alert] {color:var(--danger)}
  button:disabled {opacity:.5}
  .ports {grid-template-columns:repeat(auto-fit,minmax(min(270px,100%),1fr));align-items:start}
  .branch {min-width:0;padding-block:var(--s4);border-top:1px solid var(--line)}
  .branch .line {margin-bottom:10px}
  .node {border-top:1px solid var(--rule);padding:12px 0;justify-content:space-between;text-align:left;width:100%;font-size:var(--text)}
  .node:hover {color:var(--hot)}
  dialog {width:min(560px,calc(100% - 24px));margin:auto;color:var(--ink);max-height:90dvh;overflow-y:auto}
  dialog::backdrop {background:var(--scrim)}
  dialog form.line {margin:14px 0}
  dialog form.line input {flex:1}
  dialog form.line button {flex:none}
  dialog h3 {font-size:var(--lg);font-weight:640;margin:10px 0}
  dialog p {margin-bottom:var(--s3)}
  .erase {width:min(430px,calc(100% - 24px))}
  .erase input[type=password] {display:block;width:100%;margin:8px 0 16px}
  .erase .line {margin-bottom:var(--s5)}
  @media(max-width:1000px) {
    .port,th:nth-child(3) { display:none; }
    .identity { max-width:175px; }
    .search-field { width:35%; }
  }
  @media(max-width:760px) {
    .summary { grid-template-columns:1fr 1.15fr 1.1fr; gap:var(--s2); margin:var(--s5) 0; padding-bottom:var(--s5); }
    .summary div+div { border:0; padding:0; }
    .summary strong { font-size:1.25rem; margin-top:var(--s1); }
    .summary small { font-size:var(--xs); }
    .toolbar { gap:var(--s2); }
    .search-field { flex:1; padding-inline:var(--s2); }
    .search-field input::placeholder { font-size:var(--sm); }
    .segments button { min-height:38px; }
    .toolbar select { font-size:var(--sm); }
    tr { position:relative; grid-template-columns:1fr auto; grid-template-areas:"name active" "down up"; }
    .name { grid-area:name; }
    .active { grid-area:active; text-align:right; }
    .download,.upload { font-size:var(--sm); }
    td.download { grid-area:down; text-align:left; padding-left:var(--s7); }
    .upload { grid-area:up; }
    .download span,.upload span { display:inline; color:var(--hot); font-size:var(--xs); margin-right:var(--s2); }
    .upload span { color:var(--up); }
    .ratio { display:none; }
    .identity { max-width:100%; }
    .identity::after { content:''; position:absolute; inset:0; }
  }
  @media(max-width:380px) {
    .summary strong { font-size:var(--lg); }
    .toolbar select { padding-left:var(--s1); }
    .segments button { padding-inline:var(--s1); }
  }
</style>
