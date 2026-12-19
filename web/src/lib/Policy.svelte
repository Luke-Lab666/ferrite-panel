<script lang="ts">
  import { onMount } from 'svelte'
  import { Activity, Clock3, Gauge, Plus, RefreshCw, Trash2, X } from '@lucide/svelte'
  import { display, type Report } from './traffic'
  import { formatBytes } from './format'
  import * as policy from './policy'
  let { report }: { report: Report | undefined } = $props()
  let snapshot = $state.raw<policy.Snapshot>()
  let config = $state<policy.Config>({wan:'',rules:[],cake_mbps:0})
  let rev = $state<string|null>(null)
  let saved = $state('')
  let preview = $state.raw<policy.Preview>()
  let selected = $state('')
  let busy = $state(false)
  let loading = false
  let message = $state('')
  let error = $state('')
  let password = $state('')
  let acknowledge = $state(false)
  let now = $state(Date.now())
  let offset = 0
  let dialog:HTMLDialogElement
  let banner:HTMLDivElement
  let counter = 0
  const devices = $derived((report?.rows??[]).filter(r=>r.mac!=='unassigned'))
  const available = $derived(devices.filter(r=>!config.rules.some(q=>q.mac===r.mac)))
  const active = $derived(snapshot?.live)
  const pending = $derived(snapshot?.pending)
  const remaining = $derived(Math.max(0,Math.ceil(((pending?.deadline_ms??0)-now)/1000)))
  const form = $derived<policy.Config>({...config,wan:config.rules.length || config.cake_mbps ? (config.wan||report?.wan||'') : ''})
  const dirty = $derived(JSON.stringify(form)!==saved)
  const canApply = $derived(!!snapshot?.protected && !dirty && !busy && !pending && !snapshot.other_pending && !!preview?.id)
  const name = (mac:string) => {
    const item=devices.find(r=>r.mac===mac)
    return item ? display(item) : mac
  }
  const text = (e:unknown) => e instanceof Error ? e.message : '设备策略请求失败'
  const rate = (n:number) => n ? n+' Mbps' : '未限速'
  function reset(d:policy.Draft) {
    config=structuredClone(d.config)
    rev=d.revision
    saved=JSON.stringify(d.config)
    preview=undefined
    selected=''
  }
  async function refresh(reload=false) {
    if(loading && !reload) return
    const current=++counter
    loading=true
    try {
      const result=await policy.status()
      if(current!==counter) return
      offset=result.server_now_ms-Date.now()
      now=result.server_now_ms
      if(!snapshot||reload) reset(result.draft)
      if(result.pending||result.draft.revision!==rev) preview=undefined
      snapshot=result
    } catch(e) { error=text(e);preview=undefined }
    finally { if(current===counter) loading=false }
  }
  onMount(()=>{
    void refresh()
    let seconds=0
    const poll=()=>{
      now=Date.now()+offset
      if(!document.hidden && !busy && !dialog.open && (++seconds%15===0 || (pending && (remaining===0 || seconds%3===0)))) void refresh()
    }
    const timer=setInterval(poll,1000)
    document.addEventListener('visibilitychange',poll)
    return ()=>{counter++;clearInterval(timer);document.removeEventListener('visibilitychange',poll)}
  })
  function add() {
    if(!available.some(r=>r.mac===selected)||config.rules.length>=64) return
    config.rules.push({mac:selected,up:0,down:0,quota:null,window:null})
    selected=''
    preview=undefined
  }
  async function run(action:'save'|'preview'|'confirm'|'rollback'|'apply'){
    if(busy)return
    if(action==='apply' && !(canApply && acknowledge && password && dialog.open))return
    busy=true
    error=message=''
    try{
      if(action==='save'){
        const d=await policy.save({revision:rev,config:form})
        reset(d)
        message='策略草稿已保存，尚未应用。'
        await refresh(true)
      }else if(action==='preview'&&rev){
        preview=await policy.preview(rev)
        if(!preview.id)error='预检未通过，请检查下方结果。'
      }else if(action==='apply' && preview?.id){
        const result=await policy.apply(preview.id,password)
        if(result.status!=='applied') throw new Error((result.message??'应用失败')+(result.rolled_back?'，已恢复原策略。':'，请核对运行状态。'))
        preview=undefined
        dialog.close()
        await refresh(true)
      }else if(pending){
        await policy.decide(pending.change_id,action==='confirm')
        message=action==='confirm'?'已确认保留设备策略。':'已恢复原策略，草稿保留。'
        await refresh(true)
      }
    } catch(e){
      error=text(e)
      if(action==='apply'){dialog.close();preview=undefined;await refresh()}
    }finally{
      password=''
      acknowledge=false
      busy=false
      if(action!=='preview' || error)banner?.scrollIntoView({block:'center'})
    }
  }
</script>

{#snippet summary(s:policy.Summary,title:string)}
  <div class="summary">
    <b>{title}</b>
    <p>{s.wan||'关闭'} · CAKE {s.cake_mbps?rate(s.cake_mbps):'关闭'}</p>
    {#each s.rules as r}
      <p><strong>{r.device}</strong><br/>{policy.describe(r)}</p>
    {:else}<small>无设备限制</small>{/each}
  </div>
{/snippet}

<div bind:this={banner} class="top">
  {#if error}<p role="alert">{error}</p>{/if}
  {#if message}<p class="good" role="status">{message}</p>{/if}
  {#if snapshot?.warning}<p role="alert">策略刷新暂停，请核对出口、统计和外部队列。采样中断后，设备匹配会在约 60 秒内失效。</p>{/if}
  {#if snapshot?.live.simulated}<p class="hint">模拟环境，仅验证策略流程。</p>{/if}
  {#if pending}
    <section class="surface padded wait">
      <div class="titlebar"><h2>确认网络连接正常</h2><strong>{remaining} 秒后自动退回</strong></div>
      <p>检查受管设备和管理入口后再保留。本次变更尚未确认。</p>
      <div class="row">
        <button class="control" disabled={busy||!remaining} onclick={()=>run('rollback')}>立即退回</button>
        <button class="control primary" disabled={busy||!remaining||!snapshot?.protected} onclick={()=>run('confirm')}>确认保留</button>
      </div>
    </section>
  {:else if snapshot?.last && snapshot.last.kind!=='confirmed'}
    <p class="hint">{snapshot.last.clean?'上次操作已退回。':'上次退回未完全恢复，请核对设备策略和出口队列。'}</p>
  {/if}
</div>
{#if snapshot && active}
  <section class="surface padded">
    <div class="titlebar"><h2><Activity size={17}/>运行状态</h2>
      <div class="row">
        <span class:good={active.active}>{active.active?'已加载':active.config.wan?'需检查':'未启用'}</span>
        <button class="icon-action" aria-label="刷新策略状态" disabled={busy} onclick={()=>refresh()}><RefreshCw size={16}/></button>
      </div>
    </div>
    <p class="dim">统计出口 {report?.wan||'未设置'} · 队列 {active.queue} · 生效规则 {active.config.rules.length} 条</p>
    {#each active.config.rules as r,i}
      {@const e=snapshot.effects[i]}
      <div class="live">
        <span>{name(r.mac)}{snapshot.exceeded?.includes(r.mac)?' · 已达配额':''}</span>
        <span>{snapshot.warning||!active.active||snapshot.exceeded==null?'待核实':e.blocked?'禁止上网':'↑ '+rate(e.up)+' · ↓ '+rate(e.down)}</span>
      </div>
    {/each}
    {#if !report?.wan}<p class="hint">请先在 <a class="more-link" href="#firewall">防火墙</a> 启用设备流量统计。策略仅支持单一默认出口。</p>{/if}
    {#if !snapshot.protected}<p class="hint">应用与保留策略需要可信 HTTPS 或本机回环入口，经 Tailscale 访问时不可操作。</p>{/if}
    {#if snapshot.other_pending}<p class="hint">另有待确认变更，请先处理。</p>{/if}
    {#if snapshot.draft.revision!==rev}
      <p role="alert">其他会话已修改草稿。<button class="control" onclick={()=>refresh(true)}>载入最新草稿</button></p>
    {/if}
  </section>
  <form onsubmit={e=>{e.preventDefault();void run('save')}}>
    <fieldset disabled={busy||!!pending}>
      <section class="surface padded">
        <div class="titlebar"><h2><Gauge size={18}/>出口 QoS</h2><span class="dim">CAKE · 上行</span></div>
        <label>上行整形带宽（Mbps）<input type="number" required min="0" max="10000" step="1" bind:value={config.cake_mbps}/></label>
        <p class="dim">0 表示关闭。可从实测上传带宽的 90% 开始。按主机和流量类别分配带宽，仅在未挂外部队列的出口启用。设备上下行限速可单独使用。</p>
      </section>
      <section class="surface padded">
        <div class="titlebar"><h2>设备规则</h2><span class="dim">{config.rules.length} / 64</span></div>
        <div class="pick">
          <select aria-label="选择策略设备" bind:value={selected}>
            <option value="">选择局域网设备</option>
            {#each available as r}<option value={r.mac}>{display(r)} · {r.mac}</option>{/each}
          </select>
          <button class="control" type="button" disabled={!selected||config.rules.length>=64} onclick={add}><Plus size={15}/>添加规则</button>
        </div>
        {#each config.rules as r,i (r.mac)}
          {@const device=devices.find(d=>d.mac===r.mac)}
          <article>
            <div class="titlebar"><b>{name(r.mac)}</b><button type="button" class="icon-action danger" aria-label={'移除规则 '+(i+1)} onclick={()=>config.rules.splice(i,1)}><Trash2 size={16}/></button></div>
            <small>{r.mac} · 今日 {formatBytes((device?.today.up??0)+(device?.today.down??0))} · 本月 {formatBytes((device?.month.up??0)+(device?.month.down??0))}</small>
            <div class="grid2">
              <label>上传上限（Mbps）<input type="number" min="0" max="10000" step="1" required bind:value={r.up}/></label>
              <label>下载上限（Mbps）<input type="number" min="0" max="10000" step="1" required bind:value={r.down}/></label>
            </div>
            <p class="dim">0 表示不限速。超出短时突发额度后丢弃超速包。下载按已识别的双栈地址合计。</p>
            <label class="switch">
              <input type="checkbox" checked={!!r.quota} onchange={e=>r.quota=e.currentTarget.checked?{mib:1024,monthly:false,action:'notify'}:null}/>流量配额
            </label>
            {#if r.quota}
              {@const q=r.quota}
              <div class="grid2">
                <label>结算周期<select bind:value={q.monthly}><option value={false}>每日</option><option value={true}>每月</option></select></label>
                <label>配额（MiB）<input type="number" required min="1" max="100000000" bind:value={q.mib}/></label>
                <label>达到配额后
                  <select value={typeof q.action==='string'?q.action:'limit'} onchange={e=>q.action=e.currentTarget.value==='limit'?{limit:{mbps:1}}:e.currentTarget.value==='block'?'block':'notify'}>
                    <option value="notify">仅提醒</option><option value="limit">降低速率</option><option value="block">禁止上网</option>
                  </select>
                </label>
                {#if typeof q.action==='object'}<label>超额上限（Mbps）<input min="1" max="10000" required type="number" bind:value={q.action.limit.mbps}/></label>{/if}
              </div>
              <p class="dim">按北京时间累计当日或当月上传与下载，包含启用前的已有用量。受限于采样周期，可能略超配额。提醒记入审计，手机需另行 <a class="more-link" href="#bark">订阅 Bark</a>。</p>
            {/if}
            <label class="switch"><input type="checkbox" checked={!!r.window} onchange={e=>r.window=e.currentTarget.checked?{days:127,start:1380,end:420}:null}/>定时禁止上网</label>
            {#if r.window}
              {@const w=r.window}
              <div class="days">
                {#each policy.days as day,i}
                  <button type="button" aria-pressed={!!(w.days&(1<<i))} aria-label={'周'+day} onclick={()=>w.days^=1<<i}>{day}</button>
                {/each}
              </div>
              <div class="grid2">
                <label>开始时间<input type="time" value={policy.clock(w.start)} required onchange={e=>w.start=policy.minutes(e.currentTarget.value)}/></label>
                <label>结束时间<input type="time" value={policy.clock(w.end)} required onchange={e=>w.end=policy.minutes(e.currentTarget.value)}/></label>
              </div>
              <p class="dim"><Clock3 size={14} class="inline"/> 北京时间，按开始日计算。{w.start>w.end?'当前时段跨午夜。':''}禁网时段优先于配额与限速。</p>
            {/if}
          </article>
        {:else}
          <p class="dim">尚未添加设备。规则只影响本地网桥与所选 WAN 之间的转发，管理入口和局域网互访保持原样。</p>
        {/each}
        <div class="actions">
          <button type="button" class="control" onclick={()=>{config=structuredClone(snapshot!.live.config);preview=undefined}}>载入运行配置</button>
          <button type="submit" class="control primary" disabled={!dirty||snapshot.draft.revision!==rev}>保存草稿</button>
          <button type="button" class="control" disabled={dirty||!rev||snapshot.draft.revision!==rev} onclick={()=>run('preview')}>预览策略</button>
        </div>
      </section>
    </fieldset>
  </form>
  {#if preview && !dirty && !pending}
    <section class="surface padded">
      <div class="titlebar"><h2>变更预览</h2><span class="dim">5 分钟内有效</span></div>
      <div class="grid2">{@render summary(preview.before,'当前运行')}{@render summary(preview.after,'准备应用')}</div>
      {#each preview.checks as check}
        <p class:good={check.outcome==='pass'} class:danger={check.outcome==='fail'}>{check.name} · {check.detail}</p>
      {/each}
      {#if preview.exceeded}<p class="hint">已有 {preview.exceeded} 台设备达到配额，确认后将立即执行超额策略。</p>{/if}
      <div class="actions"><button class="control primary" disabled={!canApply} onclick={()=>dialog.showModal()}>应用策略</button></div>
    </section>
  {/if}
{:else if !error}<p class="dim">正在读取策略…</p>{/if}
<dialog class="surface padded" bind:this={dialog} aria-label="确认应用策略" oncancel={e=>{if(busy)e.preventDefault()}} onclose={()=>{password='';acknowledge=false}}>
  <div class="titlebar"><h2>确认应用策略</h2><button aria-label="关闭" class="icon-action" disabled={busy} onclick={()=>dialog.close()}><X size={17}/></button></div>
  <form onsubmit={e=>{e.preventDefault();void run('apply')}}>
    <p>此操作可能中断受管设备的上网连接，或改变出口带宽。请在 30 秒内确认保留，否则自动退回。</p>
    {#if active?.simulated}<p class="hint">模拟环境，不改变真实网络。</p>{/if}
    <label>当前管理员密码<input type="password" autocomplete="current-password" required bind:value={password}/></label>
    <label class="switch"><input type="checkbox" bind:checked={acknowledge}/>已核对目标设备和网络影响</label>
    <div class="actions">
      <button type="button" class="control" disabled={busy} onclick={()=>dialog.close()}>返回</button>
      <button class="control primary" disabled={!canApply||!password||!acknowledge}>确认应用</button>
    </div>
  </form>
</dialog>
<style>
  section {margin-top:var(--gap)}
  .top {scroll-margin-top:85px}
  .row,.actions,h2,.switch,.days,.live {display:flex;align-items:center;gap:9px;flex-wrap:wrap}
  .live {justify-content:space-between;border-top:1px solid var(--rule);margin-top:var(--s3);padding-top:10px;font-size:var(--text)}
  .actions {justify-content:flex-end;margin-top:18px}
  h2 :global(svg) {color:var(--hot)}
  .pick {display:grid;grid-template-columns:minmax(0,1fr) auto;gap:10px;margin-top:var(--s4)}
  .pick select {margin:0}
  .grid2 {display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 14px}
  .summary {padding:14px;margin:12px 0 4px;background:var(--canvas);border-radius:var(--radius);font-size:var(--text)}
  fieldset {min-width:0}
  label {display:block;margin-top:14px;color:var(--body);font-size:var(--text)}
  label.switch {display:flex;min-height:36px;font-weight:560}
  input:not([type=checkbox]),select {display:block;border:1px solid var(--line);background:var(--canvas);border-radius:var(--radius);min-width:0;width:100%;min-height:44px;padding:8px 10px;color:var(--ink);margin-top:6px}
  input[type=checkbox] {width:18px;height:18px;flex:none}
  .days {display:grid;grid-template-columns:repeat(7,minmax(0,1fr));gap:5px;margin-top:10px;max-width:420px}
  .days button {border:1px solid var(--line);border-radius:8px;min-height:40px;font-size:var(--text);color:var(--dim)}
  .days [aria-pressed=true] {background:var(--warm);border-color:var(--hot);color:var(--hot)}
  p {line-height:1.65;margin-top:10px;font-size:var(--text)}
  .hint,.wait {background:var(--warm);color:var(--body)}
  .wait .row {margin-top:14px}
  .hint,[role=alert] {padding:12px 14px;border-radius:var(--radius)}
  [role=alert] {background:var(--warm)}
  .danger,[role=alert] {color:var(--danger)}
  small {color:var(--dim);font-size:var(--sm)}
  article {border-top:1px solid var(--line);padding-top:14px;margin-top:17px}
  button:disabled {opacity:.5}
  dialog {width:min(460px,calc(100% - 24px));margin:auto;color:var(--ink);max-height:90dvh;overflow-y:auto}
  dialog::backdrop {background:var(--scrim)}
  @media(max-width:560px){.grid2,.pick {grid-template-columns:1fr}.actions>* {flex:1 1 120px}.days {gap:3px}}
</style>
