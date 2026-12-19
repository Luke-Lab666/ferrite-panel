<script lang="ts">
  import { onMount, tick } from 'svelte'
  import { ArrowRight, Plus, RefreshCw, Search, Trash2, Waypoints, X } from '@lucide/svelte'
  import { MODULE_TEXT } from './wan'
  import * as routing from './routing'
  import type { Config, Route } from './routing'

  let snapshot = $state.raw<routing.Status>()
  let draft = $state<Config>({routes:[]})
  let revision = $state<string|null>(null)
  let plan = $state.raw<routing.Preview>()
  let busy = $state(false)
  let error = $state('')
  let message = $state('')
  let source = $state('')
  let destination = $state('')
  let answer = $state('')
  let lookupError = $state('')
  let password = $state('')
  let agreed = $state(false)
  let now = $state(Date.now())
  let offset = 0
  let dialog: HTMLDialogElement
  let banner: HTMLDivElement
  let previewSection = $state<HTMLElement>()
  let editor = $state<HTMLDivElement>()
  const live = $derived(snapshot?.live)
  const pending = $derived(snapshot?.pending)
  const remaining = $derived(Math.max(0,Math.ceil(((pending?.deadline_ms??0)-now)/1000)))
  const stale = $derived(snapshot && revision!==snapshot.draft.revision)
  const dirty = $derived(JSON.stringify(draft)!==JSON.stringify(snapshot?.draft.config))
  const changed = $derived(JSON.stringify(draft)!==JSON.stringify(live?.config))
  const blocked = $derived(busy || !!pending || !!snapshot?.other_pending || !!stale)
  const applicable = $derived(!blocked && !dirty && snapshot?.protected && !!plan?.id)
  const count = $derived(draft.routes.filter(r=>r.priority!=null).length)
  const reason = (e:unknown) => e instanceof Error?e.message:'路由请求失败'

  function invalidate() {
    plan=undefined
    answer=lookupError=message=error=''
  }
  async function add(policy:boolean) {
    if(blocked || draft.routes.length>=32) return
    invalidate()
    let priority=10
    while(draft.routes.some(r=>r.priority===priority))priority+=10
    draft.routes.push({target:'',gateway:'',source:policy?'':null,priority:policy?priority:null})
    await tick()
    editor?.querySelector<HTMLInputElement>('article:last-child input')?.focus()
  }
  function remove(index:number) {
    invalidate()
    draft.routes.splice(index,1)
  }

  let seq=0
  async function refresh(reset=false) {
    const id=++seq
    const s=await routing.status()
    if(id!==seq)return
    now=s.server_now_ms
    offset=now-Date.now()
    if(!snapshot || reset) {
      draft=structuredClone(s.draft.config)
      revision=s.draft.revision
      plan=undefined
      answer=lookupError=''
    } else if(s.pending || s.draft.revision!==revision || s.live.lan!==live?.lan) {
      plan=undefined
    }
    snapshot=s
  }
  onMount(()=>{
    void refresh().catch(e=>error=reason(e))
    let checking=false
    const timer=setInterval(()=>{
      now=Date.now()+offset
      if(!pending || document.hidden || busy || checking || (remaining && remaining%3!==0))return
      checking=true
      void refresh().catch(e=>error=reason(e)).finally(()=>checking=false)
    },1000)
    return ()=>{seq++;clearInterval(timer)}
  })
  async function lookup(){
    if(busy)return
    busy=true
    answer=lookupError=''
    try{
      const r=await routing.lookup(draft,source.trim(),destination.trim())
      answer=r.gateway?'匹配网关 '+r.gateway:'未命中，沿用原有路由'
    }catch(e){lookupError=reason(e)}
    finally{busy=false}
  }
  async function run(op:'reload'|'save'|'preview'|'apply'|'confirm'|'rollback') {
    if(busy || (op==='apply' && !(applicable && agreed && password && dialog.open)))return
    busy=true
    error=message=''
    try{
      if(op==='save'){
        await routing.save({revision,config:draft})
        await refresh(true)
        message='路由草稿已保存，尚未应用。'
      }else if(op==='preview' && revision){
        plan=await routing.preview(revision)
        await tick()
        previewSection?.scrollIntoView({block:'center'})
      }else if(op==='apply' && plan?.id){
        const r=await routing.apply(plan.id,password)
        if(r.status!=='applied'){
          const detail=r.checks?.find(c=>c.outcome==='fail')?.detail??r.message??'应用失败'
          throw new Error(detail+(r.rolled_back?'，已退回。':'，请核实运行状态。'))
        }
        dialog.close()
        await refresh(true)
      }else if((op==='confirm'||op==='rollback') && pending){
        await routing.decide(pending.change_id,op==='confirm')
        await refresh(true)
        if(snapshot?.last?.clean)message=op==='confirm'?'已确认保留路由变更。':'已退回路由，草稿保留。'
      }else if(op==='reload')await refresh(true)
    }catch(e){
      error=reason(e)
      plan=undefined
      if(['apply','confirm','rollback'].includes(op)){
        dialog.close()
        await refresh().catch(()=>{error+=' 请刷新确认实际状态。'})
      }
    }finally{
      password=''
      agreed=false
      busy=false
      if(op!=='preview'||error)banner?.scrollIntoView({block:'start'})
    }
  }
</script>

{#snippet routeRow(r:Route)}
  <div class="route-row">
    <span class="kind" class:policy-kind={r.priority!=null}>{routing.describe(r)}</span>
    <span>{r.source||'主网全部终端'}</span>
    <span class="inline"><ArrowRight size={15}/>{r.target}</span>
    <span class="via">经 {r.gateway}</span>
  </div>
{/snippet}
<div class="routing" bind:this={banner}>
  <div class="titlebar">
    <h1>静态与策略路由</h1>
    <button class="control" disabled={busy} onclick={()=>run('reload')}><RefreshCw size={15}/>{snapshot&&dirty?'放弃修改并刷新':'刷新状态'}</button>
  </div>
  {#if error}<p role="alert">{error}</p>{/if}
  {#if message}<p role="status" class="good">{message}</p>{/if}
  {#if stale}<p role="alert">其他会话已保存草稿，请刷新后重新编辑。</p>{/if}
  {#if snapshot?.other_pending}<p role="alert">请先处理{MODULE_TEXT[snapshot.other_pending]}的待确认变更。</p>{/if}
  {#if pending}
    <section class="surface padded waiting">
      <div class="titlebar"><h2>确认主网与下游连接</h2><b>{remaining} 秒后自动退回</b></div>
      <p>请核对管理入口、下游访问和未命中设备的上网情况。</p>
      <div class="actions">
        <button class="control" disabled={busy||!remaining} onclick={()=>run('rollback')}>立即退回</button>
        <button class="control primary" disabled={busy||!remaining||!snapshot?.protected} onclick={()=>run('confirm')}>确认保留</button>
      </div>
    </section>
  {:else if snapshot?.last && !snapshot.last.clean}
    <p role="alert">恢复不完整，请核实路由、策略和防火墙规则。</p>
  {:else if snapshot?.last?.kind==='rolled_back_timeout'}
    <p class="hint">确认超时，已恢复之前的路由。</p>
  {/if}
  {#if snapshot && live}
    <section class="surface padded">
      <div class="titlebar">
        <h2><Waypoints size={19}/>运行状态</h2>
        <span class="inline" class:good={live.active}><i class="dot"></i>{live.active?'已启用':live.config.routes.length?'需检查':'未启用'}{live.simulated?' · 模拟环境':''}</span>
      </div>
      <p>主网 {live.lan??'未就绪'} · 仅处理从 br-lan 进入的 IPv4 私网流量，原默认出口保持不变。</p>
      {#each live.config.routes as r}{@render routeRow(r)}{/each}
      {#if live.config.routes.length && !live.active}<p role="alert">执行侧记录与运行状态不一致，请核对实际配置。</p>{/if}
    </section>

    <section class="surface padded">
      <div class="titlebar">
        <h2>路由草稿</h2>
        <span class="dim">{draft.routes.length-count} 条静态 · {count} 条策略 · {dirty?'未保存':revision?'已保存':'默认关闭'}</span>
      </div>
      <p>策略优先，数字越小越先匹配。静态路由按最长前缀匹配。最多 32 条。</p>
      <form onsubmit={e=>{e.preventDefault();void run('save')}}>
        <fieldset disabled={blocked} oninput={invalidate}>
          <div bind:this={editor}>
            {#each draft.routes as r,i}
              <article>
                <div class="titlebar">
                  <b>第 {i+1} 条 · {r.source===null?'静态路由':'策略路由'}</b>
                  <button class="icon-action danger" type="button" aria-label={'删除第 '+(i+1)+' 条路由'} onclick={()=>remove(i)}><Trash2 size={17}/></button>
                </div>
                <div class="fields" class:policy={r.source!==null}>
                  {#if r.source!==null}
                    <label>来源 IP 或网段<input required maxlength="18" bind:value={r.source} placeholder="192.168.1.20"/></label>
                  {/if}
                  <label>目标 IP 或网段<input required maxlength="18" bind:value={r.target} placeholder="10.20.0.0/16"/></label>
                  <label>下游网关<input required maxlength="15" bind:value={r.gateway} placeholder="主网内的网关地址"/></label>
                  {#if r.source!==null}
                    <label>优先级<input required type="number" min="1" max="999" bind:value={r.priority}/></label>
                  {/if}
                </div>
              </article>
            {:else}
              <p class="hint">{live.config.routes.length?'保存并应用空草稿将停用全部受管路由。':'添加静态路由供主网终端使用，或添加策略路由，仅为指定来源分流。'}</p>
            {/each}
          </div>
          <div class="actions">
            <button type="button" class="control" disabled={draft.routes.length>=32} onclick={()=>add(false)}><Plus size={16}/>添加静态路由</button>
            <button type="button" class="control" disabled={draft.routes.length>=32} onclick={()=>add(true)}><Plus size={16}/>添加策略路由</button>
          </div>
        </fieldset>
        <div class="actions end">
          <button class="control" disabled={blocked||!dirty}>保存草稿</button>
          <button type="button" class="control primary" disabled={blocked||dirty||!changed||!revision||!live.lan} onclick={()=>run('preview')}>预览路由变更</button>
        </div>
      </form>
    </section>
    <section class="surface padded">
      <div class="titlebar"><h2><Search size={18}/>路径查询</h2><span class="dim">按当前草稿计算</span></div>
      <p>使用未保存的编辑内容，不发送探测包。结果不表示下游网关可达。</p>
      <form onsubmit={e=>{e.preventDefault();void lookup()}}>
        <fieldset class="fields query" disabled={busy} oninput={()=>{answer=lookupError=''}}>
          <label>来源终端<input required bind:value={source} placeholder="主网终端 IPv4 地址"/></label>
          <label>查询目标<input required bind:value={destination} placeholder="目标 IPv4 地址"/></label>
          <button class="control" disabled={!live.lan}>查询路径</button>
        </fieldset>
        {#if answer}<p role="status" class="hint">{answer}</p>{/if}
        {#if lookupError}<p role="alert">{lookupError}</p>{/if}
      </form>
    </section>
    {#if plan && !dirty}
      <section class="surface padded" bind:this={previewSection}>
        <div class="titlebar"><h2>路由变更预览</h2><span class="dim">5 分钟内有效</span></div>
        <h3>当前</h3>
        {#each plan.before.routes as r}{@render routeRow(r)}{:else}<p>未启用</p>{/each}
        <h3>应用后</h3>
        {#each plan.after.routes as r}{@render routeRow(r)}{:else}<p>停用全部受管路由</p>{/each}
        <p class="hint">仅为匹配的主网流量放行同桥转发，不额外做 NAT。网关离线或缺少回程可能导致下游不可达。调整 LAN、WAN、防火墙或 IPv6 前需先停用路由。</p>
        {#each plan.checks as c}
          <p class:danger={c.outcome==='fail'}>{c.outcome==='pass'?'通过':c.outcome==='fail'?'未通过':'跳过'} · {c.name} · {c.detail}</p>
        {/each}
        {#if !snapshot.protected}<p role="alert">请使用局域网 HTTPS 管理入口应用。</p>{/if}
        <div class="actions end"><button class="control primary" disabled={!applicable} onclick={()=>dialog.showModal()}>应用路由变更</button></div>
      </section>
    {/if}
  {:else if !error}<p>正在读取路由…</p>{/if}
</div>
<dialog bind:this={dialog} class="surface padded" aria-label="确认路由变更" oncancel={e=>{if(busy)e.preventDefault()}} onclose={()=>{password='';agreed=false}}>
  <div class="titlebar"><h2>确认路由变更</h2><button class="icon-action" aria-label="关闭" disabled={busy} onclick={()=>dialog.close()}><X size={18}/></button></div>
  <form onsubmit={e=>{e.preventDefault();void run('apply')}}>
    <p>匹配的下游连接可能中断。请在 30 秒内确认保留，否则自动退回。</p>
    {#if live?.simulated}<p class="hint">模拟环境，不改变真实网络。</p>{/if}
    <label>当前管理员密码<input type="password" autocomplete="current-password" required bind:value={password}/></label>
    <label class="inline"><input type="checkbox" bind:checked={agreed}/>已核对下游网关和回程</label>
    <div class="actions end">
      <button type="button" class="control" disabled={busy} onclick={()=>dialog.close()}>返回</button>
      <button class="control primary" disabled={!applicable||!agreed||!password}>确认应用</button>
    </div>
  </form>
</dialog>
<style>
  .routing {display:grid;grid-template-columns:minmax(0,1fr);gap:var(--gap);scroll-margin-top:90px}
  h1 {font-size:var(--xl);font-weight:650}
  h2,.inline,.actions {display:flex;gap:var(--s2);align-items:center;flex-wrap:wrap}
  h2 :global(svg) {color:var(--hot)}
  h3 {margin-top:var(--s4);font-weight:620}
  .inline,.route-row,p,b {font-size:var(--text)}
  .route-row {display:grid;grid-template-columns:minmax(90px,.7fr) repeat(3,minmax(0,1fr));align-items:center;gap:10px;margin-top:var(--s3);padding-top:var(--s3);border-top:1px solid var(--line)}
  .kind {color:var(--hot);background:var(--warm);padding:4px 9px;border-radius:7px;font-size:var(--sm);justify-self:start}
  .policy-kind {color:var(--graphite);background:var(--chip)}
  .via {font-weight:560}
  article {margin-top:var(--s4);padding-block:var(--s4);border-top:1px solid var(--line)}
  fieldset {min-width:0}
  .fields {display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 14px}
  .fields.policy {grid-template-columns:repeat(3,minmax(0,1fr)) minmax(80px,.6fr)}
  .query {grid-template-columns:repeat(2,minmax(0,1fr)) auto;align-items:end;gap:10px}
  .query button {min-height:44px}
  .actions {margin-top:var(--s4)}
  .end {justify-content:flex-end;border-top:1px solid var(--line);padding-top:var(--s4)}
  label {display:block;margin-top:var(--s3);font-size:var(--text);color:var(--body)}
  input:not([type=checkbox]) {display:block;width:100%;padding:9px 11px;min-height:44px;border:1px solid var(--line);background:var(--sheet);color:var(--ink);border-radius:var(--radius);margin-top:5px}
  p {line-height:1.65;color:var(--body);margin-top:9px}
  p.good {color:var(--green)}
  .hint,.waiting {background:var(--warm)}
  .hint,[role=alert] {border-radius:var(--radius);padding:12px 14px}
  .danger,[role=alert] {color:var(--danger)}
  [role=alert] {background:var(--warm)}
  button:disabled {opacity:.5}
  dialog {width:min(460px,calc(100% - 24px));margin:auto;color:var(--ink);max-height:90dvh;overflow-y:auto}
  dialog::backdrop {background:var(--scrim)}
  @media(max-width:900px){.fields.policy,.route-row{grid-template-columns:repeat(2,minmax(0,1fr))}}
  @media(max-width:620px){.fields,.fields.policy,.route-row {grid-template-columns:minmax(0,1fr)}.actions>*{flex:1 1 132px}.route-row{padding:14px;border-radius:var(--radius);background:var(--canvas);border:0}article{padding-block:var(--s3)}}
</style>
