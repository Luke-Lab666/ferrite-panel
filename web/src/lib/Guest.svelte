<script lang="ts">
  import { onMount, tick } from 'svelte'
  import { ArrowRight, Cable, Globe, RefreshCw, ShieldCheck, X } from '@lucide/svelte'
  import * as guest from './guest'
  import { MODULE_TEXT } from './wan'

  const defaults: guest.Config = {
    port:'', wan:'', vlan:30, gateway:'192.168.30.1', prefix:24,
    start:'192.168.30.20', end:'192.168.30.199', dns:''
  }
  let snapshot = $state.raw<guest.Status>()
  let plan = $state.raw<guest.Preview>()
  let config = $state<guest.Config>({...defaults})
  let enabled = $state(false)
  let revision = $state<string|null>(null)
  let saved = $state('null')
  let password = $state('')
  let agreed = $state(false)
  let busy = $state(false)
  let error = $state('')
  let note = $state('')
  let now = $state(Date.now())
  let offset = 0
  let dialog: HTMLDialogElement
  let banner: HTMLDivElement
  let diff = $state<HTMLElement>()
  const live = $derived(snapshot?.live)
  const current = $derived(live?.config)
  const pending = $derived(snapshot?.pending)
  const remaining = $derived(Math.max(0,Math.ceil(((pending?.deadline_ms??0)-now)/1000)))
  const form = $derived(enabled ? config : null)
  const dirty = $derived(JSON.stringify(form)!==saved)
  const stale = $derived(snapshot && revision!==snapshot.draft.revision)
  const blocked = $derived(busy || !!pending || !!snapshot?.other_pending || stale)
  const applicable = $derived(!blocked && !dirty && snapshot?.protected && !!plan?.id)
  const message = (e: unknown) => e instanceof Error ? e.message : '访客网络请求失败'

  function reset(s: guest.Status) {
    snapshot=s
    revision=s.draft.revision
    saved=JSON.stringify(s.draft.config)
    enabled=!!s.draft.config
    config={...(s.draft.config ?? s.live.config ?? {...defaults,wan:s.live.wan??''})}
    plan=undefined
  }

  let loading=0
  async function refresh(reload=false) {
    const seq=++loading
    const s=await guest.status()
    if(seq!==loading) return
    offset=s.server_now_ms-Date.now()
    now=s.server_now_ms
    if(!snapshot || reload) reset(s)
    else if(s.pending || s.draft.revision!==revision || !!s.live.config!==!!current) plan=undefined
    snapshot=s
  }
  onMount(()=>{
    void refresh().catch(e=>error=message(e))
    let polling=false
    const timer=setInterval(()=>{
      now=Date.now()+offset
      if(!pending || busy || polling || document.hidden) return
      if(remaining && remaining%3!==0) return
      polling=true
      void refresh().catch(e=>error=message(e)).finally(()=>polling=false)
    },1000)
    return ()=>{loading++;clearInterval(timer)}
  })
  async function run(op:'reload'|'save'|'preview'|'apply'|'confirm'|'rollback') {
    if(busy || (op==='apply' && !(applicable && agreed && password && dialog.open)))return
    busy=true
    error=note=''
    try {
      if(op==='save'){
        await guest.save({revision,config:form})
        await refresh(true)
        note='访客草稿已保存，运行状态未改变。'
      }else if(op==='preview' && revision){
        plan=await guest.preview(revision)
        await tick()
        diff?.scrollIntoView({block:'center'})
      }else if(op==='apply' && plan?.id){
        const r=await guest.apply(plan.id,password)
        if(r.status!=='applied'){
          const reason=r.checks?.find(c=>c.outcome==='fail')?.detail ?? r.message ?? '应用失败'
          throw new Error(reason+(r.rolled_back?'，已退回。':'，请检查运行状态。'))
        }
        plan=undefined
        dialog.close()
        await refresh(true)
      }else if((op==='confirm'||op==='rollback') && pending){
        await guest.decide(pending.change_id,op==='confirm')
        await refresh(true)
        if(snapshot?.last?.clean) note=op==='confirm'?'已确认保留访客网络变更。':'已退回，访客草稿保留。'
      }else if(op==='reload'){
        await refresh(true)
      }
    }catch(e){
      error=message(e)
      plan=undefined
      if(op==='apply'||op==='confirm'||op==='rollback'){
        dialog.close()
        await refresh().catch(()=>{error+=' 请刷新确认实际状态。'})
      }
    }finally{
      busy=false
      password=''
      agreed=false
      if(op!=='preview'||error) banner?.scrollIntoView({block:'start'})
    }
  }
</script>

{#snippet details(c:guest.Config|null)}
  {#if c}
    <b>{c.port} · VLAN {c.vlan} → {c.wan}</b>
    <p>网关 {c.gateway}/{c.prefix}<br/>DHCP {c.start} – {c.end}<br/>DNS {c.dns}</p>
  {:else}
    <b>关闭</b>
    <p>不提供访客网关与地址分配。</p>
  {/if}
{/snippet}

<div class="guest" bind:this={banner}>
  <div class="titlebar">
    <h1>访客网络</h1>
    <button class="control" disabled={busy} onclick={()=>run('reload')}><RefreshCw size={15}/>{dirty?'放弃修改并刷新':'刷新状态'}</button>
  </div>
  {#if error}<p role="alert">{error}</p>{/if}
  {#if note}<p role="status" class="good">{note}</p>{/if}
  {#if stale}<p role="alert">其他会话已更新草稿，请刷新后再编辑。</p>{/if}
  {#if snapshot?.other_pending}<p role="alert">请先处理{MODULE_TEXT[snapshot.other_pending]}的待确认变更。</p>{/if}
  {#if pending}
    <section class="surface padded waiting">
      <div class="titlebar"><h2>检查管理入口与访客连接</h2><b>{remaining} 秒后自动退回</b></div>
      <p>确认主网仍能管理路由器。启用时检查访客获取的地址、外网和内网隔离。</p>
      <div class="actions">
        <button class="control" disabled={busy||!remaining} onclick={()=>run('rollback')}>立即退回</button>
        <button class="control primary" disabled={busy||!remaining||!snapshot?.protected} onclick={()=>run('confirm')}>确认保留</button>
      </div>
    </section>
  {:else if snapshot?.last && !snapshot.last.clean}
    <p role="alert">上次恢复未完成，请检查访客接口、服务和隔离规则。</p>
  {:else if snapshot?.last?.kind==='rolled_back_timeout'}
    <p class="hint">确认超时，已恢复之前的访客网络。</p>
  {/if}
  {#if snapshot && live}
    <section class="surface padded">
      <div class="titlebar">
        <h2>运行状态</h2>
        <span class="state" class:good={live.active}><i class="dot"></i>{live.active?'已启用':current?'需检查':'未启用'}{live.simulated?' · 模拟环境':''}</span>
      </div>
      {#if current}
        <div class="path">
          <div><Cable size={18}/><span>接入端口<b>{current.port} · VLAN {current.vlan}</b></span></div>
          <ArrowRight size={16}/>
          <div><ShieldCheck size={18}/><span>访客网关<b>{current.gateway}/{current.prefix}</b></span></div>
          <ArrowRight size={16}/>
          <div><Globe size={18}/><span>唯一出口<b>{current.wan}</b></span></div>
        </div>
        <p>DHCP {current.start} – {current.end} · 租期 4 小时 · DNS {current.dns}</p>
        {#if !live.active}<p role="alert">未能核实完整运行状态，请检查出口、接口和服务。</p>{/if}
      {:else}
        <p>主网保持原有接入方式。启用后，仅指定 LAN 口上的带标签流量进入访客网络。</p>
      {/if}
    </section>
    <div class="columns">
      <section class="surface padded">
        <div class="titlebar"><h2>访客配置</h2><span class="dim">{dirty?'未保存':revision?'草稿已保存':'默认关闭'}</span></div>
        <form onsubmit={e=>{e.preventDefault();void run('save')}}>
          <fieldset disabled={blocked} onchange={()=>plan=undefined}>
            <label class="check"><input type="checkbox" bind:checked={enabled}/>启用访客网络</label>
            {#if enabled}
              {#if current}
                <p>更换配置前，先取消勾选，保存并应用停用操作。确认后可重新设置。</p>
              {:else}
                <div class="fields">
                  <label>接入端口<select required bind:value={config.port}>
                    <option value="">选择 LAN 成员</option>
                    {#each live.ports as name}<option value={name}>{name}</option>{/each}
                  </select></label>
                  <label>VLAN ID<input type="number" min="2" max="4094" required bind:value={config.vlan}/></label>
                  <label>网关地址<input required placeholder="192.168.30.1" bind:value={config.gateway}/></label>
                  <label>前缀长度<select bind:value={config.prefix}>{#each [24,25,26,27,28,29] as n}<option value={n}>/{n}</option>{/each}</select></label>
                  <label>地址池起点<input required bind:value={config.start}/></label>
                  <label>地址池终点<input required bind:value={config.end}/></label>
                  <label>公网 DNS<input required placeholder="填写 IPv4 地址" bind:value={config.dns}/></label>
                  <label>上网出口<select required bind:value={config.wan}>
                    {#if live.wan}<option value={live.wan}>{live.wan}</option>{:else}<option value="">未检测到受管 WAN</option>{/if}
                  </select></label>
                </div>
                {#if !live.ports.length || !live.wan}<p role="alert">需要有效的 LAN 成员和单一受管 IPv4 默认出口。</p>{/if}
              {/if}
            {:else if current}
              <p class="hint">停用会中断访客连接。请先在交换机或 AP 停止发送访客标签。</p>
            {/if}
          </fieldset>
          <div class="actions">
            <button class="control" disabled={blocked||!dirty}>保存草稿</button>
            <button class="control primary" type="button" disabled={blocked||dirty||!revision||enabled===!!current} onclick={()=>run('preview')}>预览访客变更</button>
          </div>
        </form>
      </section>
      <aside class="surface padded">
        <div class="titlebar"><h2><ShieldCheck size={19}/>隔离范围</h2></div>
        <h3>允许</h3>
        <p>独立 DHCP、指定公网 DNS、经选定 WAN 访问 IPv4 互联网。</p>
        <h3>阻止</h3>
        <p>访问管理服务、主网、容器、Tailnet 和其他私网。访客接口不提供 IPv6 转发。</p>
        <h3>接入前核对</h3>
        <p>交换机或 AP 必须给访客流量打上对应标签，禁止访客进入未打标签的主网。访客之间的隔离需在 AP 开启。</p>
        <p class="hint">启用期间，修改 LAN、WAN、防火墙或 IPv6 前需先停用访客网络。</p>
      </aside>
    </div>
    {#if plan && !dirty}
      <section class="surface padded" bind:this={diff}>
        <div class="titlebar"><h2>变更预览</h2><span class="dim">5 分钟内有效</span></div>
        <div class="fields">
          <div class="summary"><small>当前</small>{@render details(plan.before)}</div>
          <div class="summary"><small>应用后</small>{@render details(plan.after)}</div>
        </div>
        {#each plan.checks as check}
          <p class:danger={check.outcome==='fail'}>{check.outcome==='fail'?'未通过':check.outcome==='pass'?'通过':'跳过'} · {check.name} · {check.detail}</p>
        {/each}
        {#if !snapshot.protected}<p role="alert">请使用局域网 HTTPS 管理入口应用。</p>{/if}
        <div class="actions"><button class="control primary" disabled={!applicable} onclick={()=>dialog.showModal()}>应用访客变更</button></div>
      </section>
    {/if}
  {:else if !error}<p>正在读取访客网络…</p>{/if}
</div>
<dialog bind:this={dialog} class="surface padded" aria-label="确认访客变更" oncancel={e=>{if(busy)e.preventDefault()}} onclose={()=>{password='';agreed=false}}>
  <div class="titlebar"><h2>{enabled?'启用':'停用'}访客网络</h2><button class="icon-action" aria-label="关闭" disabled={busy} onclick={()=>dialog.close()}><X size={18}/></button></div>
  <form onsubmit={e=>{e.preventDefault();void run('apply')}}>
    <p>{enabled?'确认下游已将访客分配到正确的 VLAN。':'访客将失去网络连接。'}请在 30 秒内确认保留，否则自动退回。</p>
    {#if live?.simulated}<p class="hint">模拟执行，不改变真实网络。</p>{/if}
    <label>当前管理员密码<input type="password" autocomplete="current-password" required bind:value={password}/></label>
    <label class="check"><input type="checkbox" bind:checked={agreed}/>已核对端口、标签与影响范围</label>
    <div class="actions"><button type="button" class="control" disabled={busy} onclick={()=>dialog.close()}>返回</button>
      <button class="control primary" disabled={!applicable||!agreed||!password}>确认应用</button></div>
  </form>
</dialog>

<style>
  .guest,.columns,.fields {display:grid;gap:var(--gap);grid-template-columns:minmax(0,1fr)}
  .guest {scroll-margin-top:90px}
  .columns {grid-template-columns:minmax(0,1.7fr) minmax(264px,1fr);align-items:start}
  .fields {grid-template-columns:repeat(2,minmax(0,1fr));gap:0 14px}
  h1 {font-size:var(--xl);font-weight:650}
  h2,h3,.check,.actions,.state,.path,.path div {display:flex;align-items:center;gap:9px}
  h3 {font-size:var(--text);font-weight:600;margin-top:var(--s4)}
  h2 :global(svg),.path :global(svg) {color:var(--hot)}
  .path {justify-content:space-between;margin-top:14px;border-block:1px solid var(--line);padding:16px 0;gap:var(--s3);flex-wrap:wrap}
  .path div {min-width:0}
  .path b,small {display:block;color:var(--ink);font-size:var(--md);margin-top:3px}
  .path span,small,.state {font-size:var(--sm);color:var(--dim)}
  .state.good {color:var(--green)}
  .actions {flex-wrap:wrap;justify-content:flex-end;margin-top:var(--s5)}
  .summary {padding:14px;margin-top:14px;background:var(--canvas);border-radius:var(--radius);font-size:var(--text)}
  small {margin:0 0 6px}
  p {line-height:1.65;margin-top:var(--s2);font-size:var(--text);color:var(--body)}
  p.good {color:var(--green)}
  .hint,.waiting {background:var(--warm)}
  .hint,[role=alert] {padding:12px 14px;border-radius:var(--radius)}
  [role=alert] {background:var(--warm)}
  .danger,[role=alert] {color:var(--danger)}
  fieldset {min-width:0}
  label {display:block;margin-top:14px;font-size:var(--text);color:var(--body)}
  .check {min-height:38px}
  input:not([type=checkbox]),select {display:block;margin-top:6px;min-height:44px;width:100%;color:var(--ink);background:var(--canvas);border:1px solid var(--line);border-radius:var(--radius);padding:8px 10px}
  button:disabled {opacity:.5}
  dialog {width:min(460px,calc(100% - 24px));margin:auto;color:var(--ink);max-height:90dvh;overflow-y:auto}
  dialog::backdrop {background:var(--scrim)}
  @media(max-width:910px){.columns{grid-template-columns:minmax(0,1fr)}}
  @media(max-width:640px){.path{align-items:flex-start;flex-direction:column}.path>:global(svg){display:none}.fields{grid-template-columns:minmax(0,1fr)}.actions>*{flex:1 1 136px}}
</style>
