<script lang="ts">
  import { onMount } from 'svelte'
  import { Eye, KeyRound, LockKeyhole, Plus, RefreshCw, ShieldCheck, Trash2, UsersRound, X } from '@lucide/svelte'
  import { ApiError } from './api'
  import { refresh, session } from './session.svelte'
  import { list, update, type Accounts, type Action, type Viewer } from './access'

  type Mode = 'create'|'sources'|'reset'|'disable'|'enable'|'delete'
  const titles = {create:'新增只读账号',sources:'修改访问来源',reset:'重置密码',disable:'停用账号',enable:'启用账号',delete:'删除账号'}
  const notices = {
    create:'首次登录必须修改临时密码。请通过安全渠道交给使用者。',
    sources:'保存后该账号的所有会话都会退出，下次登录将按新来源范围检查。',
    reset:'该账号的所有会话都会退出。使用新临时密码登录后，必须修改密码。',
    disable:'所有会话都会立即退出，重新启用前无法登录。',
    enable:'恢复该账号的登录权限。原有来源限制仍然有效。',
    delete:'将删除这个账号、来源设置和所有会话，无法撤回。已有审计记录保留。',
  }
  let data = $state.raw<Accounts>()
  let selected = $state.raw<Viewer>()
  let mode = $state<Mode>('create')
  let username = $state('')
  let password = $state('')
  let initial = $state('')
  let repeat = $state('')
  let confirmName = $state('')
  let sources = $state('')
  let restricted = $state(true)
  let busy = $state(false)
  let error = $state('')
  let formError = $state('')
  let feedback = $state('')
  let dialog: HTMLDialogElement
  const rows = $derived(data?.accounts ?? [])
  const locked = $derived(!data?.can_edit || busy)
  const hasPassword = $derived(mode==='create'||mode==='reset')
  const hasSources = $derived(mode==='create'||mode==='sources')
  const nets = $derived(restricted ? sources.split(/[\s,，]+/).filter(Boolean) : [])
  const submitReady = $derived(!locked && password && (!hasPassword || (initial && repeat))
    && (!hasSources || !restricted || nets.length>0)
    && (mode!=='delete' || confirmName===username))
  const explain = (e:unknown) => e instanceof Error ? e.message : '请求失败，请稍后重试。'

  function clearSecrets(){
    password=initial=repeat=confirmName=''
    formError=''
  }
  async function load(){
    if(busy)return
    busy=true
    error=feedback=''
    try{data=await list()}
    catch(e){
      data=undefined
      error=explain(e)
      if(e instanceof ApiError && e.status===401) await refresh().catch(()=>{})
    }finally{busy=false}
  }
  onMount(()=>{void load()})
  function open(action:Mode,v?:Viewer){
    if(locked)return
    selected=v
    mode=action
    username=v?.username??''
    sources=v?.sources.join('\n')??''
    restricted=!v||!!v.sources.length
    clearSecrets()
    error=feedback=''
    dialog.showModal()
  }
  function changes():Action{
    if(mode==='create')return {kind:'create',initial_password:initial,sources:nets}
    if(!selected)throw new Error('请刷新列表后重试。')
    const revision=selected.revision
    if(mode==='sources')return {kind:'sources',revision,sources:nets}
    if(mode==='reset')return {kind:'reset',revision,initial_password:initial}
    if(mode==='delete')return {kind:'delete',revision,confirm_name:confirmName}
    return {kind:'set_enabled',revision,enabled:mode==='enable'}
  }
  async function save(e:SubmitEvent){
    e.preventDefault()
    if(!submitReady || !dialog.open)return
    if(hasPassword && initial!==repeat){formError='两次输入的临时密码不一致';return}
    if(hasSources && nets.length>8){formError='每个账号最多允许 8 个来源';return}
    busy=true
    formError=''
    try{
      await update(username,changes(),password)
      dialog.close()
      feedback=titles[mode]+'成功。'
      data=undefined
      try{data=await list()}catch(e){error='变更已生效，列表刷新失败。'+explain(e)}
    }catch(e){
      if(e instanceof ApiError && (e.status===401||e.status===409)){
        dialog.close()
        error=e.message
        try{data=await list()}catch{data=undefined}
        if(e.status===401)await refresh().catch(()=>{})
      }else formError=explain(e)
    }finally{
      password=''
      busy=false
    }
  }
</script>

<div class="access">
  <div class="titlebar">
    <h1>账号与权限</h1>
    <button class="control" disabled={busy} onclick={load}><RefreshCw size={15}/>刷新</button>
  </div>
  {#if error}<p role="alert">{error}</p>{/if}
  {#if feedback}<p role="status" class="good">{feedback}</p>{/if}
  <section class="surface padded">
    <div class="titlebar">
      <h2><span class="icon-tile"><ShieldCheck size={19}/></span>{session.value.status==='authed' ? session.value.me.username : ''}</h2>
      <span class="role"><LockKeyhole size={14}/>内置管理员</span>
    </div>
    <p>拥有全部管理权限。前往<a class="more-link" href="#account">账号安全</a>可修改管理员用户名。</p>
  </section>
  <section class="surface padded">
    <div class="titlebar">
      <h2><UsersRound size={19}/>只读账号{#if data}<span class="count">{rows.length} / {data.limit}</span>{/if}</h2>
      <button class="control primary" disabled={locked || rows.length>=(data?.limit??0)} onclick={()=>open('create')}><Plus size={16}/>新增只读账号</button>
    </div>
    <p>可看主机和接口信息、实时流量，管理自己的密码和会话。不能查看设备明细、日志或配置，也不能执行运维操作。</p>
    {#if data && !data.can_edit}<p role="alert">请使用 HTTPS 管理入口修改账号。</p>{/if}
    {#if !data && busy}<p>正在读取账号…</p>
    {:else if data}
      {#each rows as v (v.username)}
        <article aria-label={v.username}>
          <div class="titlebar">
            <h3><Eye size={17}/>{v.username}</h3>
            <span class:good={v.enabled} class="state"><i class="dot"></i>{v.enabled?(v.must_change_password?'待改密':'已启用'):'已停用'}</span>
          </div>
          <p class="dim">创建于 {new Date(v.created_at*1000).toLocaleDateString('zh-CN')} · {v.sessions} 个有效会话</p>
          <div class="sources"><span>允许来源</span>
            {#each v.sources as n}<code>{n}</code>{:else}<span>沿用管理入口，未额外限制</span>{/each}
          </div>
          <div class="actions">
            <button class="control" disabled={locked} onclick={()=>open('sources',v)}>访问来源</button>
            <button class="control" disabled={locked} onclick={()=>open('reset',v)}><KeyRound size={14}/>重置密码</button>
            <button class="control" disabled={locked} onclick={()=>open(v.enabled?'disable':'enable',v)}>{v.enabled?'停用':'启用'}</button>
            <button class="control danger" disabled={locked} onclick={()=>open('delete',v)}><Trash2 size={14}/>删除</button>
          </div>
        </article>
      {:else}
        <div class="empty"><Eye size={23}/><strong>还没有只读账号</strong><span>需要分享总览时，可为每个人创建独立登录。</span></div>
      {/each}
    {/if}
  </section>
</div>
<dialog class="surface padded" bind:this={dialog} aria-labelledby="access-title" onclose={clearSecrets} oncancel={e=>{if(busy)e.preventDefault()}}>
  <div class="titlebar"><h2 id="access-title">{titles[mode]}</h2><button class="icon-action" aria-label="关闭" disabled={busy} onclick={()=>dialog.close()}><X size={18}/></button></div>
  <form onsubmit={save}>
    {#if selected}<h3 class="target">{selected.username}</h3>{/if}
    <p class:warning={mode==='delete'}>{notices[mode]}</p>
    <fieldset disabled={busy}>
      {#if mode==='create'}
        <label>只读账号名<input type="text" autocomplete="off" autocapitalize="none" spellcheck="false" minlength="3" maxlength="32" required bind:value={username}/></label>
        <p class="dim">3～32 位，小写字母开头，可含数字、下划线和短横线。</p>
      {/if}
      {#if hasPassword}
        <div class="pair">
          <label>临时密码<input autocomplete="new-password" type="password" required minlength="10" placeholder="至少 10 位" bind:value={initial}/></label>
          <label>确认临时密码<input autocomplete="new-password" type="password" required bind:value={repeat}/></label>
        </div>
      {/if}
      {#if hasSources}
        <label class="toggle"><input type="checkbox" bind:checked={restricted}/>限制访问来源</label>
        {#if restricted}
          <label>允许的 IP 或网段<textarea rows="3" placeholder={'192.168.1.0/24\n2001:db8:1::/64'} required bind:value={sources}></textarea></label>
          <p class="dim">支持 IPv4 和 IPv6，最多 8 条。每行一个，按面板收到的客户端地址匹配。</p>
        {:else}
          <p class="warning">不额外限制来源。所有能访问管理入口的地址都可以尝试登录此账号。</p>
        {/if}
      {/if}
      {#if mode==='delete'}
        <label>输入账号名确认删除<input type="text" autocomplete="off" autocapitalize="none" required bind:value={confirmName}/></label>
      {/if}
      <label>当前管理员密码<input autocomplete="current-password" type="password" required bind:value={password}/></label>
    </fieldset>
    {#if formError}<p role="alert">{formError}</p>{/if}
    <div class="actions end">
      <button class="control" disabled={busy} type="button" onclick={()=>dialog.close()}>取消</button>
      <button class="control primary" class:critical={mode==='delete'} disabled={!submitReady}>{busy?'提交中…':mode==='delete'?'确认删除':'确认保存'}</button>
    </div>
  </form>
</dialog>
<style>
  .access {display:grid;grid-template-columns:minmax(0,1fr);gap:var(--gap)}
  h1 {font-size:var(--xl);font-weight:650}
  h2,h3,.actions,.role,.state,.sources,.toggle {display:flex;align-items:center;gap:var(--s2);flex-wrap:wrap;min-width:0}
  h3 {font-size:16px;font-weight:620;flex-wrap:nowrap;overflow-wrap:anywhere}
  h3 :global(svg),.empty :global(svg) {color:var(--hot)}
  p {font-size:var(--text);line-height:1.65;color:var(--body);margin-top:10px}
  .role,.count {background:var(--chip);border-radius:8px;padding:4px 8px;font-size:var(--sm);font-weight:520;color:var(--dim)}
  .dim,.sources,.state {font-size:var(--sm);color:var(--dim)}
  .state.good,p.good {color:var(--green)}
  .empty {display:grid;justify-items:center;text-align:center;gap:var(--s2);margin-top:var(--s5);border:1px dashed var(--line);padding:32px 12px;border-radius:var(--radius);font-size:var(--text);color:var(--dim)}
  .empty strong {color:var(--ink);font-size:16px}
  article {scroll-margin-bottom:calc(var(--bar) + 16px);margin-top:var(--s4);padding-top:var(--s4);border-top:1px solid var(--line)}
  .sources {margin-top:13px}
  code {font-size:var(--xs);background:var(--canvas);color:var(--body);padding:4px 8px;border-radius:6px;max-width:100%;overflow-wrap:anywhere}
  .actions {margin-top:15px;border-top:1px solid var(--line);padding-top:14px}
  .end {justify-content:flex-end}
  .target {margin-top:var(--s3)}
  fieldset {min-width:0}
  label {display:block;margin-top:13px;color:var(--body);font-size:var(--text)}
  .pair {display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 12px}
  input:not([type=checkbox]),textarea {display:block;margin-top:6px;width:100%;min-height:44px;padding:9px 11px;border:1px solid var(--line);background:var(--canvas);border-radius:var(--radius);color:var(--ink)}
  input[type=checkbox] {width:18px;height:18px}
  .toggle {min-height:36px;font-weight:590}
  button:disabled {opacity:.5}
  .danger,[role=alert] {color:var(--danger)}
  .warning,[role=alert] {padding:10px 12px;background:var(--warm);border-radius:var(--radius)}
  dialog {width:min(490px,calc(100% - 24px));margin:auto;max-height:90dvh;overflow-y:auto;color:var(--ink)}
  dialog::backdrop {background:var(--scrim)}
  @media(max-width:560px){.actions {display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}.pair {grid-template-columns:1fr}article{padding-block:var(--s3)}.control{padding-inline:7px}}
</style>
