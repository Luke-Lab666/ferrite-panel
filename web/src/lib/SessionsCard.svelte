<script lang="ts">
  import { onMount } from 'svelte'
  import { ChevronLeft, ChevronRight, Laptop, LogOut, MonitorSmartphone, RefreshCw, Smartphone, X } from '@lucide/svelte'
  import { ApiError } from './api'
  import { refresh } from './session.svelte'
  import { loadLogins, methods, revokeLogins, type Login, type Logins } from './sessions'

  let data = $state.raw<Logins>()
  let busy = $state(false)
  let error = $state('')
  let message = $state('')
  let selected = $state.raw<Login | 'others'>()
  let password = $state('')
  let confirmError = $state('')
  let dialog: HTMLDialogElement
  const clock = new Intl.DateTimeFormat('zh-CN', {
    month:'2-digit', day:'2-digit', hour:'2-digit', minute:'2-digit', second:'2-digit', hour12:false,
  })
  const fmt = (time:number) => clock.format(time*1000)
  const mobile = (s:Login) => ['iOS','iPadOS','Android'].includes(s.system)
  const name = (s:Login) => s.system==='未知' && s.browser==='未知' ? '设备信息未知' : [s.browser,s.system].filter(v=>v!=='未知').join(' · ')
  const explain = (e:unknown) => e instanceof Error ? e.message : '无法读取会话，请稍后再试。'

  async function load(page=1) {
    if (busy) return
    busy=true
    error=message=''
    try {
      data=await loadLogins(page)
    } catch(e) {
      data=undefined
      error=explain(e)
      if(e instanceof ApiError && e.status===401) await refresh().catch(()=>{})
    } finally {
      busy=false
    }
  }
  onMount(()=>{void load()})

  function ask(target: Login|'others') {
    if (!data?.can_revoke || busy || (target!=='others' && target.current)) return
    selected=target
    password=confirmError=message=''
    dialog.showModal()
  }
  async function confirm(e: SubmitEvent) {
    e.preventDefault()
    if(!selected || !dialog.open || !password || !data?.can_revoke || busy) return
    busy=true
    confirmError=''
    const page=data.page
    try {
      const target=selected==='others' ? 'others' : {one:selected.id}
      const result=await revokeLogins(target,password)
      dialog.close()
      data=undefined
      message='已退出 '+result.revoked+' 个其他会话，当前登录保留。'
      try { data=await loadLogins(page) }
      catch(e) { error='退出已生效，列表刷新失败。'+explain(e) }
    } catch(e) {
      if(e instanceof ApiError && (e.status===401 || e.status===409)){
        dialog.close()
        data=undefined
        error=explain(e)
        if(e.status===401) await refresh().catch(()=>{})
      }else{
        confirmError=explain(e)
      }
    } finally {
      password=''
      busy=false
    }
  }
</script>

<section class="surface padded logins" aria-labelledby="login-title">
  <div class="titlebar">
    <h2 id="login-title"><MonitorSmartphone size={19}/>登录会话</h2>
    <button class="icon-action" aria-label="刷新登录会话" disabled={busy} onclick={()=>load(data?.page)}><RefreshCw size={16}/></button>
  </div>
  <p class="dim">同一设备可有多个会话。列表显示有效登录，浏览器和系统信息仅供参考。</p>
  {#if error}<p role="alert">{error}</p>{/if}
  {#if message}<p role="status" class="success">{message}</p>{/if}
  {#if data}
    <ul aria-label="有效登录">
      {#each data.sessions as item (item.id)}
        <li class:current={item.current}>
          <span class="icon-tile" class:green={item.current}>
            {#if mobile(item)}<Smartphone size={18}/>{:else}<Laptop size={18}/>{/if}
          </span>
          <div class="identity">
            <strong>{name(item)}</strong>
            <p>{item.method==='unknown'?'登录方式未知':methods[item.method]+'登录'} · {item.source}</p>
          </div>
          {#if item.current}
            <span class="badge">当前会话</span>
          {:else}
            <button class="control" disabled={busy||!data.can_revoke} onclick={()=>ask(item)}
              aria-label={'退出会话 '+name(item)+' '+fmt(item.created_at)}><LogOut size={14}/>退出</button>
          {/if}
          <div class="times">
            <span>登录 <time datetime={new Date(item.created_at*1000).toISOString()}>{fmt(item.created_at)}</time></span>
            <span>到期 <time datetime={new Date(item.expires_at*1000).toISOString()}>{fmt(item.expires_at)}</time></span>
          </div>
        </li>
      {/each}
    </ul>
    {#if data.pages>1}
      <nav aria-label="会话分页">
        <button class="icon-action" aria-label="上一页会话" disabled={busy||data.page<=1} onclick={()=>load((data?.page??1)-1)}><ChevronLeft size={16}/></button>
        <span>{data.page} / {data.pages}</span>
        <button class="icon-action" aria-label="下一页会话" disabled={busy||data.page>=data.pages} onclick={()=>load((data?.page??1)+1)}><ChevronRight size={16}/></button>
      </nav>
    {/if}
    <div class="footer">
      {#if data.others}
        <span>另有 {data.others} 个有效会话</span>
        <button class="control danger" disabled={busy||!data.can_revoke} onclick={()=>ask('others')}>退出所有其他会话</button>
      {:else}
        <span>没有其他有效会话</span>
      {/if}
    </div>
    {#if !data.can_revoke && data.others}
      <p class="dim">请使用 HTTPS 管理入口退出其他会话。</p>
    {/if}
  {:else if busy}
    <p class="dim" role="status">正在读取登录会话…</p>
  {/if}
</section>

<dialog bind:this={dialog} class="surface padded" aria-labelledby="revoke-title"
  oncancel={e=>{if(busy)e.preventDefault()}} onclose={()=>{password=confirmError='';selected=undefined}}>
  <div class="titlebar">
    <h2 id="revoke-title">{selected==='others'?'退出所有其他会话':'退出指定会话'}</h2>
    <button type="button" class="icon-action" aria-label="关闭" disabled={busy} onclick={()=>dialog.close()}><X size={18}/></button>
  </div>
  <form onsubmit={confirm}>
    {#if selected==='others'}
      <p>其他设备和浏览器中所有有效会话都将退出，包括其他页的会话。当前登录保留。</p>
    {:else if selected}
      <p><strong>{name(selected)}</strong> · {selected.source}<br/>{fmt(selected.created_at)} 登录</p>
      <p>这个会话需要重新登录。当前会话和已绑定的 Passkey 会保留。</p>
    {/if}
    <label>当前管理员密码
      <input type="password" autocomplete="current-password" required disabled={busy} bind:value={password}/>
    </label>
    {#if confirmError}<p role="alert">{confirmError}</p>{/if}
    <div class="actions">
      <button type="button" class="control" disabled={busy} onclick={()=>dialog.close()}>取消</button>
      <button class="control critical" disabled={busy||!password}>{busy?'正在退出…':'确认退出'}</button>
    </div>
  </form>
</dialog>

<style>
  h2,.footer,.actions,nav {display:flex;align-items:center;gap:9px;flex-wrap:wrap}
  h2 :global(svg) {color:var(--hot)}
  .logins,.times,nav {font-variant-numeric:tabular-nums}
  p {font-size:var(--text);line-height:1.6;color:var(--body);margin-top:var(--s2)}
  .dim,.footer,nav {font-size:var(--sm);color:var(--dim)}
  ul {display:grid;gap:10px;margin-top:var(--s4)}
  li {display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:6px 12px;align-items:center;padding:14px;border-radius:var(--radius);border:1px solid var(--line)}
  li.current {background:var(--canvas)}
  .badge {font-weight:550;border-radius:var(--radius);color:var(--green);background:var(--mint);padding:4px 9px;font-size:var(--xs)}
  strong {font-size:var(--md);font-weight:630;color:var(--ink)}
  .identity p,.times {margin-top:2px;color:var(--dim);font-size:var(--sm)}
  .times {grid-column:2/-1;display:flex;gap:4px 16px;flex-wrap:wrap}
  .times span {min-width:0}
  nav {justify-content:center;margin-top:10px}
  .footer {justify-content:space-between;margin-top:14px}
  .actions {justify-content:flex-end;margin-top:18px}
  .success,[role=alert] {border-radius:var(--radius);padding:10px 12px;font-size:var(--text)}
  .success {background:var(--mint);color:var(--green)}
  [role=alert] {background:var(--warm)}
  [role=alert],.danger {color:var(--danger)}
  button:disabled {opacity:.5}
  dialog {width:min(440px,calc(100% - 24px));margin:auto;color:var(--ink);max-height:90dvh;overflow-y:auto}
  dialog::backdrop {background:var(--scrim)}
  label {display:block;margin-top:var(--s4);font-size:var(--text)}
  input {display:block;width:100%;padding:9px 11px;min-height:44px;border:1px solid var(--line);border-radius:var(--radius);background:var(--canvas);color:var(--ink);margin-top:6px}
  @media(max-width:580px){
    li {gap:9px;padding:var(--s3)}
    .times {grid-column:1/-1;border-top:1px solid var(--line);padding-top:10px;font-size:var(--xs)}
    .footer button {width:100%}
    .actions button {flex:1}
  }
  @media(max-width:380px){
    li {grid-template-columns:minmax(0,1fr) auto}
    .icon-tile {display:none}
  }
</style>
