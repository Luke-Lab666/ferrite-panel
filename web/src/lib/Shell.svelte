<script lang="ts">
  import { onMount, tick } from 'svelte'
  import { Bell, ChevronDown, ChevronRight, Fingerprint, LayoutDashboard, Ellipsis, House, LogOut, Moon, Sun, SunMoon, X } from '@lucide/svelte'
  import logo from '../assets/ferrite.svg'
  import { groupOf, modules, route, tabs, sections, shortcuts, moreTabs, type ModuleId } from './navigation'
  import { logout, session } from './session.svelte'
  import { theme, themes } from './theme.svelte'
  import ModuleNav from './ModuleNav.svelte'
  import { setGuide, type Guide } from './guide'
  import ThemePicker from './ThemePicker.svelte'
  import { live } from './live.svelte'
  import { autoConfirm } from './tls'

  const guide = $state<Guide>({})
  setGuide(guide)
  const loaders = {
    setup: () => import('./Setup.svelte'),
    help: () => import('./Help.svelte'),
    backups: () => import('./Backups.svelte'),
    maintenance: () => import('./Maintenance.svelte'),
    router: () => import('./RouterStatus.svelte'),
    overview: () => import('./Overview.svelte'),
    devices: () => import('./Devices.svelte'),
    traffic: () => import('./Traffic.svelte'),
    apps: () => import('./Apps.svelte'),
    storage: () => import('./Storage.svelte'),
    nas: () => import('./Nas.svelte'),
    logs: () => import('./Logs.svelte'),
  }
  const viewer = $derived(session.value.status !== 'authed' || session.value.me.role !== 'admin')
  let requested = $state(route(location.hash))
  const view = $derived(viewer && requested!=='account' ? 'overview' : requested)
  const group = $derived(groupOf(view))
  const active = $derived(view === 'nas' ? 'storage' : view === 'backups' || view === 'maintenance' || view === 'setup' || view === 'help' ? 'system' : group ?? view)
  const crumb = $derived(viewer && view === 'account' ? '账号安全' : tabs.find(t => t.id === active)?.label)
  const username = $derived(session.value.status === 'authed' ? session.value.me.username : '')
  const isModule = $derived(Object.hasOwn(modules,view))
  let menu = $state<'theme' | 'user' | 'more' | ''>('')
  let confirmed = $state('')
  let error = $state('')
  let area: HTMLDivElement
  let trigger: HTMLButtonElement | undefined

  // 只在导航变化时加载，主题切换不会丢弃未保存的表单。
  const page = $derived.by(() => {
    if (view === 'system' || view === group) {
      return import('./Settings.svelte').then(m => ({ kind: 'settings' as const, Page: m.default }))
    }
    const load = Object.hasOwn(loaders, view)
      ? loaders[view as keyof typeof loaders]
      : modules[view as ModuleId].load
    return load().then(m => ({ kind: 'page' as const, Page: m.default }))
  })

  function toggle(type: typeof menu, el: HTMLButtonElement) {
    trigger = el
    menu = menu === type ? '' : type
  }
  function dismiss() {
    menu = ''
    trigger?.focus()
  }
  function navigate() {
    menu = ''
    requested = route(location.hash)
    if (!['setup','wan','lan'].includes(requested)) guide.plan = undefined
    window.scrollTo(0, 0)
    void tick().then(() => area?.focus({ preventScroll:true }))
  }
  async function signOut() {
    try {
      await logout()
      history.replaceState(null,'',location.pathname+location.search)
    } catch {
      error = '退出失败，请检查连接后重试。'
    }
  }
  onMount(() => {
    if(!viewer && view !== 'setup' && view !== 'help') autoConfirm().then(o => { if (o) confirmed = o })
  })
</script>

<svelte:window onhashchange={navigate}
  onkeydown={(e) => { if (e.key === 'Escape' && menu) dismiss() }}
  onclick={(e) => { if (menu && e.target instanceof Element && !e.target.closest('[data-popup]')) menu = '' }}
/>

<div class="workspace">
  <header class="mast">
    <a class="brand" href="#overview" aria-label="Ferrite 总览"><img src={logo} alt="" width="26" height="26"/>Ferrite</a>
    <span class="site"><House size={17}/>家庭网络<ChevronRight size={14}/><strong>{crumb}</strong>
      {#if isModule && !viewer}<ChevronRight size={14}/>{modules[view as ModuleId].label}{/if}
    </span>
    <div class="tools">
      {#if view === 'overview'}
        <span class="stream dim" class:good={live.status === 'live'}><i class="dot"></i>{({ connecting:'连接中',live:'实时更新',reconnecting:'重连中' })[live.status]}</span>
      {/if}
      <div data-popup>
        <button class="icon-action" aria-label={'主题 · '+themes[theme.mode]} aria-expanded={menu==='theme'} onclick={e=>toggle('theme',e.currentTarget)}>
          {#if theme.mode==='auto'}<SunMoon size={19}/>{:else if theme.dark}<Moon size={19}/>{:else}<Sun size={19}/>{/if}
        </button>
        {#if menu==='theme'}<div class="popover surface"><ThemePicker compact/></div>{/if}
      </div>
      {#if viewer}
        <span class="viewer-badge">只读</span>
      {:else}
        <a class="icon-action" href="#bark" aria-label="Bark 通知"><Bell size={19}/></a>
      {/if}
      <div data-popup>
        <button class="profile" aria-label="用户菜单" aria-expanded={menu==='user'} onclick={e=>toggle('user',e.currentTarget)}>
          <span class="avatar">{username.slice(0,1).toUpperCase()}</span>
          <span class="username" title={username}>{username.length > 10 ? username.slice(0,8)+'…' : username}</span><ChevronDown size={14}/>
        </button>
        {#if menu==='user'}
          <div class="popover surface">
            <p class="dim p-2">{username}</p>
            <a href="#account">账号安全</a>
            <button onclick={signOut}><LogOut size={16}/>退出登录</button>
            {#if error}<p role="alert" class="text-red-300 text-sm">{error}</p>{/if}
          </div>
        {/if}
      </div>
    </div>
  </header>
  <nav aria-label="主导航" class="rail">
    {#if viewer}
      <a class="rail-tab" href="#overview" aria-current={view==='overview'?'page':undefined}><LayoutDashboard size={21}/>总览</a>
      <a class="rail-tab" href="#account" aria-current={view==='account'?'page':undefined}><Fingerprint size={21}/>账号安全</a>
    {:else}
    {#each sections as section}
      <span class="group-title">{section.title}</span>
      {#each section.items as tab}
        <a class="rail-tab" class:extra={!shortcuts.includes(tab.id)} href={'#'+tab.id} aria-current={active===tab.id?'page':undefined}>
          <tab.icon size={18}/>{tab.label}
        </a>
      {/each}
    {/each}
    {#if live.version}<span class="version">Ferrite　{live.version}</span>{/if}
    <div class="more" data-popup>
      <button class="rail-tab" class:highlight={moreTabs.some(t=>t.id===active)} aria-expanded={menu==='more'} onclick={e=>toggle('more',e.currentTarget)}>
        <Ellipsis size={21}/>更多
      </button>
      {#if menu==='more'}
        <div class="popover surface">
          {#each moreTabs as tab}
            <a href={'#'+tab.id} aria-current={active===tab.id?'page':undefined} onclick={()=>menu=''}><tab.icon size={19}/>{tab.label}</a>
          {/each}
        </div>
      {/if}
    </div>
    {/if}
  </nav>
  <div class="content" bind:this={area} tabindex="-1">
    {#if confirmed}
      <div class="flex items-center justify-between gap-3 rounded-xl bg-emerald-950 p-4 text-emerald-200" role="status">
        <span>HTTPS 已确认生效，以后请用 {confirmed} 访问面板。</span>
        <button class="icon-action" aria-label="关闭提示" onclick={() => confirmed = ''}><X size={16}/></button>
      </div>
    {/if}
    {#if group && isModule && !viewer && view!=='wan'}
      <ModuleNav {group} view={view as ModuleId}/>
    {/if}
    {#key view}
      {#await page}
        <p class="dim py-8" role="status">正在加载…</p>
      {:then loaded}
        {#if loaded.kind === 'settings'}
          <loaded.Page {group}/>
        {:else}
          <div class:module={isModule || view==='logs'} class:narrow={view==='https'||view==='account'||view==='access'}>
            <loaded.Page/>
          </div>
        {/if}
      {:catch}
        <p role="alert" class="surface padded">页面加载失败，请检查连接。<button class="more-link" onclick={() => location.reload()}>重新载入</button></p>
      {/await}
    {/key}
  </div>
</div>

<style>
  .viewer-badge { color:var(--dim); font-weight:550; font-size:var(--sm); }
  .mast,.brand,.site,.tools,.stream,.profile,.avatar,.rail-tab,.popover a,.popover>button {
    display:flex; align-items:center; gap:var(--s2);
  }
  .mast { position:sticky; top:0; z-index:25; height:var(--top); background:var(--sheet); border-bottom:1px solid var(--rule); padding-right:var(--margin); }
  .brand { width:var(--rail); height:var(--top); padding-left:var(--s7); background:var(--chrome); border-right:1px solid var(--line); color:var(--ink); font-size:23px; letter-spacing:-.045em; font-weight:700; flex:none; }
  .site { color:var(--dim); margin-left:var(--margin); font-size:var(--sm); gap:var(--s3); }
  .site strong,.username { font-weight:520; color:var(--body); }
  .tools { margin-left:auto; gap:var(--s3); }
  .stream { margin-right:var(--s4); }
  .profile { min-height:var(--s9); font-size:var(--sm); padding-left:var(--s5); color:var(--dim); border-left:1px solid var(--line); }
  .username { white-space:nowrap; }
  .avatar { width:30px; height:30px; border-radius:50%; background:var(--ink); color:var(--sheet); justify-content:center; font-weight:600; }
  [data-popup] { position:relative; }
  .popover { position:absolute; z-index:2; top:calc(100% + var(--s2)); right:0; width:180px; padding:var(--s2); }
  .popover a,.popover>button { width:100%; min-height:var(--s11); padding:var(--s2) var(--s3); border-radius:var(--radius); text-align:left; }
  .popover a:hover,.popover>button:hover { background:var(--chip); }
  .rail { display:flex; flex-direction:column; gap:2px; position:fixed; top:var(--top); left:0; bottom:0; width:var(--rail); background:var(--chrome); border-right:1px solid var(--line); padding:0 var(--s4) var(--s6); overflow-y:auto; z-index:24; }
  .group-title,.version { font-size:var(--xs); color:var(--dim); padding:var(--s7) var(--s3) var(--s1); font-weight:500; }
  .version { margin-top:auto; font-weight:400; }
  .rail-tab:first-child { margin-top:var(--s6); }
  .rail-tab { flex:none; min-height:42px; gap:var(--s3); color:var(--body); padding-inline:var(--s3); font-weight:500; border-radius:var(--radius); }
  .rail-tab :global(svg) { color:var(--dim); }
  .rail-tab:hover { background:var(--line); }
  .rail [aria-current=page],.highlight { color:var(--hot); background:var(--warm); font-weight:630; }
  .rail-tab[aria-current=page] :global(svg),.highlight :global(svg) { color:inherit; stroke-width:2; }
  .content { min-height:calc(100dvh - var(--top)); margin-left:var(--rail); padding:0 var(--margin) calc(var(--s12) + var(--bar)); outline:none; }
  .content>div,.content>:global(.page-heading),.content>:global(.settings) { max-width:var(--content); margin-inline:auto; }
  .module > :global(.mx-auto) { max-width:none; padding-inline:0; padding-bottom:0; }
  .module > :global(.mx-auto:not(.pt-6)) { padding-top:0; }
  .content>.narrow { max-width:850px; }
  .more { display:none; }
  @media(max-width:1100px) {
    .rail { padding-inline:var(--s3); }
    .brand { padding-left:var(--s5); }
    .tools { gap:var(--s1); }
    .username { display:none; }
    .site { gap:var(--s2); }
  }
  @media(max-width:760px) {
    .mast { padding:0 var(--margin); }
    .site,.extra,.group-title,.version,.stream.good,.username,.profile :global(svg) { display:none; }
    .brand { font-size:21px; width:auto; padding:0; background:none; border:0; }
    .brand img { width:23px; }
    .profile { border:0; padding:0; min-height:var(--s11); justify-content:center; min-width:var(--s10); }
    .avatar { width:var(--s7); height:var(--s7); }
    .tools { gap:0; }
    .stream { margin-right:var(--s1); font-size:var(--xs); }
    .rail { flex-direction:row; top:auto; height:var(--bar); padding:var(--s1) var(--s2) calc(var(--s2) + env(safe-area-inset-bottom)); border-top:1px solid var(--line); border-right:0; background:var(--sheet); width:100%; gap:0; overflow:visible; }
    .rail-tab,.more { flex:1; min-width:0; min-height:52px; padding:0; }
    .rail-tab:first-child { margin:0; }
    .rail-tab { flex-direction:column; gap:var(--s1); justify-content:center; font-size:var(--xs); color:var(--dim); }
    .rail-tab :global(svg) { width:21px; height:21px; }
    .more { display:flex; }
    .rail .rail-tab[aria-current=page],.highlight { background:none; }
    .more .popover { position:fixed; top:auto; bottom:var(--bar); right:0; width:100%; padding:var(--s3) var(--s5); max-height:calc(100dvh - var(--bar) - var(--s2)); overflow-y:auto; border-radius:var(--s4) var(--s4) 0 0; }
    .more .popover a { min-height:var(--s12); gap:var(--s3); }
  }
  @media(max-width:380px) { .stream { display:none; } }
</style>
