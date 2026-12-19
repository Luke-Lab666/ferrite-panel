<script lang="ts">
  import { onMount, tick } from 'svelte'
  import { Archive, ArrowLeft, ChevronRight, Clock3, Download, FileLock2, History, LoaderCircle, Plus, RefreshCw, ShieldCheck, Trash2, Upload, X } from '@lucide/svelte'
  import * as backup from './backup'
  import { kinds, modules, fieldName, type Item, type Module, type Preview, type Catalog } from './backup'
  import { formatBytes } from './format'

  type Operation = 'export' | 'import' | 'delete' | 'restore'
  const titles = { export: '下载加密备份', import: '导入加密备份', delete: '删除备份', restore: '恢复配置' }
  const formatDate = (seconds: number) => new Date(seconds * 1000).toLocaleString('zh-CN', { hour12: false })
  let data = $state.raw<Catalog>()
  let busy = $state(false)
  let error = $state('')
  let message = $state('')
  let dialog: HTMLDialogElement
  let op = $state<Operation>('import')
  let selected = $state.raw<Item>()
  let module = $state<Module>()
  let plan = $state.raw<Preview>()
  let password = $state('')
  let passphrase = $state('')
  let repeat = $state('')
  let acknowledge = $state(false)
  let files = $state<FileList>()
  let modalError = $state('')
  let highlighted = $state<number>()
  let next = $state<Module>()
  const total = $derived(data?.items.reduce((n, i) => n + i.bytes, 0) ?? 0)
  const allowed = $derived(data?.secure && (window.isSecureContext || location.hostname === '127.0.0.1' || location.hostname === '[::1]'))
  const ready = $derived(!busy && !!password && (op !== 'restore' || (plan?.token && acknowledge)) &&
    (op !== 'import' || (files?.length && passphrase)) && (op !== 'export' || (passphrase && repeat)))
  const reason = (e: unknown) => e instanceof Error ? e.message : '操作失败，请刷新后核对。'

  async function load() {
    error = ''
    try {
      data = await backup.list()
    } catch (e) {
      error = reason(e)
    }
  }
  onMount(() => { void load() })

  function reset() {
    password = passphrase = repeat = modalError = ''
    acknowledge = false
    files = undefined
    plan = undefined
  }
  function open(action: Operation, item?: Item) {
    reset()
    message = error = ''
    next = undefined
    selected = item
    module = item?.modules[0]
    op = action
    dialog.showModal()
  }
  async function run(action: 'reload' | 'create' | 'policy') {
    if (busy) return
    busy = true
    error = message = ''
    next = undefined
    try {
      if (action === 'create') {
        highlighted = (await backup.create()).id
        message = '已保存本机加密备份 #' + highlighted + '。'
      } else if (action === 'policy' && data) {
        await backup.policy(!data.automatic)
        message = data.automatic ? '自动备份已关闭，已有备份保留。' : '已启用自动备份，仅在配置有变化时保存。'
      }
      await load()
    } catch (e) {
      error = reason(e)
    } finally {
      busy = false
    }
  }
  async function preview() {
    if (!selected || !module || busy) return
    reset()
    busy = true
    try {
      plan = await backup.preview(selected.id, module)
    } catch (e) {
      modalError = reason(e)
    } finally {
      busy = false
    }
  }
  async function submit(e: SubmitEvent) {
    e.preventDefault()
    if (!ready || !allowed) return
    busy = true
    modalError = ''
    try {
      if (op === 'import' && files?.[0]) {
        highlighted = (await backup.upload(files[0], password, passphrase)).id
        message = '已导入备份 #' + highlighted + '。当前配置未改变，可选择模块预览恢复。'
      } else if (op === 'export' && selected) {
        if (passphrase !== repeat) throw new Error('两次备份口令不一致。')
        await backup.download(selected.id, password, passphrase)
        message = '已生成加密文件，请确认浏览器已下载并单独保管口令。'
      } else if (op === 'delete' && selected) {
        await backup.remove(selected.id, password)
        message = '已删除本机备份 #' + selected.id + '。'
      } else if (op === 'restore' && plan?.token && acknowledge) {
        const result = await backup.restore(plan.token, password, acknowledge)
        next = plan.module
        highlighted = result.previous ?? undefined
        message = modules[plan.module] + ' 设置已恢复。' + (result.previous ? '恢复前快照 #' + result.previous + ' 已保留。' : '') + plan.notice
      } else return
      dialog.close()
      await load()
      await tick()
      window.scrollTo(0, 0)
    } catch (e) {
      modalError = reason(e)
      if (op === 'restore') {
        plan = undefined
        acknowledge = false
        await load()
      }
    } finally {
      password = passphrase = repeat = ''
      busy = false
    }
  }
</script>

<a class="more-link mt-4" href="#system"><ArrowLeft size={15}/>系统设置</a>
<div class="page-heading">
  <h1>配置备份与恢复</h1>
  <div class="actions">
    <button class="control" disabled={!allowed || busy} onclick={() => open('import')}><Upload size={16}/>导入文件</button>
    <button class="control primary" disabled={busy || !data} onclick={() => run('create')}><Plus size={17}/>立即备份</button>
  </div>
</div>
{#if message}
  <div role="status" class="notice success">{message}
    {#if next}<a class="more-link" href={'#' + (next === 'tls' ? 'https' : next === 'journald' ? 'logs' : next)}>查看设置<ChevronRight size={15}/></a>{/if}
  </div>
{/if}
{#if error}<p class="notice failure" role="alert">{error}</p>{/if}
{#if data && !allowed}
  <p class="notice failure">请通过可信 HTTPS 管理域名或本机回环访问，才能导入、下载、恢复或删除备份。</p>
{/if}

<div class="summary">
  <section class="surface padded">
    <div class="titlebar"><h2><ShieldCheck size={19}/>备份范围</h2><span class="dim">{data?.version ?? '—'}</span></div>
    <p class="dim">保存网络、服务及安全模块的已保存设置，含相关凭据。未保存的编辑、账号、Passkey、证书私钥、代理密钥和 Tailscale 身份不在备份内。</p>
  </section>
  <section class="surface padded">
    <div class="titlebar"><h2><Clock3 size={18}/>自动备份</h2>
      <button role="switch" aria-label="自动备份" aria-checked={data?.automatic ?? false} disabled={!data || busy} onclick={() => run('policy')}>
        <span>{data?.automatic ? '已开启' : '已关闭'}</span><i></i>
      </button>
    </div>
    <p class="dim">启用后定期检查，配置有变化时每 24 小时最多保存一次。保留最近 7 份自动备份、5 份恢复前快照，手动与导入各保留 10 份。</p>
  </section>
</div>

<section class="surface records">
  <div class="titlebar">
    <h2>本机备份 <span class="dim">{data?.items.length ?? 0} 份 · {formatBytes(total)}</span></h2>
    <button class="icon-action" disabled={busy} aria-label="刷新备份" onclick={() => run('reload')}><RefreshCw size={17}/></button>
  </div>
  {#if data?.items.length}
    <table class="adaptive w-full text-left">
      <thead><tr><th>备份来源</th><th>创建时间与版本</th><th>配置模块</th><th>操作</th></tr></thead>
      <tbody>
        {#each data.items as item (item.id)}
          <tr class:recent={highlighted===item.id}>
            <td data-label="备份来源"><span class="source"><Archive size={16}/>{kinds[item.kind]} #{item.id}</span></td>
            <td data-label="创建时间"><span>{formatDate(item.created_at)}<small>{item.version} · {formatBytes(item.bytes)}</small></span></td>
            <td data-label="配置模块"><div class="tags">{#each item.modules as k}<span>{modules[k]}</span>{/each}</div></td>
            <td data-label="操作">
              <div class="actions">
                <button class="control" disabled={busy || !allowed} onclick={() => open('restore',item)}><History size={15}/>恢复</button>
                <button class="icon-action" aria-label={'下载备份 #' + item.id} title="下载加密文件" disabled={busy || !allowed} onclick={() => open('export',item)}><Download size={17}/></button>
                <button class="icon-action remove" aria-label={'删除备份 #' + item.id} title="删除本机备份" disabled={busy || !allowed} onclick={() => open('delete',item)}><Trash2 size={16}/></button>
              </div>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <div class="empty">
      <span class="icon-tile"><FileLock2 size={22}/></span>
      <h3>{data ? '还没有本机备份' : error ? '无法读取备份' : '正在读取备份…'}</h3>
      <p class="dim">保存模块设置后可创建第一份快照，或导入已有的加密文件。</p>
    </div>
  {/if}
</section>
<p class="dim mt-4">本机快照与面板数据保存在同一台设备上。为防磁盘损坏，请下载加密文件并在其他设备保留一份。</p>

<dialog bind:this={dialog} class="surface padded" aria-labelledby="backup-title" onclose={reset} oncancel={(e) => { if (busy) e.preventDefault() }}>
  <div class="titlebar">
    <h2 id="backup-title">{titles[op]}{selected ? ' #'+selected.id : ''}</h2>
    <button class="icon-action" aria-label="关闭" disabled={busy} onclick={()=>dialog.close()}><X size={18}/></button>
  </div>
  <form onsubmit={submit}>
    {#if op === 'restore' && selected}
      <p class="dim">{formatDate(selected.created_at)} · {selected.version}</p>
      {#if selected.version !== data?.version}<p class="notice warning">版本不同。仅恢复能通过当前版本校验的模块，跨设备时请核对网口。</p>{/if}
      <label>恢复模块
        <select bind:value={module} disabled={busy} onchange={reset}>
          {#each selected.modules as k}<option value={k}>{modules[k]}</option>{/each}
        </select>
      </label>
      <button class="control" type="button" disabled={busy} onclick={preview}>预览恢复</button>
      {#if plan}
        <dl>
          <div><dt>当前设置</dt><dd>{plan.current ?? '尚未保存'}</dd></div>
          <div><dt>恢复后</dt><dd>{plan.target}</dd></div>
          <div><dt>变更项</dt><dd>{plan.changed ? plan.fields.map(fieldName).join('、') || '配置内容有变化' : '无变化'}</dd></div>
        </dl>
        {#if plan.changed}
          <p class="notice warning">{plan.notice}</p>
          <label class="check"><input type="checkbox" bind:checked={acknowledge} disabled={busy}/>确认替换此模块。预览 5 分钟内有效，已有配置将先备份。</label>
        {/if}
      {/if}
    {:else if op === 'import'}
      <label>备份文件<input type="file" accept=".ferrite" bind:files disabled={busy} required /></label>
      <p class="dim">只导入可信来源的加密文件。导入后可按模块预览，不会立即替换当前设置。</p>
    {:else if op === 'export'}
      <p class="dim">使用独立的 12～128 位备份口令加密。口令无法找回，请与备份文件分开保管。</p>
    {:else if op === 'delete'}
      <p class="notice warning">删除后无法从本机找回这份备份。已保存的模块设置不会受到影响。</p>
    {/if}
    {#if op === 'import' || op === 'export'}
      <label>备份口令<input type="password" autocomplete="new-password" required maxlength="128" bind:value={passphrase} disabled={busy}/></label>
      {#if op === 'export'}
        <label>再次输入备份口令<input type="password" autocomplete="new-password" required maxlength="128" bind:value={repeat} disabled={busy}/></label>
      {/if}
    {/if}
    {#if op !== 'restore' || plan?.changed}
      <label>当前管理员密码<input type="password" required autocomplete="current-password" bind:value={password} disabled={busy}/></label>
    {/if}
    {#if modalError}<p role="alert" class="notice failure">{modalError}</p>{/if}
    <div class="actions">
      <button class="control" type="button" disabled={busy} onclick={() => dialog.close()}>取消</button>
      {#if op !== 'restore' || plan?.changed}
        <button class="control primary" class:critical={op==='delete'} disabled={!ready}>
          {#if busy}<LoaderCircle size={15} class="animate-spin"/>{/if}
          {op === 'delete' ? '确认删除' : op === 'restore' ? '确认恢复' : op === 'export' ? '加密下载' : '导入备份'}
        </button>
      {/if}
    </div>
  </form>
</dialog>

<style>
  .summary { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:var(--gap); }
  h2,.actions,.source,[role=switch],.check { display:flex; align-items:center; gap:var(--s2); }
  .titlebar h2 :global(svg),.source :global(svg) { color:var(--hot); }
  .summary p { margin-top:10px; line-height:1.7; }
  .actions { flex-wrap:wrap; gap:6px; justify-content:flex-end; }
  button:disabled { opacity:.5; }
  .remove:hover { color:var(--danger); }
  [role=switch] { min-height:38px; font-size:var(--sm); }
  [role=switch] i { border-radius:14px; background:var(--dim); padding:3px; width:38px; }
  [role=switch] i::before { content:''; display:block; width:16px; height:16px; border-radius:50%; background:white; }
  [aria-checked=true] i { background:var(--green); }
  [aria-checked=true] i::before { transform:translateX(16px); }
  .records { margin-top:var(--gap); }
  .records>.titlebar { padding:16px var(--pad); }
  .empty { padding:42px 18px 60px; text-align:center; }
  .empty h3 { margin:12px 0 5px; font-weight:620; }
  .empty span { width:46px; height:46px; border-radius:14px; }
  .notice { border-radius:var(--radius); padding:12px 14px; margin-bottom:var(--gap); font-size:var(--text); line-height:1.65; }
  .notice.failure { background:var(--color-red-950); color:var(--danger); }
  .success { background:var(--mint); color:var(--green); }
  .warning { background:var(--color-amber-950); color:var(--honey); }
  .tags { display:flex; flex-wrap:wrap; gap:5px; }
  .tags span { background:var(--chip); border-radius:6px; padding:3px 7px; font-size:var(--xs); }
  .source { font-weight:550; }
  tr.recent { background:var(--warm); }
  th { background:var(--canvas); color:var(--dim); font-size:var(--sm); font-weight:520; }
  th, td { border-top:1px solid var(--rule); padding:13px 12px; }
  td small { display:block; color:var(--dim); }
  th:first-child,td:first-child { padding-left:var(--pad); }
  th:last-child,td:last-child { padding-right:var(--pad); text-align:right; }
  td:nth-child(3) { width:35%; }
  dialog { margin:auto; width:min(455px,calc(100% - 28px)); max-height:90dvh; overflow-y:auto; color:var(--ink); }
  dialog::backdrop {background:var(--scrim)}
  form { display:grid; gap:14px; margin-top:15px; }
  form p { margin:0; }
  form label { min-width:0; font-size:var(--text); }
  input:not([type=checkbox]),select { display:block; width:100%; min-height:43px; border-radius:var(--radius); border:1px solid var(--line); padding:9px 10px; background:var(--canvas); margin-top:5px; }
  input::file-selector-button { font-weight:550; color:var(--hot); margin-right:8px; }
  .check input { width:17px; height:17px; flex:none; }
  dl { padding:13px; border-radius:var(--radius); background:var(--canvas); display:grid; gap:10px; font-size:var(--sm); }
  dl div { display:flex; gap:15px; justify-content:space-between; }
  dt { flex:none; color:var(--dim); }
  dd { text-align:right; }
  @media(max-width:970px) {
    .summary { grid-template-columns:1fr; }
    td:nth-child(3) { width:auto; }
  }
  @media(max-width:820px) {
    .records { border:0; background:none; box-shadow:none; }
    .records>.titlebar { padding:4px 0 10px; }
    .empty { background:var(--sheet); border-radius:var(--radius); }
    .tags { justify-content:flex-end; }
    td[data-label] { border:0; padding-inline:0; }
    [role=switch] { min-height:44px; }
    .actions { gap:var(--s1); }
  }
</style>
