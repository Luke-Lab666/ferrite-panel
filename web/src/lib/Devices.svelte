<script lang="ts">
  import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight, Info, RefreshCw, Search, Settings2, X } from '@lucide/svelte'
  import { onMount, tick } from 'svelte'
  import { loadDevices, type Device, type Source } from './devices'
  import { rename } from './traffic'

  let source = $state<Source>('lan')
  let rows = $state.raw<Device[]>([])
  let note = $state('')
  let error = $state('')
  let busy = $state(false)
  let last = $state('')
  let query = $state('')
  let filter = $state('')
  let page = $state(0)
  let selected = $state<string | null>(null)
  let alias = $state('')
  let saving = $state(false)
  let problem = $state('')
  let ascending = $state(true)
  let dialog: HTMLDialogElement
  let narrow = $state(false)
  let seq = 0
  const lan = $derived(source === 'lan')
  const choices = $derived([...new Set(rows.map(r => r.state))])
  const needle = $derived(query.trim().toLowerCase())
  const filtered = $derived(rows.filter(r => (!filter || filter === r.state) &&
    [r.name, r.hostname??'', r.vendor??'', ...r.addresses, r.identifier].some(v => v.toLowerCase().includes(needle))))
  const compareIP = new Intl.Collator('en',{numeric:true})
  const found = $derived([...filtered].sort((a,b) => (ascending ? 1 : -1) *
    compareIP.compare(a.addresses[0]??'',b.addresses[0]??'')))
  const perPage = $derived(narrow ? 6 : 12)
  const pages = $derived(Math.max(1, Math.ceil(found.length / perPage)))
  const current = $derived(Math.min(page, pages - 1))
  const entries = $derived(found.slice(current*perPage, (current+1)*perPage))
  // 旋转屏幕会改变分页大小，已打开的设备和未保存的别名仍要保留。
  const picked = $derived(rows.find(r => r.id===selected))
  const counts = $derived(choices.map(label => ({ label, total:rows.filter(r=>r.state===label).length })))
  const fields = $derived(['IP 地址',lan?'MAC 地址':'操作系统',lan?'地址分配':'状态',lan?'租约剩余':'连接类型'])

  async function load(next: Source = source) {
    const n = ++seq
    if (source !== next) {
      rows = []
      query = filter = ''
      last = ''
      page = 0
      selected = null
      source = next
    }
    error = note = ''
    busy = true
    try {
      const result = await loadDevices(next)
      if (n !== seq) return
      rows = result.rows
      note = result.note
      if (!choices.includes(filter)) filter = ''
      last = new Date().toLocaleTimeString('zh-CN',{ hour12:false })
    } catch(e) {
      if (n !== seq) return
      error = e instanceof Error ? e.message : '设备列表读取失败'
      rows = []
      last = ''
    } finally {
      if (n === seq) busy = false
    }
  }
  onMount(() => {
    const media = matchMedia('(max-width: 1060px)')
    function resize() {
      narrow = media.matches
    }
    resize()
    media.addEventListener('change',resize)
    void load()
    return () => { seq++; media.removeEventListener('change',resize) }
  })
  async function choose(r: Device) {
    selected = r.id
    alias = r.alias ?? ''
    problem = ''
    await tick()
    if (picked) dialog.showModal()
  }
  async function saveAlias(e:SubmitEvent) {
    e.preventDefault()
    const row = picked
    if (!lan || !row || row.alias === undefined || saving) return
    saving = true
    problem = ''
    try {
      await rename(row.identifier, alias, row.alias)
      dialog.close()
      await load('lan')
    } catch (e) {
      problem = e instanceof Error ? e.message : '别名保存失败'
    } finally { saving = false }
  }
</script>

{#snippet badge(value:string)}
  {#if lan}
    <span class:attention={value==='待续租'}>{value==='固定'||value==='动态'?value+'分配':value}</span>
  {:else}
    <span class="state-label" class:good={value==='在线'}>{value}</span>
  {/if}
{/snippet}

{#snippet details(row: Device)}
  <div class="titlebar"><h2>设备详情</h2>
    <button class="icon-action" aria-label="关闭详情" disabled={saving} onclick={() => dialog.close()}><X size={18}/></button>
  </div>
  <div class="portrait"><row.icon size={36}/><strong>{row.name}</strong><span class="dim">{lan?'局域网 · DHCP':'Tailscale'}</span></div>
  <dl>
    {#if row.nameSource}<div><dt>名称来源</dt><dd>{row.nameSource}</dd></div>{/if}
    {#if row.hostname && row.name!==row.hostname}<div><dt>租约主机名</dt><dd>{row.hostname}</dd></div>{/if}
    {#if row.vendor}<div><dt>网卡厂商</dt><dd>{row.vendor}（仅供参考）</dd></div>{/if}
    {#each [row.addresses.join('、') || '—', row.identifier, row.state, row.info] as value,i}
      <div><dt>{fields[i]}</dt><dd>{value}</dd></div>
    {/each}
    {#if row.activity}<div><dt>活动状态</dt><dd>{row.activity}</dd></div>{/if}
    {#if row.last}<div><dt>最后在线</dt><dd>{row.last}</dd></div>{/if}
  </dl>
  {#if lan && row.alias !== undefined}
    <form onsubmit={saveAlias}>
      <input class="control" autocomplete="off" aria-label="设备别名" maxlength="32" placeholder="设备别名，留空恢复自动名称" bind:value={alias}/>
      <button class="control primary" disabled={saving || alias.trim()===row.alias}>保存别名</button>
    </form>
    {#if problem}<p class="negative" role="alert">{problem}</p>{/if}
  {:else if lan}
    <p class="dim mb-3">尚未取得设备活动记录，稍后刷新设备即可设置别名。</p>
  {/if}
  {#if lan}<a href="#traffic" class="more-link mb-3" onclick={() => dialog.close()}>设备别名与流量统计 <ChevronRight size={16}/></a>{/if}
  <a class="control w-full" href={lan?'#lan':'#tailscale'} onclick={() => dialog.close()}><Settings2 size={16}/>{lan?'局域网':'Tailscale'}设置</a>
{/snippet}

<div class="page-heading">
  <h1>设备</h1>
  <div class="flex items-center gap-2">
    <span class="dim" aria-live="polite">{busy?'读取中…':last ? last+' 更新':''}</span>
    <button aria-label="刷新设备" disabled={busy} class="control" onclick={()=>load()}><RefreshCw size={16}/>刷新</button>
  </div>
</div>
<div class="tab-strip">
  {#each ['lan','tailscale'] as id}
    <button class="tab" aria-pressed={source===id} onclick={()=>load(id==='lan'?'lan':'tailscale')}>
      {id==='lan'?'局域网':'Tailscale'}{#if source===id && !busy && !error}<span aria-hidden="true" class="dim">{rows.length}</span>{/if}
    </button>
  {/each}
</div>
<div class="toolbar">
  <label class="search-field">
    <Search size={17}/><input type="search" aria-label="搜索设备" placeholder={lan?'搜索名称、IP 或 MAC':'搜索名称、IP 或系统'} bind:value={query} oninput={()=>page=0}/>
  </label>
  <select aria-label="筛选设备" class="control" bind:value={filter} onchange={()=>page=0}>
    <option value="">全部{lan?'分配方式':'状态'}</option>
    {#each counts as c}<option value={c.label}>{c.label}（{c.total}）</option>{/each}
  </select>
  <span class="dim">共 {found.length} {lan?'份租约':'台节点'}</span>
</div>
{#if error}<p class="negative" role="alert">{error}</p>{/if}
{#if note}<p class="dim note">{note}</p>{/if}
{#if entries.length}
  <table aria-label={lan?'DHCP 租约':'Tailscale 节点'} class="device-list data-table">
    <thead><tr>
      <th>设备名称</th>
      <th aria-sort={ascending?'ascending':'descending'}>
        <button onclick={()=>{ascending=!ascending;page=0}}>{fields[0]}{#if ascending}<ArrowUp size={14}/>{:else}<ArrowDown size={14}/>{/if}</button>
      </th>
      <th class="second">{fields[1]}</th><th>{fields[2]}</th><th class="numeric">{fields[3]}</th><th aria-label="详情"></th>
    </tr></thead>
    <tbody>
      {#each entries as row (row.id)}
        <tr>
          <td class="name"><button class="identity" onclick={()=>choose(row)} aria-label={'查看 '+row.name}>
            <row.icon size={20}/><span>{row.name}</span>
          </button></td>
          <td class="code ip">{row.addresses[0] ?? '—'}</td>
          <td class="second code">{row.identifier}</td>
          <td class="assignment">{@render badge(row.state)}</td>
          <td class="numeric remaining" class:attention={row.info==='已过期'}>
            {#if lan && row.info.includes(':')}<span>剩余 </span>{/if}{row.info}
          </td>
          <td class="end"><button class="icon-action" aria-label={'打开详情 '+row.name} onclick={()=>choose(row)}><ChevronRight size={16}/></button></td>
        </tr>
      {/each}
    </tbody>
  </table>
{:else if !error}
  <p class="dim text-center py-10">{busy?'读取中…':rows.length?'没有匹配的设备':lan?'暂无 DHCP 租约':'暂无 Tailscale 节点'}</p>
{/if}
<div class="bottom dim">
  <span>{entries.length?current*perPage+1:0} – {current*perPage+entries.length} / {found.length} {lan?'份租约':'台节点'}</span>
  {#if pages>1}
    <div class="flex items-center gap-2">
      <button class="icon-action" disabled={!current} aria-label="上一页" onclick={()=>page=current-1}><ChevronLeft size={16}/></button>
      {current+1} / {pages}
      <button class="icon-action" disabled={current+1>=pages} aria-label="下一页" onclick={()=>page=current+1}><ChevronRight size={16}/></button>
    </div>
  {/if}
</div>
{#if lan}<p class="tip dim"><Info size={16}/>租约有效期不代表在线状态。<a href="#traffic" class="more-link">查看设备活动</a></p>{/if}
<dialog bind:this={dialog} class="surface padded" aria-label="设备详情" oncancel={e=>{if(saving)e.preventDefault()}}>
  {#if picked}{@render details(picked)}{/if}
</dialog>

<style>
  .toolbar,.tip,.bottom,th button { display:flex; align-items:center; gap:var(--s2); }
  .toolbar { justify-content:flex-start; }
  .toolbar>span { margin-left:auto; }
  .note { margin-bottom:var(--s4); }
  th button { gap:var(--s1); }
  .second,.ip { color:var(--dim); }
  .name { width:29%; }
  .name button { width:100%; }
  .name span { min-width:0; }
  .remaining { white-space:nowrap; }
  .remaining span { display:none; }
  .end { width:var(--s12); padding-inline:0; }
  .bottom { justify-content:space-between; flex-wrap:wrap; margin-top:var(--s4); }
  .bottom button:disabled { opacity:.4; }
  .tip { margin-top:var(--s5); flex-wrap:wrap; }
  .tip a { color:var(--body); text-decoration:underline; text-underline-offset:3px; }
  dialog { width:min(420px,calc(100% - var(--s7))); margin:auto; max-height:90dvh; color:var(--ink); overflow-y:auto; }
  form { display:flex; flex-wrap:wrap; gap:var(--s2); margin-bottom:var(--s4); }
  form input { flex:1 1 180px; }
  dialog::backdrop { background:var(--scrim); }
  .portrait { display:flex; flex-direction:column; align-items:center; text-align:center; gap:var(--s2); margin:var(--s4) 0; }
  .portrait strong { font-size:var(--lg); }
  dl { display:grid; gap:var(--s4); border-block:1px solid var(--rule); margin:var(--s4) 0; padding:var(--s5) 0; }
  dl div { display:flex; justify-content:space-between; gap:var(--s3); font-size:var(--sm); }
  dt { color:var(--dim); flex:none; }
  dd { text-align:right; }
  @media(max-width:1000px) { .second { display:none; } }
  @media(max-width:760px) {
    .toolbar .dim,.end { display:none; }
    .search-field { flex:1; padding-inline:var(--s2); }
    .search-field input::placeholder { font-size:var(--sm); }
    select.control { max-width:43%; font-size:var(--sm); }
    tr { position:relative; grid-template-columns:minmax(0,1fr) auto; gap:var(--s1) var(--s2); }
    .name { width:auto; }
    .name button::after { content:''; position:absolute; inset:0; }
    .assignment { grid-column:2; grid-row:1; text-align:right; }
    .remaining { color:var(--dim); font-size:var(--xs); }
    .remaining span { display:inline; margin-right:var(--s1); }
    .ip { padding-left:var(--s7); }
  }
</style>
