<script lang="ts">
  import { ChevronDown, Download, LoaderCircle, Search, SlidersHorizontal } from '@lucide/svelte'
  import { onMount } from 'svelte'
  import {
    auditTitle,
    AUDIT_MODULE_TEXT,
    CATEGORY_TEXT,
    RESULT_TEXT,
    download,
    fmtTime,
    getAudit,
    localToMs,
    qs,
    tzOffset,
    type AuditFilter,
    type AuditItem,
  } from './logs'

  // 审计日志：谁、什么时候、从哪个 IP、做了什么、结果如何
  let from = $state('')
  let to = $state('')
  let category = $state('')
  let result = $state('')
  let module = $state('')
  let actor = $state('')
  let q = $state('')

  let items = $state<AuditItem[]>([])
  let nextBefore = $state<number | null>(null)
  let loading = $state(false)
  let error = $state('')
  let applied: AuditFilter = {}

  function buildFilter(): AuditFilter {
    return {
      from_ms: localToMs(from),
      to_ms: localToMs(to),
      category,
      result,
      module,
      actor: actor.trim(),
      q: q.trim(),
    }
  }

  async function load(more = false) {
    loading = true
    error = ''
    try {
      if (!more) applied = buildFilter()
      const r = await getAudit(applied, more ? (nextBefore ?? undefined) : undefined)
      items = more ? [...items, ...r.items] : r.items
      nextBefore = r.next_before_id
    } catch (e) {
      error = e instanceof Error ? e.message : String(e)
    } finally {
      loading = false
    }
  }

  async function exportAs(format: 'csv' | 'json') {
    error = ''
    try {
      await download(`/api/logs/audit/export?${qs({ ...buildFilter(), format, tz: tzOffset() })}`)
    } catch (e) {
      error = e instanceof Error ? e.message : String(e)
    }
  }

  // 只在打开时查一次；改筛选条件后点「查询」才重新查
  onMount(() => {
    load()
  })

  let filtersOpen = $state(false)
  let selected = $state<number|null>(null)
  const extraCount = $derived([actor,category,from,to].filter(Boolean).length)
</script>

<form onsubmit={(e)=>{e.preventDefault();load()}}>
  <div class="toolbar">
    <label class="search-field">
      <Search size={16}/><input type="search" placeholder="搜索操作或详情" aria-label="审计关键字" bind:value={q} maxlength="64" autocomplete="off"/>
    </label>
    <select class="control" bind:value={module} aria-label="模块">
      <option value="">全部模块</option>
      {#each Object.entries(AUDIT_MODULE_TEXT) as [k, v] (k)}<option value={k}>{v}</option>{/each}
    </select>
    <select class="control" bind:value={result} aria-label="结果">
      <option value="">全部结果</option>
      {#each Object.entries(RESULT_TEXT) as [k, v] (k)}<option value={k}>{v}</option>{/each}
    </select>
    <button type="button" class="control" aria-expanded={filtersOpen} onclick={()=>filtersOpen=!filtersOpen}>
      <SlidersHorizontal size={15}/>筛选{extraCount?' ('+extraCount+')':''}
    </button>
    <button class="control primary" disabled={loading}>
      {#if loading}<LoaderCircle size={15} class="animate-spin"/>{/if}查询
    </button>
    <div class="exports">
      <button type="button" class="control" onclick={()=>exportAs('csv')}><Download size={16}/>CSV</button>
      <button type="button" class="control" onclick={()=>exportAs('json')}><Download size={16}/>JSON</button>
    </div>
  </div>
  {#if filtersOpen}
    <div class="extra">
      <label>开始时间<input class="control" type="datetime-local" bind:value={from}/></label>
      <label>结束时间<input class="control" type="datetime-local" bind:value={to}/></label>
      <label>分类<select class="control" bind:value={category}>
        <option value="">全部分类</option>
        {#each Object.entries(CATEGORY_TEXT) as [k, v] (k)}<option value={k}>{v}</option>{/each}
      </select></label>
      <label>用户<input class="control" bind:value={actor} maxlength="64" autocomplete="off"/></label>
    </div>
  {/if}
</form>
{#if error}<p class="negative" role="alert">{error}</p>{/if}

<table class="data-table" data-testid="audit-table" aria-label="审计日志">
  <thead><tr><th>时间</th><th>模块</th><th>操作</th><th>操作人</th><th>结果</th><th aria-label="详情"></th></tr></thead>
  <tbody>
    {#each items as it (it.id)}
      <tr class="entry clickable-row">
        <td class="timestamp">{fmtTime(it.ts*1000)}</td>
        <td class="category">{AUDIT_MODULE_TEXT[it.module??''] ?? CATEGORY_TEXT[it.category] ?? it.category}</td>
        <td class="operation">
          <button class="row-action" aria-expanded={selected===it.id} onclick={()=>selected=selected===it.id?null:it.id}>{auditTitle(it)}</button>
        </td>
        <td class="actor">{it.actor ?? '—'}</td>
        <td class="outcome"><span class="state-label" class:good={it.result==='ok'} class:negative={it.result==='fail'} class:attention={it.result==='rollback'}>{RESULT_TEXT[it.result]??it.result}</span></td>
        <td class="end"><ChevronDown size={16}/></td>
      </tr>
      {#if selected===it.id}
        <tr class="detail"><td colspan="6">
          <div class="dim">{CATEGORY_TEXT[it.category]??it.category} · {AUDIT_MODULE_TEXT[it.module??'']??'—'} · 来源 IP　{it.ip??'—'}</div>
          {#if it.detail}<p>{it.detail}</p>{/if}
        </td></tr>
      {/if}
    {:else}
      <tr><td colspan="6" class="dim">{loading?'加载中…':'没有符合条件的记录'}</td></tr>
    {/each}
  </tbody>
</table>

{#if nextBefore!==null}
  <button class="control mt-4" disabled={loading} onclick={()=>load(true)}>加载更早的记录</button>
{/if}
<p class="dim retention">记录保留 180 天，最多 5 万条，其中登录失败最多 1 万条。单次可导出 1 万条，导出操作会记入审计。</p>

<style>
  .toolbar,.exports { display:flex; align-items:center; justify-content:flex-start; gap:var(--s2); }
  .exports { margin-left:auto; }
  select { max-width:160px; }
  .extra { display:grid; gap:var(--s3); grid-template-columns:repeat(auto-fit,minmax(min(100%,200px),1fr)); margin-bottom:var(--s5); }
  .extra label { display:grid; grid-template-columns:minmax(0,1fr); gap:var(--s2); font-size:var(--sm); color:var(--dim); }
  .extra .control { width:100%; max-width:100%; }
  .timestamp,.category,.actor,.end { font-size:var(--sm); color:var(--dim); }
  .operation { width:32%; }
  .operation button { font-weight:550; color:var(--ink); text-align:left; }
  .entry:has([aria-expanded=true]) .end :global(svg) { transform:rotate(180deg); }
  .entry:hover,.detail { background:var(--chrome); }
  .detail p { white-space:pre-wrap; margin-top:var(--s2); }
  .end { width:var(--s12); }
  .retention { margin-top:var(--s5); }
  @media(max-width:760px) {
    .toolbar { display:grid; grid-template-columns:1fr 1fr auto; }
    .search-field { grid-column:1/3; width:100%; }
    .search-field input::placeholder { font-size:var(--sm); }
    select { max-width:100%; padding-left:var(--s2); font-size:var(--sm); }
    .primary { grid-row:1; grid-column:3; }
    .exports { grid-column:1/-1; }
    .entry { grid-template-columns:1fr auto; grid-template-areas:'op status' 'time user'; }
    .timestamp { grid-area:time; }
    .category,.end { display:none; }
    .operation { grid-area:op; width:auto; font-size:var(--md); }
    .actor { grid-area:user; text-align:right; max-width:8em; }
    .outcome { grid-area:status; text-align:right; }
    .detail { padding-inline:var(--s3); }
  }
</style>
