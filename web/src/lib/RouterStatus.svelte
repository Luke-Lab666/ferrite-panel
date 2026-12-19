<script lang="ts">
  import { onMount } from 'svelte'
  import { ArrowUpRight, ChevronRight, RefreshCw } from '@lucide/svelte'
  import { groups, inspect, type Results } from './router'

  let results=$state<Results>({})
  let busy=$state(false)
  let checked=$state('')
  let mounted=false
  const issues=$derived(Object.values(results).filter(s=>s.tone==='warn').length)
  async function refresh() {
    if (busy) return
    busy=true
    results={}
    try {
      await inspect(()=>mounted,(name,status)=>results[name]=status)
      checked=new Date().toLocaleTimeString('zh-CN',{hour12:false})
    } finally { busy=false }
  }
  onMount(()=>{
    mounted=true
    void refresh()
    return ()=>{mounted=false}
  })
</script>

<main class="router">
  <div class="page-heading">
    <h1>路由状态</h1>
    <a class="more-link" href="#network">网络设置 <ChevronRight size={15}/></a>
  </div>
  <div class="titlebar">
    <p role="status" class:attention={issues>0}>{busy?'正在核对…':checked+' 更新 · '+(issues?issues+' 项需核对':'未发现需要处理的差异')}</p>
    <button class="control" disabled={busy} onclick={refresh}><RefreshCw size={16}/>刷新状态</button>
  </div>
  <p class="dim hint">仅核对本机记录、配置和运行状态。不会修改设置、探测外网或发送通知。点选各项可查看详情。</p>
  {#each groups as group}
    <section class="form-section">
      <h2>{group.title}</h2>
      <div>
        {#each group.items as item}
          {@const s=results[item.name]}
          <div class="item">
            <a class="row" href={'#'+item.key}>
              <strong>{item.name}</strong>
              <span class="dim">{s?.detail??'等待读取'}</span>
              <span class="state-label" class:good={s?.tone==='good'} class:attention={s?.tone==='warn'}>{s?.label??'…'}</span>
              <ChevronRight size={16}/>
            </a>
            {#if s?.external}
              <a class="more-link" href={s.external} target="_blank" rel="noopener noreferrer">打开 AdGuard Home <ArrowUpRight size={15}/></a>
            {/if}
          </div>
        {/each}
      </div>
    </section>
  {/each}
</main>

<style>
  .router { max-width:var(--form); }
  .hint { margin:var(--s3) 0 var(--s6); }
  h2 { font-size:var(--lg); font-weight:600; }
  .item+.item { border-top:1px solid var(--rule); }
  .row { display:grid; grid-template-columns:minmax(7em,1fr) minmax(0,3fr) auto auto; align-items:center; gap:var(--s3); padding:var(--s4) 0; }
  .item:first-child .row { padding-top:0; }
  .item:last-child .row { padding-bottom:0; }
  .row:hover strong,.more-link { color:var(--hot); }
  .row :global(svg) { color:var(--dim); }
  .item .more-link { min-height:var(--s10); }
  .state-label { justify-self:end; }
  @media(max-width:960px) {
    .row { grid-template-columns:1fr auto auto; gap:var(--s2); }
    .row .dim { grid-row:2; grid-column:1/-1; }
  }
  @media(max-width:480px) {
    .titlebar { align-items:flex-start; }
    .titlebar p { flex:1; }
  }
</style>
