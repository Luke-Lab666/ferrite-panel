<script lang="ts">
  import { formatBytes } from './format'
  import type { History, Pair } from './traffic'
  let { history, today }: { history: History; today: string } = $props()
  let monthly = $state(false)
  let focus = $state('')
  const dates = $derived.by(() => {
    const base = new Date(today+'T00:00:00Z')
    const count = monthly ? 12 : 31
    return Array.from({length:count}, (_,i) => {
      const d = new Date(base)
      if (monthly) d.setUTCMonth(d.getUTCMonth()+i-count+1,1)
      else d.setUTCDate(d.getUTCDate()+i-count+1)
      return d.toISOString().slice(0,monthly?7:10)
    })
  })
  const data = $derived(monthly ? history.months : history.days)
  const max = $derived(Math.max(1,...dates.map(k => data[k] ? data[k].up+data[k].down : 0)))
  const picked = $derived(dates.includes(focus) ? focus : dates[dates.length-1])
  const text = (p?:Pair) => p ? '↓ '+formatBytes(p.down)+'　↑ '+formatBytes(p.up) : '暂无用量记录'
</script>
<div class="titlebar">
  <h2>流量趋势</h2>
  <div class="segments">
    <button aria-pressed={!monthly} onclick={()=>monthly=false}>近 31 天</button>
    <button aria-pressed={monthly} onclick={()=>monthly=true}>近 12 个月</button>
  </div>
</div>
<div class="legend"><span>{picked}</span><span>{text(data[picked])}</span></div>
<div class="bars">
  {#each dates as date}
    {@const entry=data[date]}
    <button aria-label={date+' '+text(entry)} title={date+' '+text(entry)}
      aria-pressed={picked===date} onclick={()=>focus=date} onfocus={()=>focus=date} onmouseenter={()=>focus=date}>
      {#if entry}
        {#if entry.up}<span class="upload" style:height={100*entry.up/max+'%'}></span>{/if}
        {#if entry.down}<span class="download" style:height={100*entry.down/max+'%'}></span>{/if}
      {/if}
    </button>
  {/each}
</div>
<div class="labels dim"><span>{dates[0]}</span><span>{dates[Math.floor(dates.length/2)]}</span><span>{dates[dates.length-1]}</span></div>
<div class="legend dim"><span><i></i>下载</span><span><i class="upload"></i>上传</span><span>北京时间</span></div>
<details>
  <summary class="dim">查看{monthly?'月':'日'}报表明细</summary>
  {#each [...dates].reverse() as date}
    <div class="labels"><span>{date}</span><span>{text(data[date])}</span></div>
  {/each}
</details>
<style>
  .legend,.labels {display:flex;align-items:center;gap:var(--s2);flex-wrap:wrap}
  .legend {gap:14px;margin-top:var(--s3);font-size:var(--sm)}
  .labels {justify-content:space-between;margin-top:9px;font-size:var(--xs)}
  .bars {display:flex;height:135px;gap:clamp(1px,.4vw,7px);margin-top:18px;border-bottom:1px solid var(--line);background:repeating-linear-gradient(0deg,transparent 0,transparent calc(25% - 1px),var(--rule) calc(25% - 1px),var(--rule) 25%)}
  .bars button {flex:1;display:flex;flex-direction:column;justify-content:end;align-items:center}
  .bars button[aria-pressed=true] {background:var(--warm)}
  .bars span {width:100%;max-width:48px;min-height:1px}
  .download,i {background:var(--down)}
  .upload {background:var(--up)}
  i {display:inline-block;width:9px;height:9px;border-radius:3px;margin-right:6px}
  summary {padding:10px 0}
  details .labels {padding:9px 0;border-top:1px solid var(--rule);margin:0}
</style>
