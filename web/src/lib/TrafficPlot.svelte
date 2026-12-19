<script lang="ts">
  import { formatClock } from './format'
  import { live } from './live.svelte'
  import { trafficSeries, type Point } from './chartOptions'

  let { iface, seconds }: { iface: string; seconds: number } = $props()
  let el: HTMLDivElement
  let visible = $state(false)
  $effect(() => {
    const observer = new IntersectionObserver(([entry]) => visible = entry.isIntersecting)
    observer.observe(el)
    return () => observer.disconnect()
  })
  const model = $derived.by(() => {
    if (!visible) return null
    const { rx,tx,last,first,unit,factor,peak } = trafficSeries(live.samples,iface,seconds)
    const order = 10 ** Math.floor(Math.log10(Math.max(peak,4)/4))
    const step = [1,1.5,2,2.5,3,4,5,6,8,10].find(n=>4*n*order>=peak) ?? 10
    const max = step * order * 4
    // 缺失网卡的时间段留空，不补零、不延长曲线。
    function path(points: Point[]) {
      let stroke = '', area = '', end: number | undefined
      function finish() {
        if (end !== undefined) area += `L${end},200Z`
        end = undefined
      }
      for (const [ts,v] of points) {
        if (v === null) { finish(); continue }
        const x = Math.round(1000*(ts-first)/(last-first))
        const y = Math.round(200*(1-v/max))
        stroke += (end===undefined?'M':'L') + x + ',' + y
        if (end === undefined) area += `M${x},200`
        area += `L${x},${y}`
        end=x
      }
      finish()
      const latest = points.at(-1)?.[1]
      return { stroke,area, end:latest == null ? null : 100*latest/max }
    }
    return {
      lines:[path(rx),path(tx)],unit,
      labels:[4,3,2,1,0].map(n => Number((max*n/4/factor).toFixed(3))),
      times:[0,1,2,3,4].map(n=>formatClock(first+(last-first)*n/4)),
    }
  })
</script>

<div class="plot" bind:this={el} role="img" aria-label={iface+' 最近 '+seconds+' 秒的下载和上传速率'}>
  {#if model}
    <span class="unit">{model.unit}</span>
    <div class="scale">{#each model.labels as n}<span>{n}</span>{/each}</div>
    <div class="lines">
      {#each model.labels as _,i}<i style:top={i*25+'%'}></i>{/each}
      <svg width="100%" height="100%" viewBox="0 0 1000 200" preserveAspectRatio="none" aria-hidden="true">
        {#each model.lines as curve,i}
          <path d={curve.area} fill={i===0?'var(--down)':'var(--up)'} fill-opacity=".075"/>
          <path d={curve.stroke} fill="none" stroke={i===0?'var(--down)':'var(--up)'} stroke-width="2" vector-effect="non-scaling-stroke" stroke-linejoin="round" stroke-linecap="round"/>
        {/each}
      </svg>
      {#each model.lines as line,i}
        {#if line.end !== null}
          <span class="end" style:bottom={line.end+'%'} style:background={i===0?'var(--down)':'var(--up)'}></span>
        {/if}
      {/each}
    </div>
    <div class="ticks">{#each model.times as time}<span>{time}</span>{/each}</div>
  {/if}
</div>

<style>
  .plot { flex:1; display:grid; min-height:clamp(188px,17vw,255px); grid-template-columns:auto 1fr; grid-template-rows:20px 1fr 18px; gap:9px 10px; font-size:var(--xs); font-weight:460; color:var(--dim); line-height:1.1; }
  .unit { grid-column:1/-1; }
  .scale,.ticks { display:flex; justify-content:space-between; }
  .scale { flex-direction:column; text-align:right; margin:-6px 0; }
  .lines { position:relative; margin-right:3px; }
  .lines i { position:absolute; left:0; right:0; border-top:1px dashed var(--line); }
  svg { position:absolute; inset:0; width:calc(100% - 4px); overflow:visible; }
  .end { position:absolute; right:0; transform:translateY(50%); border-radius:50%; width:8px; height:8px; box-shadow:0 0 0 2px var(--sheet); }
  .ticks { grid-column:2; padding-top:4px; }
  @media(max-width:1050px){.ticks span:nth-child(even) { display:none; }}
</style>
