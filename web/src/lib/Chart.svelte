<script lang="ts">
  import { onMount } from 'svelte'
  import type { EChartsType } from './echarts'
  import { chartPalette, trafficOption } from './chartOptions'
  import { live } from './live.svelte'
  import { theme } from './theme.svelte'

  let { iface, seconds }: { iface: string; seconds: number } = $props()
  let el: HTMLDivElement
  const palette = $derived.by(() => { void theme.dark; return chartPalette() })
  let chart = $state.raw<EChartsType>()
  let inView = $state(false)
  let compact = $state(false)
  let failed = $state(false)

  onMount(() => {
    let disposed = false
    let frame = 0
    let loading = false
    async function load() {
      if (disposed || !inView || loading || chart || failed) return
      loading = true
      try {
        const { init } = await import('./echarts')
        if (!disposed && inView) {
          chart = init(el, undefined, { renderer: 'canvas', devicePixelRatio: Math.min(devicePixelRatio,2) })
        }
      } catch {
        failed = true
      } finally {
        loading = false
      }
    }
    const resize = () => {
      cancelAnimationFrame(frame)
      if (!inView) return
      frame = requestAnimationFrame(() => {
        compact = el.clientWidth < 440
        if (chart) chart.resize()
        else void load()
      })
    }
    const observer = new IntersectionObserver(entries => {
      inView = entries[entries.length - 1].isIntersecting
      resize()
    })
    const size = new ResizeObserver(resize)
    size.observe(el)
    observer.observe(el)
    return () => {
      disposed = true
      cancelAnimationFrame(frame)
      observer.disconnect()
      size.disconnect()
      chart?.dispose()
    }
  })

  $effect(() => {
    if (chart && inView) {
      chart.setOption(trafficOption(live.samples, iface, seconds, palette, compact), { lazyUpdate: true })
    }
  })
</script>

<div class="chart-wrap">
  <div class="plot" bind:this={el} role="img" aria-label={iface+' 最近 '+seconds+' 秒的下载和上传速率'}></div>
  {#if failed}
    <p class="dim" role="alert">图表加载失败，实时速率仍可查看。<button class="more-link" onclick={()=>location.reload()}>重新载入</button></p>
  {:else if !chart}
    <p class="dim">正在准备流量曲线…</p>
  {/if}
</div>

<style>
  .chart-wrap { min-height:clamp(188px,16vw,255px); flex:1; position:relative; }
  .plot { position:absolute; inset:0; }
  p { position:absolute; inset:0; display:grid; place-content:center; text-align:center; }
</style>
