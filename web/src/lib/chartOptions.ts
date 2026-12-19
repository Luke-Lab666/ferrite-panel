import type { EChartsCoreOption } from './echarts'
import { formatBitrate, formatClock } from './format'
import type { Sample } from './live.svelte'

export type Point = [number, number | null]
type TooltipRow = { axisValue: number; seriesName: string; value: Point }

export function trafficSeries(samples: Sample[], iface: string, seconds: number) {
  const rx: Point[] = [], tx: Point[] = []
  const last = samples.at(-1)?.ts ?? Date.now()
  const first = last - (seconds - 1) * 1000
  let peak = 0
  for (const s of samples) {
    if (s.ts < first) continue
    const port = s.ifaces.find(i => i.name === iface)
    const down = port ? port.rx_bytes_per_sec * 8 : null
    const up = port ? port.tx_bytes_per_sec * 8 : null
    rx.push([s.ts, down])
    tx.push([s.ts, up])
    peak = Math.max(peak, down ?? 0, up ?? 0)
  }

  const [unit, factor] = peak >= 1e9 ? ['Gbps',1e9] : peak >= 1e6 ? ['Mbps',1e6] : peak >= 1e3 ? ['Kbps',1e3] : ['bps',1]
  return { rx, tx, first, last, unit, factor, peak }
}

export function chartPalette() {
  const style = getComputedStyle(document.documentElement)
  const read = (name:string) => style.getPropertyValue('--'+name).trim()
  return { text:read('dim'), grid:read('line'), background:read('sheet'), down:read('down'), up:read('up') }
}

export function trafficOption(samples: Sample[], iface: string, seconds: number, palette: ReturnType<typeof chartPalette>, mobile: boolean): EChartsCoreOption {
  const { text, grid, background, down, up } = palette
  const { rx, tx, first, last, unit, factor } = trafficSeries(samples, iface, seconds)
  const line = (name: string, data: Point[], color: string) => ({
    name, type:'line', data, showSymbol:false, smooth:0.18, silent:true,
    lineStyle:{ width:2, color }, itemStyle:{ color },
    areaStyle:{ color, opacity:0.075 },
  })
  return {
    animation:false,
    grid:{ left:4, right:mobile?16:26, top:28, bottom:6, containLabel:true },
    tooltip:{
      trigger:'axis', confine:true, transitionDuration:0, renderMode:'richText',
      backgroundColor:background,borderColor:grid,textStyle:{color:text,fontSize:12},
      formatter:(params: TooltipRow[]) => [
        formatClock(params[0].axisValue),
        ...params.map(p => p.seriesName + '  ' + (p.value[1] == null ? '—' : formatBitrate(p.value[1]/8))),
      ].join('\n'),
    },
    xAxis:{
      type:'time',min:first,max:last,splitNumber:mobile?3:5,
      axisLabel:{ color:text, fontSize:11, hideOverlap:true, formatter:formatClock },
      axisLine:{ lineStyle:{ color:grid } },splitLine:{show:false},axisTick:{show:false},
    },
    yAxis:{
      type:'value',min:0,splitNumber:4,name:unit,nameTextStyle:{color:text,fontSize:11,align:'left'},
      axisLabel:{ color:text,fontSize:11,formatter:(v:number) => String(+(v/factor).toFixed(2)) },
      splitLine:{ lineStyle:{ color:grid,type:'dashed' } },
    },
    series:[line('下载',rx,down),line('上传',tx,up)],
  }
}
