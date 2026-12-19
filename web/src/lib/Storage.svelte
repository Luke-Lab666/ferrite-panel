<script lang="ts">
  import { onMount } from 'svelte'
  import { Activity, ChevronRight, HardDrive, Info, Layers, RefreshCw, ShieldCheck, Thermometer, TriangleAlert } from '@lucide/svelte'
  import { getDisks, health, readSmart, usage, type Disk, type Inventory, type Smart } from './storage'
  import { formatBytes } from './format'
  import { fmtTime } from './logs'

  let data = $state.raw<Inventory>()
  let selected = $state('')
  let reports = $state<Record<string, Smart>>({})
  let loading = $state(false)
  let reading = $state('')
  let error = $state('')
  let smartError = $state('')
  const disks = $derived(data?.disks ?? [])
  const disk = $derived(disks.find(d => d.name === selected))
  const report = $derived(reports[selected])
  const attention = $derived(Object.values(reports).filter(s => s.health === 'failed' || s.health === 'warning').length)
  const role = (d: Disk) => d.system ? '系统使用' : d.volumes.some(v => v.usage !== 'unmounted') ? '已挂载' : '未见挂载'
  const bus = (d: Disk) => d.transport === 'nvme' ? 'NVMe' : d.transport?.toUpperCase() ?? '接口未知'
  const medium = (d: Disk) => ['virtio', 'xen'].includes(d.transport ?? '') ? '虚拟磁盘' :
    d.rotational === null ? '介质未知' : d.rotational ? '旋转介质' : '非旋转介质'
  const message = (err: unknown) => err instanceof Error ? err.message : String(err)

  function fields(r: Smart) {
    const items: [string, number | null, string][] = [
      ['温度', r.celsius, ' °C'], ['通电时间', r.hours, ' 小时'], ['通电次数', r.cycles, ' 次'],
      ['已用耐久度', r.wear, '%'], ['可用备用空间', r.spare, '%'], ['介质错误', r.media_errors, ' 次'],
      ['关键警告值', r.critical_warning, ''], ['重映射扇区', r.reallocated, ''], ['待处理扇区', r.pending, ''],
      ['离线不可校正', r.uncorrectable, ''],
    ]
    return items.flatMap(([name, n, unit]) => n === null ? [] : [{ name, value: n.toLocaleString('zh-CN') + unit }])
  }

  async function refresh() {
    if (loading || reading) return
    loading = true
    error = smartError = ''
    reports = {}
    try {
      const list = await getDisks()
      data = list
      if (!list.disks.some(d => d.name === selected)) selected = list.disks[0]?.name ?? ''
    } catch (e) {
      data = undefined
      error = message(e)
    } finally {
      loading = false
    }
  }
  function choose(name: string) {
    selected = name
    smartError = ''
  }
  async function check(d: Disk) {
    if (!d.target || !data?.smartctl || reading || loading) return
    reading = d.name
    smartError = ''
    delete reports[d.name]
    try {
      reports[d.name] = await readSmart(d.target)
    } catch (e) {
      smartError = message(e)
    } finally {
      reading = ''
    }
  }
  onMount(() => { void refresh() })
</script>

<main class="storage">
  <div class="page-heading">
    <h1>存储</h1>
    <div class="titlebar">
      <button class="icon-action" aria-label="刷新磁盘" title="刷新磁盘" onclick={refresh} disabled={loading || !!reading}><RefreshCw size={17}/></button>
      <a class="control" href="#nas"><Layers size={15}/>数据卷与共享</a>
    </div>
  </div>
  {#if error}
    <p class="surface padded bad" role="alert">{error}</p>
  {:else if loading || !data}
    <p class="surface padded dim" role="status">正在读取磁盘和分区…</p>
  {:else if !disks.length}
    <section class="surface padded"><h2>未发现可显示的磁盘</h2><p class="dim">请检查设备连接后刷新清单。</p></section>
  {:else if disk}
    {#if !data.root_known}
      <p role="status" class="hint"><TriangleAlert size={17}/>未能定位根文件系统所在磁盘。未挂载的设备也可能包含系统或用户数据。</p>
    {/if}
    {#if !data.smartctl}
      <p role="status" class="hint"><Info size={17}/>未检测到 smartctl，暂时无法读取磁盘健康信息。</p>
    {:else if attention}
      <p role="status" class="hint"><TriangleAlert size={17}/>{attention} 块磁盘的 SMART 状态需要关注。</p>
    {/if}
    <section aria-label="磁盘列表">
      <div class="titlebar">
        <h2>磁盘列表</h2>
        <span class="dim">{disks.length} 块磁盘 · 共 {formatBytes(disks.reduce((sum,d)=>sum+d.size,0))}（含系统盘）</span>
      </div>
      <table class="data-table">
        <thead><tr><th>设备</th><th>接口</th><th>介质</th><th>用途</th><th class="numeric">容量</th><th aria-label="详情"></th></tr></thead>
        <tbody>
          {#each disks as d (d.name)}
            <tr class="clickable-row" class:selected={selected===d.name}>
              <td class="name"><button class="identity row-action" aria-label={d.name+' 磁盘详情'} aria-pressed={selected===d.name}
                disabled={!!reading} onclick={()=>choose(d.name)}>
                <HardDrive size={19}/><span>/dev/{d.name}</span>
              </button></td>
              <td class="bus">{bus(d)}</td>
              <td class="type">{medium(d)}</td>
              <td class="usage">
                <span class="state-label" class:good={d.system || d.volumes.some(v=>v.usage!=='unmounted')}>{role(d)}</span>
                {#if reports[d.name]}<span class={reports[d.name].health}>{health[reports[d.name].health][0]}</span>{/if}
              </td>
              <td class="numeric">{formatBytes(d.size)}</td>
              <td class="end"><ChevronRight size={16}/></td>
            </tr>
          {/each}
        </tbody>
      </table>
      <p class="dim stamp">{data.simulated?'模拟环境 · ':''}只读清单 · {fmtTime(data.at*1000)}</p>
    </section>
    <div class="detail">
      <section aria-label="磁盘信息">
        <div class="titlebar">
          <h2>{disk.model || disk.name}</h2>
          <div class="tags">
            <span class:system={disk.system}>{role(disk)}</span>
            {#if disk.read_only}<span>只读设备</span>{/if}
            {#if disk.removable}<span>可移动</span>{/if}
          </div>
        </div>
        <p class="dim info">/dev/{disk.name} · {bus(disk)} · {medium(disk)} · {formatBytes(disk.size)}</p>
        <div class="volumes">
          <h3>分区和文件系统</h3>
          {#each disk.volumes as vol}
            <div class="volume">
              <div class="titlebar">
                <strong>{vol.depth > 1 ? '↳ ' : ''}{vol.name}</strong>
                <span>{formatBytes(vol.size)}</span>
              </div>
              <p class="dim">{usage[vol.usage]} · {vol.filesystem ?? '文件系统未识别'}{vol.read_only ? ' · 只读' : ''}{vol.depth > 1 ? ' · ' + vol.kind : ''}</p>
              {#if vol.space}
                {@const pct = vol.space.used * 100 / vol.space.total}
                <div class="meter" role="meter" aria-label={vol.name + ' 文件系统使用率'} aria-valuenow={Math.round(pct)} aria-valuemin="0" aria-valuemax="100">
                  <div class:high={pct >= 90} style:width={pct + '%'}></div>
                </div>
                <div class="meta dim"><span>已用 {formatBytes(vol.space.used)} · {pct.toFixed(1)}%</span>
                  <span>可用 {formatBytes(vol.space.available)}</span></div>
              {/if}
            </div>
          {:else}
            <p class="dim">未见分区或已识别的文件系统。磁盘仍可能含有数据。</p>
          {/each}
        </div>
      </section>
      <section class="smart" aria-label="SMART 健康">
        <div class="titlebar">
          <h2>SMART 健康</h2>
          {#if disk.target && data.smartctl}
            <button class="control" disabled={!!reading} onclick={() => disk && check(disk)}>
              <Activity size={15}/>{reading ? '正在读取…' : report ? '重新读取' : '读取 SMART'}
            </button>
          {/if}
        </div>
        {#if !disk.target}
          <p class="dim">{disk.transport === 'usb' ? 'USB 转接盘仅显示清单，避免探测转接协议唤醒磁盘。' : '仅支持可核实设备身份的直连 SATA 和 NVMe 磁盘。'}</p>
        {:else if data.smartctl}
          <p class="dim">只在点击时读取，30 秒内复用结果。{disk.transport === 'nvme' ? '读取可能唤醒控制器。' : '待机或无法确定电源状态时跳过。'}</p>
          {#if smartError}
            <p class="bad" role="alert">{smartError}</p>
          {:else if report}
            <div class="result" role="status">
              <div class="titlebar">
                <strong class={report.health}>
                  {#if report.health === 'passed'}<ShieldCheck size={17}/>
                  {:else if report.health === 'failed' || report.health === 'warning'}<TriangleAlert size={17}/>
                  {:else}<Activity size={17}/>{/if}
                  {health[report.health][0]}
                </strong>
                <span class="dim">{fmtTime(report.at * 1000)}</span>
              </div>
              <p>{health[report.health][1]}</p>
            </div>
            {@const values = fields(report)}
            {#if values.length}
              <dl>
                {#each values as item}
                  <div><dt class="dim">{#if item.name === '温度'}<Thermometer size={14}/>{/if}{item.name}</dt><dd>{item.value}</dd></div>
                {/each}
              </dl>
            {/if}
          {/if}
        {:else}
          <p class="dim">需要 smartmontools 才能读取健康信息。</p>
        {/if}
      </section>
    </div>
  {/if}
</main>

<style>
  .storage { font-size:var(--text); color:var(--body); }
  .titlebar h2 { min-width:0; overflow-wrap:anywhere; }
  h3 { font-size:var(--md); font-weight:600; }
  button:disabled { opacity:.55; }
  .meta,.tags,.hint,.result strong,dt { display:flex; align-items:center; gap:var(--s2); }
  .meta,.tags { flex-wrap:wrap; }
  .meta { justify-content:space-between; }
  .tags,.end { color:var(--dim); }
  .tags { font-size:var(--sm); }
  .system { color:var(--green); }
  .hint { background:var(--color-amber-950); color:var(--honey); padding:var(--s3) var(--s4); border-left:2px solid currentColor; margin-bottom:var(--s6); font-size:var(--sm); }
  table { margin-top:var(--s4); }
  .end { width:var(--s12); }
  .usage>span+span { display:block; font-size:var(--xs); }
  .stamp { margin:var(--s3) 0 var(--s8); }
  .detail { display:grid; gap:var(--s8); grid-template-columns:minmax(0,1fr); }
  .info { margin-top:var(--s1); }
  .volumes { margin-top:var(--s6); }
  .volume { border-bottom:1px solid var(--rule); padding:var(--s4) 0; }
  .volume .titlebar { min-height:var(--s6); }
  .meter { height:5px; background:var(--track); border-radius:var(--s1); overflow:hidden; margin:var(--s3) 0 var(--s2); }
  .meter div { height:100%; background:var(--graphite); }
  .meter .high { background:var(--hot); }
  .smart { display:grid; gap:var(--s3); }
  .passed { color:var(--green); }
  .warning { color:var(--honey); }
  .bad,.failed { color:var(--danger); }
  .result p { font-size:var(--sm); margin-top:var(--s1); }
  dl { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:var(--s4); }
  dd { font-size:var(--lg); font-weight:600; }
  @media(max-width:760px) {
    table { margin-top:var(--s2); }
    tr { grid-template-columns:auto 1fr auto; grid-template-areas:"name name role" "type bus size"; }
    .name { grid-area:name; }
    .type { grid-area:type; padding-left:var(--s7); }
    .bus { grid-area:bus; }
    .type,.bus { font-size:var(--xs); color:var(--dim); }
    .usage { grid-area:role; text-align:right; }
    .numeric { grid-area:size; }
    .end { display:none; }
    dl { grid-template-columns:repeat(2,minmax(0,1fr)); }
    .hint { align-items:baseline; }
  }
</style>
