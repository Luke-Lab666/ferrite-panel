<script lang="ts">
  import { onMount } from 'svelte'
  import { Activity, ArrowLeft, Bell, Clock3, Download, EthernetPort, Radio, RefreshCw, Timer, X } from '@lucide/svelte'
  import { formatBytes, formatUptime } from './format'
  import { getLeases, type DhcpLease } from './lan'
  import { read, download, schedule, wake, repeats, outcomes, type Schedule, type Status } from './maintenance'

  type Action = 'wake' | 'schedule' | 'cancel'
  const names = { wake:'确认网络唤醒', schedule:'确认定时重启', cancel:'确认取消任务' }
  const clock = (s: number) => new Date(s * 1000).toLocaleString('zh-CN', { hour12:false, timeZoneName:'short' })
  const number = (n?: number | null, unit = '') => n == null ? '—' : n.toFixed(0) + unit
  const describe = (e: unknown) => e instanceof Error ? e.message : '读取失败，请刷新后核对。'
  const portState: Record<string,string> = {
    up:'已连接', down:'断开', dormant:'休眠', lowerlayerdown:'下层断开', notpresent:'未就绪', testing:'测试中', unknown:'未知',
  }
  let status = $state.raw<Status>()
  let leases = $state.raw<DhcpLease[]>([])
  let message = $state('')
  let error = $state('')
  let leaseError = $state('')
  let loading = $state(false)
  let busy = $state(false)
  let when = $state('')
  let repeat = $state<Schedule['repeat']>('once')
  let target = $state('')
  let confirmTarget = $state('')
  let operation = $state<Action>('wake')
  let confirmPlan = $state<Schedule | null>(null)
  let revision = 0
  let password = $state('')
  let acknowledged = $state(false)
  let modalError = $state('')
  let dialog: HTMLDialogElement
  let feedback: HTMLDivElement
  const hw = $derived(status?.hardware)
  const plan = $derived(status?.reboot)
  const next = $derived(plan?.state.next)
  const last = $derived(plan?.state.last)
  const simulated = $derived(plan?.simulated)
  const possible = $derived(status?.secure && !!plan && !busy && !loading && !error)
  const blockSchedule = $derived(status?.remote || (!simulated && hw?.synchronized !== true))
  const targetMac = $derived(target.trim().toLowerCase().replaceAll('-', ':'))
  const date = $derived(Math.floor(Date.parse(when) / 1000))
  const invalidDate = $derived(!hw || !Number.isFinite(date) || date < hw.server_now + 300 || date > hw.server_now + 30 * 86400)
  const stats = $derived([
    ['CPU 使用率', number(hw?.sample?.cpu,'%'), hw?.frequency_mhz ? hw.frequency_mhz+' MHz' : hw?.host.cpu_cores+' 核'],
    ['内存使用率', number(hw?.sample?.memory,'%'), hw ? '共 '+formatBytes(hw.host.mem_total) : '—'],
    ['CPU 温度', number(hw?.sample?.temperature,' °C'), '告警阈值 80 °C'],
    ['系统盘可用', hw?.storage ? formatBytes(hw.storage.available) : '—', hw?.storage ? '共 '+formatBytes(hw.storage.capacity) : '暂不可用'],
  ])

  async function refresh(includeLeases = false) {
    if (loading) return
    loading = true
    try {
      status = await read()
      error = ''
      if (includeLeases) {
        try {
          const data = await getLeases()
          leases = data.leases.filter(l => l.expires_unix === 0 || l.expires_unix > data.server_now_unix)
          leaseError = ''
        } catch {
          leases = []
          leaseError = '无法读取租约，可填写已生效的静态分配地址。'
        }
      }
    } catch (e) {
      error = describe(e)
    } finally {
      loading = false
    }
  }

  onMount(() => {
    void refresh(true)
    const poll = () => { if (!document.hidden && !busy && !dialog.open) void refresh() }
    const timer = setInterval(poll, 30000)
    document.addEventListener('visibilitychange',poll)
    return () => {
      clearInterval(timer)
      document.removeEventListener('visibilitychange',poll)
    }
  })

  function open(action: Action) {
    if (!possible || !plan || !hw) return
    if (action === 'schedule' && (blockSchedule || invalidDate)) return
    message = modalError = password = ''
    acknowledged = false
    revision = plan.state.revision
    operation = action
    confirmTarget = targetMac
    confirmPlan = action === 'schedule' ? { at: date, repeat } : null
    dialog.showModal()
  }
  async function submit(e: SubmitEvent) {
    e.preventDefault()
    if (!acknowledged || !password || busy || !possible || !dialog.open) return
    busy = true
    modalError = ''
    try {
      if (operation === 'wake') {
        const result = await wake(confirmTarget, password)
        message = result.simulated ? '已模拟唤醒，未发送网络数据。' : '唤醒包已发送，设备是否开机需另行确认。'
      } else {
        const result = await schedule(confirmPlan, revision, password)
        message = result.state.next ? '已安排下次重启，时间为 '+clock(result.state.next.at) : '已取消重启任务。'
        when = ''
      }
      dialog.close()
      await refresh()
      feedback.scrollIntoView({ block:'center' })
    } catch (e) {
      modalError = describe(e)
      acknowledged = false
    } finally {
      password = ''
      busy = false
    }
  }
  async function diagnostics() {
    busy = true
    message = ''
    try {
      await download()
      message = '已生成脱敏诊断摘要，请在下载目录查看。'
    } catch (e) {
      error = describe(e)
    } finally {
      busy = false
    }
  }
</script>

<a class="more-link mt-4" href="#system"><ArrowLeft size={15}/>系统设置</a>
<div class="page-heading">
  <h1>系统运维</h1>
  <div class="actions">
    <button class="control" disabled={busy} onclick={diagnostics}><Download size={16}/>导出诊断摘要</button>
    <button class="icon-action" aria-label="刷新运维状态" disabled={busy || loading} onclick={()=>refresh(true)}><RefreshCw size={17}/></button>
  </div>
</div>
<div bind:this={feedback}>
  {#if error}<p role="alert" class="failure">{error}</p>{/if}
  {#if message}<p role="status" class="success">{message}</p>{/if}
</div>
{#if hw}
  <div class="stats">
    {#each stats as row}
      <section class="surface padded">
        <span class="dim">{row[0]}</span><strong>{row[1]}</strong><span class="dim">{row[2]}</span>
      </section>
    {/each}
  </div>
  <div class="sections">
    <section class="surface padded">
      <div class="titlebar"><h2><Activity size={18}/>主机状态</h2></div>
      <dl>
        <div><dt>处理器</dt><dd>{hw.host.cpu_brand || '—'}</dd></div>
        <div><dt>运行时间</dt><dd>{hw.sample ? formatUptime(hw.sample.uptime) : '—'}</dd></div>
        <div><dt>平均负载</dt><dd>{hw.sample?.load.map(n => n.toFixed(2)).join(' / ') ?? '—'}</dd></div>
      </dl>
    </section>
    <section class="surface padded">
      <div class="titlebar"><h2><Clock3 size={18}/>时间同步</h2></div>
      <dl>
        <div><dt>路由器时区</dt><dd>{hw.timezone ?? '未知'}</dd></div>
        <div><dt>NTP 服务</dt><dd>{hw.ntp == null ? '未知' : hw.ntp ? '已启用' : '未启用'}</dd></div>
        <div><dt>系统时钟</dt><dd class:good={hw.synchronized}>{hw.synchronized == null ? '未知' : hw.synchronized ? '已同步' : '未同步'}</dd></div>
      </dl>
    </section>
    <section class="surface padded wide">
      <div class="titlebar"><h2><EthernetPort size={18}/>网口状态</h2><span class="dim">收 / 发 · 接口累计</span></div>
      {#if hw.ports.length}
        <table class="adaptive">
          <thead><tr><th>接口</th><th>链路</th><th>速率与双工</th><th>MTU</th><th>错误</th><th>丢包</th></tr></thead>
          <tbody>
            {#each hw.ports as p (p.name)}
              <tr>
                <td data-label="接口">{p.name}</td>
                <td data-label="链路" class:good={p.state==='up'}>{portState[p.state] ?? '未知'}</td>
                <td data-label="速率与双工">{number(p.speed_mbps,' Mbps')} {p.duplex==='full'?'全双工':p.duplex==='half'?'半双工':''}</td>
                <td data-label="MTU">{number(p.mtu)}</td>
                <td data-label="错误">{number(p.rx_errors)} / {number(p.tx_errors)}</td>
                <td data-label="丢包">{number(p.rx_dropped)} / {number(p.tx_dropped)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {:else}
        <p class="dim">当前系统未提供 Linux 网口统计。</p>
      {/if}
    </section>
    <section class="surface padded wide alerts">
      <div class="titlebar"><h2><Bell size={18}/>资源告警</h2><a class="more-link" href="#bark">管理 Bark 订阅</a></div>
      <p class="dim">CPU、内存或系统盘占用达到 90%，或 CPU 温度达到 80 °C，持续 1 分钟后记入审计。低于阈值 5 个百分点或 5 °C 并持续 1 分钟后记录恢复。仅通知已订阅的设备。</p>
      <p class="dim">导出的诊断摘要仅包含资源、匿名网口计数、时间同步与服务状态，不含主机名、地址、配置或日志正文。</p>
    </section>
    {#if simulated}<p class="wide notice" role="status">当前为模拟环境，不发送真实唤醒包，也不会重启系统。</p>{/if}
    {#if status && !status.secure}<p class="wide notice">请通过可信 HTTPS 入口执行唤醒和管理重启任务。</p>{/if}
    {#if !plan}<p class="wide notice">无法读取执行服务或任务记录。请核对 agent 状态及版本。</p>{/if}
    <section class="surface padded">
      <div class="titlebar"><h2><Radio size={18}/>网络唤醒</h2></div>
      <p class="dim">仅向 br-lan 发送。目标需支持 Wake on LAN 并开启有线网卡唤醒。租约不能证明设备在线。</p>
      <label>从 DHCP 租约选择
        <select aria-label="选择唤醒设备" value={leases.some(l=>l.mac===target) ? target : ''} onchange={e=>target=e.currentTarget.value}>
          <option value="">手动填写已知设备</option>
          {#each leases as l}<option value={l.mac}>{l.hostname ?? '未命名'} · {l.ip}</option>{/each}
        </select>
      </label>
      {#if leaseError}<p class="dim">{leaseError}</p>{/if}
      <label>设备 MAC 地址
        <input bind:value={target} placeholder="当前租约或已生效的静态分配" maxlength="17" autocomplete="off" spellcheck="false"/>
      </label>
      <button class="control primary" disabled={!possible || !/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(targetMac)} onclick={()=>open('wake')}>唤醒设备</button>
    </section>
    <section class="surface padded">
      <div class="titlebar"><h2><Timer size={18}/>定时重启</h2>
        {#if next}<button class="control" disabled={!possible} onclick={()=>open('cancel')}>取消任务</button>{/if}
      </div>
      {#if plan}
        <p class:good={!!next}>{next ? '下次重启 · '+clock(next.at)+' · '+repeats[next.repeat] : '尚未安排重启'}</p>
        {#if last}<p class="dim">上次处理 · {outcomes[last.outcome]} · {clock(last.at)}</p>{/if}
        {#if status?.remote}
          <p class="notice">经 Tailscale 访问时只能查看或取消重启任务。</p>
        {:else if blockSchedule}<p class="notice">请先确认路由器时钟同步。</p>{/if}
        <label>首次执行时间（浏览器当地时间）
          <input type="datetime-local" aria-label="首次执行时间" bind:value={when} disabled={blockSchedule}/>
        </label>
        <label>重复周期
          <select bind:value={repeat} disabled={blockSchedule}>
            {#each Object.entries(repeats) as [key,label]}<option value={key}>{label}</option>{/each}
          </select>
        </label>
        <p class:notice={when && invalidDate} class:dim={!when || !invalidDate}>首次安排在 5 分钟至 30 天后。错过不补跑，有待确认变更时跳过。重复任务按固定间隔计算，不随夏令时调整。</p>
        <button class="control primary" disabled={!possible || blockSchedule || invalidDate} onclick={()=>open('schedule')}>{next?'替换任务':'安排重启'}</button>
      {/if}
    </section>
  </div>
{:else if !error}<p class="dim">正在读取运维状态…</p>{/if}

<dialog class="surface padded" bind:this={dialog} aria-labelledby="ops-title" oncancel={e=>{if(busy)e.preventDefault()}}
  onclose={()=>{password='';acknowledged=false;void refresh()}}>
  <div class="titlebar"><h2 id="ops-title">{names[operation]}</h2><button class="icon-action" aria-label="关闭" disabled={busy} onclick={()=>dialog.close()}><X size={18}/></button></div>
  <form onsubmit={submit}>
    {#if operation==='wake'}
      <p>目标设备 <b>{confirmTarget}</b></p>
      <p class="dim">将发送一次唤醒请求，不能撤回。每 5 秒最多一次。</p>
    {:else if confirmPlan}
      <p>首次执行 <b>{clock(confirmPlan.at)}</b> · {repeats[confirmPlan.repeat]}</p>
      <p class="notice">任务执行时整机重启，网络和管理连接都会中断。{next?'现有任务将被替换。':''}若计划有误，请在到期前取消。</p>
    {:else}
      <p>取消下一次及后续重复重启，当前网络不受影响。</p>
    {/if}
    {#if simulated}<p class="dim">模拟环境，仅记录操作。</p>{/if}
    <label>当前管理员密码<input type="password" autocomplete="current-password" bind:value={password} disabled={busy} required/></label>
    <label class="ack"><input type="checkbox" bind:checked={acknowledged} disabled={busy}/>我已核对目标和操作影响</label>
    {#if modalError}<p role="alert" class="failure">{modalError}</p>{/if}
    <div class="actions">
      <button type="button" class="control" disabled={busy} onclick={()=>dialog.close()}>返回</button>
      <button class="control primary" disabled={busy || !acknowledged || !password || !possible}>确认提交</button>
    </div>
  </form>
</dialog>

<style>
  .stats,.sections { display:grid; gap:var(--gap); grid-template-columns:repeat(4,minmax(0,1fr)); }
  .stats strong { display:block; font-size:clamp(21px,2.2vw,34px); line-height:1.25; margin:6px 0; letter-spacing:-.035em; }
  .sections { grid-template-columns:repeat(2,minmax(0,1fr)); margin-top:var(--gap); }
  h2,.actions,.ack { display:flex; align-items:center; gap:var(--s2); }
  h2 :global(svg) { color:var(--hot); }
  section p,form p { margin-top:var(--s3); line-height:1.7; }
  .wide { grid-column:1/-1; }
  dl div { display:flex; align-items:baseline; justify-content:space-between; gap:14px; margin-top:13px; }
  dt { flex:none; color:var(--dim); }
  dd { text-align:right; }
  table { width:100%; margin-top:14px; }
  th,td { text-align:left; padding:12px 8px; font-size:var(--text); border-top:1px solid var(--rule); }
  th { font-weight:500; color:var(--dim); }
  button:disabled { opacity:.5; }
  section .primary { margin-top:15px; }
  label { display:block; margin-top:14px; font-size:var(--text); color:var(--body); min-width:0; }
  input:not([type=checkbox]), select { display:block; width:100%; min-height:44px; border:1px solid var(--line); border-radius:var(--radius); padding:8px 10px; background:var(--canvas); margin-top:6px; }
  .actions { justify-content:flex-end; flex-wrap:wrap; }
  .ack input { width:17px; height:17px; flex:none; }
  dialog { margin:auto; width:min(460px,calc(100% - 28px)); max-height:90dvh; overflow-y:auto; color:var(--ink); }
  dialog::backdrop {background:var(--scrim)}
  form .actions { margin-top:18px; }
  .notice,.success,.failure { padding:12px 14px; border-radius:var(--radius); font-size:var(--text); line-height:1.6; }
  .notice { color:var(--honey); background:var(--color-amber-950); }
  .success,.failure { margin-block:12px; }
  .success { color:var(--green); background:var(--mint); }
  .failure { color:var(--danger); background:var(--color-red-950); }
  @media(max-width:960px) {
    .stats { grid-template-columns:repeat(2,minmax(0,1fr)); }
    .sections { grid-template-columns:minmax(0,1fr); }
  }
</style>
