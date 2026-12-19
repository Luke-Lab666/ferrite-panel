<script lang="ts">
  import { BookOpenText, CircleAlert, Eye, LoaderCircle, Play, Plus, RotateCcw, Save, ShieldCheck, Trash2, TriangleAlert } from '@lucide/svelte'
  import CheckList from './CheckList.svelte'
  import DnsListeners from './DnsListeners.svelte'
  import DiffView from './DiffView.svelte'
  import * as dns from './dns'
  import { SOURCE_TEXT, type DnsApplyResult, type DnsConfig, type DnsPreview, type DnsRecord, type DnsStatus, type UpstreamMode } from './dns'
  import { MODULE_TEXT, STAGE_TEXT, type OutcomeKind } from './wan'

  // ───────── 页面状态 ─────────
  let loadError = $state('')
  let status = $state<DnsStatus | null>(null)
  let clockOffset = 0
  let now = $state(Date.now())

  // ───────── 表单 ─────────
  let enabled = $state(false)
  let domain = $state('lan')
  let routerName = $state('ferrite')
  let mode = $state<UpstreamMode>('wan')
  let fallbackText = $state('')
  let serversText = $state('')
  let records = $state<DnsRecord[]>([])
  let savedJson = $state('')
  let revision = $state<string | null>(null)

  const split = (s: string) => s.split(/[\s,，]+/).filter(Boolean)

  function buildConfig(): DnsConfig {
    return {
      enabled,
      domain: domain.trim().toLowerCase(),
      router_name: routerName.trim().toLowerCase(),
      upstream_mode: mode,
      fallback: split(fallbackText),
      servers: split(serversText),
      records: records.map((r) => ({ name: r.name.trim().toLowerCase(), ip: r.ip.trim() })),
    }
  }

  const formJson = $derived(JSON.stringify(buildConfig()))
  const dirty = $derived(formJson !== savedJson)

  function fillForm(cfg: DnsConfig) {
    enabled = cfg.enabled
    domain = cfg.domain
    routerName = cfg.router_name
    mode = cfg.upstream_mode
    fallbackText = cfg.fallback.join(', ')
    serversText = cfg.servers.join(', ')
    records = cfg.records.map((r) => ({ ...r }))
  }

  async function loadConfig() {
    const r = await dns.getConfig()
    revision = r.revision
    if (r.config) {
      fillForm(r.config)
      savedJson = JSON.stringify(buildConfig())
    } else {
      if (!savedJson) fillForm(r.suggested)
      savedJson = ''
    }
  }

  async function refreshStatus() {
    try {
      const s = await dns.getStatus()
      clockOffset = s.server_now_ms - Date.now()
      status = s
    } catch (e) {
      loadError = err(e)
    }
  }

  $effect(() => {
    Promise.all([loadConfig(), refreshStatus()]).catch((e) => (loadError = err(e)))
    const poll = setInterval(refreshStatus, 2000)
    const tick = setInterval(() => (now = Date.now()), 250)
    return () => {
      clearInterval(poll)
      clearInterval(tick)
    }
  })

  const remainingSec = $derived(
    status?.pending ? Math.max(0, Math.ceil((status.pending.deadline_ms - (now + clockOffset)) / 1000)) : 0,
  )

  // ───────── 预览 / 保存 / 应用 ─────────
  let busy = $state<'' | 'preview' | 'save' | 'apply' | 'confirm' | 'rollback'>('')
  let message = $state<{ kind: 'ok' | 'error'; text: string } | null>(null)
  let previewResult = $state<DnsPreview | null>(null)
  let previewFor = $state('')
  let applyResult = $state<DnsApplyResult | null>(null)
  let showApply = $state(false)
  let ack = $state(false)
  let applyPassword = $state('')

  function err(e: unknown) {
    return e instanceof Error ? e.message : String(e)
  }

  async function doPreview(keepMessage = false) {
    busy = 'preview'
    if (!keepMessage) message = null
    try {
      previewResult = await dns.preview(buildConfig())
      previewFor = formJson
    } catch (e) {
      message = { kind: 'error', text: err(e) }
    } finally {
      busy = ''
    }
  }

  async function doSave() {
    busy = 'save'
    message = null
    try {
      const r = await dns.save(buildConfig())
      await loadConfig()
      await refreshStatus()
      const warn = r.issues.filter((i) => i.level === 'warning').map((i) => i.message)
      message = { kind: 'ok', text: '已保存（只保存在面板里，还没有改动系统）' + (warn.length ? `。提醒：${warn.join('；')}` : '') }
      busy = ''
      await doPreview(true)
    } catch (e) {
      message = { kind: 'error', text: err(e) }
    } finally {
      busy = ''
    }
  }

  async function doApply() {
    const password = applyPassword
    applyPassword = ''
    showApply = false
    ack = false
    busy = 'apply'
    message = null
    applyResult = null
    try {
      applyResult = await dns.apply(revision, password)
      await refreshStatus()
    } catch (e) {
      message = { kind: 'error', text: err(e) }
    } finally {
      busy = ''
    }
  }

  async function decide(confirm: boolean) {
    busy = confirm ? 'confirm' : 'rollback'
    try {
      if (!status?.pending) return
      if (confirm) await dns.confirm(status.pending.change_id)
      else await dns.rollbackNow(status.pending.change_id)
      message = { kind: 'ok', text: confirm ? '已确认，新的 DNS 设置正式生效' : '已回滚，恢复到应用前的 DNS 设置' }
      applyResult = null
    } catch (e) {
      message = { kind: 'error', text: err(e) }
    } finally {
      await refreshStatus()
      busy = ''
    }
  }

  const applyBlocker = $derived.by(() => {
    if (!status) return '正在加载状态'
    if (!status.agent_available) return 'agent 未连接，只能保存和预览'
    if (status.pending) return '有一个待确认的变更'
    if (status.other_pending) return `${MODULE_TEXT[status.other_pending]} 有一个待确认的变更，请先到 ${MODULE_TEXT[status.other_pending]} 页面确认或回滚`
    if (status.agent_busy) return 'agent 正在执行另一个操作'
    if (!status.has_saved || dirty) return '请先保存，应用的是已保存的配置'
    if (!status.unapplied_changes) return '已保存的配置就是当前生效的配置'
    return ''
  })

  const badge = $derived.by(() => {
    if (status?.pending) return { text: '待确认', cls: 'bg-sky-900 text-sky-200' }
    if (!savedJson) return { text: '尚未保存', cls: 'bg-slate-800 text-slate-300' }
    if (dirty) return { text: '有未保存的修改', cls: 'bg-amber-900 text-amber-200' }
    if (status?.unapplied_changes) return { text: '已保存，尚未应用', cls: 'bg-amber-900 text-amber-200' }
    if (status?.active) return { text: '已生效', cls: 'bg-emerald-900 text-emerald-200' }
    if (status?.active === false) return { text: 'dnsmasq 解析关闭', cls: 'bg-slate-800 text-slate-300' }
    return null
  })

  const OUTCOME_TEXT: Record<OutcomeKind, string> = {
    confirmed: '已确认生效',
    rolled_back_timeout: '超时未确认，已自动回滚',
    rolled_back_manual: '已手动回滚',
    rolled_back_interrupted: '应用途中断电或 agent 被终止，重启后已自动回滚',
  }

  /** 记录名显示成完整域名（单段名字补上本地域） */
  function fullName(n: string): string {
    const t = n.trim().toLowerCase()
    if (!t) return ''
    return t.includes('.') ? t : `${t}.${domain.trim().toLowerCase()}`
  }

  const input =
    'mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 outline-none placeholder:text-slate-600 focus:border-sky-500'
  const cell = 'w-full rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-sky-500'
</script>

<div class="mx-auto max-w-4xl space-y-6 p-6">
  <div class="flex items-center gap-3">
    <h2 class="flex items-center gap-2 text-xl font-semibold"><BookOpenText size={20} />DNS 与本地域名</h2>
    {#if badge}<span class="rounded-full px-2.5 py-0.5 text-xs {badge.cls}" data-testid="dns-badge">{badge.text}</span>{/if}
  </div>

  {#if loadError}<p class="rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert">{loadError}</p>{/if}

  {#if status && !status.agent_available}
    <div class="flex gap-2 rounded-xl border border-amber-800 bg-amber-950/50 p-4 text-sm text-amber-200" role="status">
      <TriangleAlert size={18} class="shrink-0" />
      <p>无法连接到 agent（负责真正修改系统的 root 进程没有运行）。现在只能<strong>保存和预览</strong>，不能应用。</p>
    </div>
  {/if}

  {#if status?.other_pending}
    <div class="flex gap-2 rounded-xl border border-sky-800 bg-sky-950/40 p-4 text-sm text-sky-200" role="status" data-testid="dns-other-pending">
      <TriangleAlert size={18} class="shrink-0" />
      <p>{MODULE_TEXT[status.other_pending]} 有一个待确认的变更。同一时间只能有一个变更在等确认，请先到 {MODULE_TEXT[status.other_pending]} 页面确认或回滚，再应用 DNS。</p>
    </div>
  {/if}

  <DnsListeners />

  <!-- 当前运行情况 -->
  {#if status?.agent_available}
    <section class="rounded-xl border border-slate-800 bg-slate-900/60 p-5 text-sm" data-testid="dns-runtime">
      <p class="text-slate-300">
        dnsmasq 解析：
        {#if status.active}<span class="text-emerald-400">正在提供服务</span>{#if status.router_ip}（设备使用 <span class="font-mono">{status.router_ip}</span>）{/if}
        {:else}<span class="text-slate-400">未启用</span>{/if}
      </p>
      {#if status.active && status.upstream}
        <p class="mt-1 text-slate-300">
          上游：{SOURCE_TEXT[status.upstream.source] ?? status.upstream.source}
          {#if status.upstream.servers.length}<span class="font-mono text-slate-200">（{status.upstream.servers.join('、')}）</span>{/if}
        </p>
        {#if status.upstream.source === 'none'}
          <p class="mt-1 text-amber-300">建议在下面填写备用 DNS。</p>
        {/if}
        <p class="mt-1 text-xs text-slate-500">WAN 切换或重新拨号后，上游会在几秒内自动更新，不需要重启服务。</p>
      {/if}
      {#if status.active}
        <p class="mt-2 text-xs text-slate-400">想让设备使用路由器的 DNS（能解析本地域名）：到 LAN 页面把「发给设备的 DNS」选成「路由器自己」。</p>
      {/if}
    </section>
  {/if}

  <!-- 待确认：倒计时 + 确认 / 回滚 -->
  {#if status?.pending}
    <section class="rounded-xl border border-sky-700 bg-sky-950/50 p-5" data-testid="dns-pending">
      <p class="text-lg font-semibold text-sky-100">新的 DNS 设置已生效，请确认是否保留</p>
      <p class="mt-1 text-sm text-sky-200">
        请确认：LAN 设备能正常打开网页、本地域名能解析，再点「确认保留」。
        <strong class="tabular-nums">{remainingSec}</strong> 秒内不确认，会自动恢复到应用前的设置。
      </p>
      <div class="mt-4 flex gap-3">
        <button class="flex items-center gap-1.5 rounded-md bg-emerald-600 px-4 py-2 font-medium hover:bg-emerald-500 disabled:opacity-50" disabled={busy !== ''} onclick={() => decide(true)}>
          <ShieldCheck size={16} />确认保留
        </button>
        <button class="flex items-center gap-1.5 rounded-md border border-slate-600 px-4 py-2 hover:bg-slate-800 disabled:opacity-50" disabled={busy !== ''} onclick={() => decide(false)}>
          <RotateCcw size={16} />立即回滚
        </button>
      </div>
    </section>
  {:else if status?.last}
    <p class="text-sm text-slate-400" data-testid="dns-last">
      上次变更（{new Date(status.last.at_ms).toLocaleString('zh-CN', { hour12: false })}）：
      <span class={status.last.kind === 'confirmed' ? 'text-emerald-400' : 'text-amber-300'}>{OUTCOME_TEXT[status.last.kind]}</span>
    </p>
    {#if !status.last.clean}
      <p class="flex gap-2 rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert">
        <CircleAlert size={16} class="mt-0.5 shrink-0" />
        这次回滚没有完全成功。请查看 agent 日志（journalctl -u ferrite-agent）和 dnsmasq 日志（journalctl -u ferrite-dnsmasq）。
      </p>
    {/if}
  {/if}

  {#if message}
    <p class="rounded-md px-3 py-2 text-sm {message.kind === 'ok' ? 'bg-emerald-950 text-emerald-300' : 'bg-red-950 text-red-300'}" role={message.kind === 'error' ? 'alert' : 'status'}>
      {message.text}
    </p>
  {/if}

  {#if applyResult?.result === 'failed'}
    <section class="rounded-xl border border-red-800 bg-red-950/40 p-5" data-testid="dns-apply-failed">
      <p class="flex items-center gap-2 font-semibold text-red-200"><CircleAlert size={18} />应用失败：{STAGE_TEXT[applyResult.stage]}这一步没有通过</p>
      <p class="mt-1 text-sm {applyResult.rolled_back ? 'text-emerald-300' : 'text-red-300'}">
        {#if applyResult.stage === 'preflight'}没有做任何修改，系统保持原样。
        {:else if applyResult.rolled_back}已自动回滚，DNS 配置已恢复到应用前的样子，DHCP 不受影响。
        {:else}<strong>回滚没有完全成功</strong>，请按下面的信息检查。{/if}
      </p>
      <p class="mt-2 whitespace-pre-wrap text-sm text-slate-300">{applyResult.message}</p>
      <div class="mt-3"><CheckList checks={applyResult.checks} /></div>
    </section>
  {/if}

  <!-- 表单 -->
  <section class="space-y-5 rounded-xl border border-slate-800 bg-slate-900 p-5">
    <label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={enabled} aria-label="启用 DNS" />启用 dnsmasq 解析（为 LAN 设备转发和缓存 DNS 查询）</label>
    <p class="-mt-3 text-xs text-slate-500">和 LAN 的 DHCP 是同一个 dnsmasq 服务，需要先在 LAN 页面启用 DHCP。</p>

    <div class="grid gap-4 sm:grid-cols-2">
      <label class="block text-sm"><span class="text-slate-300">本地域</span>
        <input class={input} bind:value={domain} placeholder="lan" autocomplete="off" aria-label="本地域" />
        <span class="mt-1 block text-xs text-slate-500">设备名.{domain || 'lan'} 会解析到设备的地址；这个域下的查询不会发给外网。</span></label>
      <label class="block text-sm"><span class="text-slate-300">路由器名称</span>
        <input class={input} bind:value={routerName} placeholder="ferrite" autocomplete="off" aria-label="路由器名称" />
        <span class="mt-1 block text-xs text-slate-500">
          <span class="font-mono">{fullName(routerName) || '—'}</span> 指向路由器{#if status?.router_ip}（{status.router_ip}）{/if}
        </span></label>
    </div>

    <div class="border-t border-slate-800 pt-4">
      <p class="text-sm text-slate-300">上游 DNS（路由器自己不知道的域名，转发给谁）</p>
      <div class="mt-2 flex flex-wrap gap-4 text-sm" data-testid="dns-mode">
        <label class="flex items-center gap-2"><input type="radio" name="up-mode" checked={mode === 'wan'} onchange={() => (mode = 'wan')} />跟随 WAN（推荐）</label>
        <label class="flex items-center gap-2"><input type="radio" name="up-mode" checked={mode === 'manual'} onchange={() => (mode = 'manual')} />手动指定</label>
      </div>
      {#if mode === 'wan'}
        <label class="mt-3 block text-sm"><span class="text-slate-300">备用 DNS（WAN 没有下发时使用，最多 4 个）</span>
          <input class={input} bind:value={fallbackText} placeholder="223.5.5.5, 119.29.29.29" autocomplete="off" aria-label="备用 DNS" />
          <span class="mt-1 block text-xs text-slate-500">使用运营商通过 PPPoE / DHCP 下发的 DNS；WAN 切换、重新拨号后自动更新。</span></label>
      {:else}
        <label class="mt-3 block text-sm"><span class="text-slate-300">上游 DNS 服务器（最多 4 个，支持 IPv6）</span>
          <input class={input} bind:value={serversText} placeholder="223.5.5.5, 2400:3200::1" autocomplete="off" aria-label="上游 DNS" />
          <span class="mt-1 block text-xs text-slate-500">只填 IP 地址，不能带端口。</span></label>
      {/if}
    </div>

    <div class="border-t border-slate-800 pt-4">
      <div class="flex items-center justify-between">
        <p class="text-sm text-slate-300">自定义解析（让某个名字指向内网设备）</p>
        <button class="flex items-center gap-1 rounded-md border border-slate-600 px-2.5 py-1 text-xs hover:bg-slate-800" onclick={() => (records = [...records, { name: '', ip: '' }])}>
          <Plus size={14} />添加
        </button>
      </div>
      {#if records.length}
        <div class="mt-2 space-y-2" data-testid="dns-records">
          <div class="edit-heading grid grid-cols-[1.2fr_1.2fr_1fr_auto] gap-2 text-xs text-slate-500">
            <span>名字</span><span>完整域名</span><span>地址</span><span></span>
          </div>
          {#each records as r, i (i)}
            <div class="edit-row grid grid-cols-[1.2fr_1.2fr_1fr_auto] items-center gap-2">
              <label class="edit-field"><span class="edit-label">名字</span>
                <input class={cell} bind:value={r.name} placeholder="nas" autocomplete="off" aria-label="第 {i + 1} 条名字" />
              </label>
              <div class="edit-field"><span class="edit-label">完整域名</span>
                <span class="break-all font-mono text-xs text-slate-400">{fullName(r.name)}</span>
              </div>
              <label class="edit-field"><span class="edit-label">地址</span>
                <input class={cell} bind:value={r.ip} placeholder="192.168.50.20" autocomplete="off" aria-label="第 {i + 1} 条地址" />
              </label>
              <button class="rounded-md px-2 text-slate-400 hover:bg-slate-800 hover:text-red-300" aria-label="删除第 {i + 1} 条" onclick={() => (records = records.filter((_, k) => k !== i))}>
                <Trash2 size={16} />
              </button>
            </div>
          {/each}
        </div>
        <p class="mt-2 text-xs text-slate-500">同一个名字可以各有一条 IPv4 和 IPv6。DHCP 分配的设备会自动以「主机名.{domain || 'lan'}」解析，不用手动加。</p>
      {:else}
        <p class="mt-1 text-xs text-slate-500">还没有自定义解析。DHCP 分配的设备会自动以「主机名.{domain || 'lan'}」解析。</p>
      {/if}
    </div>

    <div class="flex flex-wrap items-center gap-3 border-t border-slate-800 pt-4">
      <button class="flex items-center gap-1.5 rounded-md border border-slate-600 px-4 py-2 hover:bg-slate-800 disabled:opacity-50" disabled={busy !== ''} onclick={() => doPreview()}>
        {#if busy === 'preview'}<LoaderCircle size={16} class="animate-spin" />{:else}<Eye size={16} />{/if}预览变更
      </button>
      <button class="flex items-center gap-1.5 rounded-md bg-sky-600 px-4 py-2 font-medium hover:bg-sky-500 disabled:opacity-50" disabled={busy !== '' || !dirty} onclick={doSave}>
        {#if busy === 'save'}<LoaderCircle size={16} class="animate-spin" />{:else}<Save size={16} />{/if}保存
      </button>
      <button
        class="flex items-center gap-1.5 rounded-md bg-amber-600 px-4 py-2 font-medium hover:bg-amber-500 disabled:cursor-not-allowed disabled:opacity-40"
        disabled={busy !== '' || applyBlocker !== ''}
        title={applyBlocker}
        onclick={() => (showApply = true)}
      >
        {#if busy === 'apply'}<LoaderCircle size={16} class="animate-spin" />{:else}<Play size={16} />{/if}应用
      </button>
      {#if busy === 'apply'}
        <span class="text-sm text-slate-400">正在预检、重启 dnsmasq 并实际查询一次…</span>
      {:else if applyBlocker && status}
        <span class="text-xs text-slate-500" data-testid="apply-blocker">{applyBlocker}</span>
      {/if}
    </div>
  </section>

  <!-- 预览结果 -->
  {#if previewResult}
    <section class="space-y-5 rounded-xl border border-slate-800 bg-slate-900 p-5" data-testid="dns-preview">
      <div class="flex items-center justify-between">
        <h3 class="font-semibold">预览</h3>
        {#if previewFor !== formJson}<span class="text-xs text-amber-300">表单已修改，这份预览已过期，请重新预览</span>{/if}
      </div>

      {#if previewResult.issues.length}
        <ul class="space-y-1 text-sm">
          {#each previewResult.issues as i, k (k)}
            <li class={i.level === 'error' ? 'text-red-300' : 'text-amber-300'}>{i.level === 'error' ? '错误' : '提醒'}：{i.message}</li>
          {/each}
        </ul>
      {/if}

      <div>
        <h4 class="mb-2 text-sm text-slate-300">
          {previewResult.diff_base === 'disk' ? '与磁盘上现有配置相比的变化' : '与面板记录的上次生效配置相比的变化'}
        </h4>
        {#if previewResult.diff_base === 'panel_record'}
          <p class="mb-2 text-xs text-amber-300">agent 未连接，读不到磁盘上的真实文件；实际变化可能和这里不同。</p>
        {/if}
        <DiffView diffs={previewResult.diff} />
      </div>

      <div>
        <h4 class="mb-2 text-sm text-slate-300">agent 预检（真实工具 dnsmasq --test、53 端口占用检查）</h4>
        {#if !previewResult.agent_available}
          <p class="text-sm text-amber-300">agent 未连接，无法做真实工具预检。</p>
        {:else if previewResult.agent_error}
          <p class="text-sm text-red-300">{previewResult.agent_error}</p>
        {:else if previewResult.checks.length === 0}
          <p class="text-sm text-slate-400">先修正上面的错误，才会进行预检。</p>
        {:else}
          <CheckList checks={previewResult.checks} />
        {/if}
      </div>
    </section>
  {/if}
</div>

<!-- 应用前的确认弹窗 -->
{#if showApply}
  <div class="fixed inset-0 z-10 flex items-center justify-center bg-black/60 p-4" role="dialog" aria-modal="true" aria-labelledby="dns-apply-title">
    <div class="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6">
      <h3 id="dns-apply-title" class="flex items-center gap-2 text-lg font-semibold"><TriangleAlert size={18} class="text-amber-400" />确认应用 DNS 设置</h3>
      <ul class="mt-3 list-disc space-y-1 pl-5 text-sm text-slate-300">
        <li>这会<strong>真正修改这台机器的 DNS 服务</strong>：写入 dnsmasq 的 DNS 配置并重启 dnsmasq（DHCP 也在这个进程里，重启只需一两秒，已分配的地址不受影响）。</li>
        <li>agent 会先用 dnsmasq --test 预检，生效后实际查询一次 {fullName(routerName)}；任何一步失败都会恢复原样。</li>
        <li>成功后你需要在 30 秒内点「确认保留」，否则自动恢复。</li>
      </ul>
      <label class="mt-4 flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={ack} />我已了解，这会改动 DNS 服务</label>
      <label class="mt-3 block text-sm">当前管理员密码
        <input class="mt-1 w-full rounded-md border border-slate-600 bg-slate-900 px-3 py-2" type="password" autocomplete="current-password" maxlength="512" bind:value={applyPassword} />
      </label>
      <p class="mt-1 text-xs text-slate-500">只能从局域网 HTTPS 管理入口或本机应用；HTTPS 有待确认变更时需先处理。</p>
      <div class="mt-5 flex justify-end gap-2">
        <button class="rounded-md border border-slate-600 px-4 py-2 text-sm hover:bg-slate-800" onclick={() => { showApply = false; ack = false; applyPassword = '' }}>取消</button>
        <button class="rounded-md bg-amber-600 px-4 py-2 text-sm font-medium hover:bg-amber-500 disabled:opacity-40" disabled={!ack || !applyPassword} onclick={doApply}>应用</button>
      </div>
    </div>
  </div>
{/if}
