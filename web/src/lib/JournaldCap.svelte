<script lang="ts">
  import { CircleAlert, Eye, LoaderCircle, Play, RotateCcw, Save, ShieldCheck, TriangleAlert } from '@lucide/svelte'
  import { onMount } from 'svelte'
  import CheckList from './CheckList.svelte'
  import DiffView from './DiffView.svelte'
  import { jApply, jConfirm, jGetConfig, jGetStatus, jPreview, jRollback, jSave, type JournaldApplyResult, type JournaldConfig, type JournaldPreview, type JournaldStatus } from './logs'
  import { MODULE_TEXT, STAGE_TEXT, type OutcomeKind } from './wan'

  // journald 占用上限：和其他模块一样走 预览 → 保存 → 应用 → 30 秒确认 / 回滚
  const MIN_MB = 50
  const MAX_MB = 4096

  let loadError = $state('')
  let status = $state<JournaldStatus | null>(null)
  let clockOffset = 0
  let now = $state(Date.now())

  let limited = $state(true)
  let mb = $state(200)
  let savedJson = $state('')
  let revision = $state<string | null>(null)

  const buildConfig = (): JournaldConfig => ({ max_use_mb: limited ? Math.round(Number(mb)) : null })
  const formJson = $derived(JSON.stringify(buildConfig()))
  const dirty = $derived(formJson !== savedJson)

  function fillForm(c: JournaldConfig) {
    limited = c.max_use_mb !== null
    if (c.max_use_mb !== null) mb = c.max_use_mb
  }

  async function loadConfig() {
    const r = await jGetConfig()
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
      const s = await jGetStatus()
      clockOffset = s.server_now_ms - Date.now()
      status = s
    } catch (e) {
      loadError = err(e)
    }
  }

  onMount(() => {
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

  let busy = $state<'' | 'preview' | 'save' | 'apply' | 'confirm' | 'rollback'>('')
  let message = $state<{ kind: 'ok' | 'error'; text: string } | null>(null)
  let previewResult = $state<JournaldPreview | null>(null)
  let previewFor = $state('')
  let applyResult = $state<JournaldApplyResult | null>(null)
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
      previewResult = await jPreview(buildConfig())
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
      const r = await jSave(buildConfig())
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
      applyResult = await jApply(revision, password)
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
      if (confirm) await jConfirm(status.pending.change_id)
      else await jRollback(status.pending.change_id)
      message = { kind: 'ok', text: confirm ? '已确认，新的日志占用上限正式生效' : '已回滚，恢复到应用前的设置' }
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

  const OUTCOME_TEXT: Record<OutcomeKind, string> = {
    confirmed: '已确认生效',
    rolled_back_timeout: '超时未确认，已自动回滚',
    rolled_back_manual: '已手动回滚',
    rolled_back_interrupted: '应用途中断电或 agent 被终止，重启后已自动回滚',
  }

  const fmtMb = (b: number | null) => (b === null ? '—' : `${(b / 1024 / 1024).toFixed(1)} MB`)
  /** 新上限比当前占用小：最旧的日志会被删掉，回滚也找不回来 */
  const shrinking = $derived(limited && status?.usage_bytes != null && Number(mb) * 1024 * 1024 < status.usage_bytes)
  const mbInvalid = $derived(limited && (!Number.isInteger(Number(mb)) || Number(mb) < MIN_MB || Number(mb) > MAX_MB))
</script>
<div class="space-y-5">
  {#if loadError}<p class="rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert">{loadError}</p>{/if}

  {#if status && !status.agent_available}
    <div class="flex gap-2 rounded-xl border border-amber-800 bg-amber-950/50 p-4 text-sm text-amber-200" role="status">
      <TriangleAlert size={18} class="shrink-0" />
      <p>无法连接到 agent。现在只能<strong>保存和预览</strong>，不能应用，也看不到当前占用。</p>
    </div>
  {/if}
  {#if status?.other_pending}
    <div class="flex gap-2 rounded-xl border border-sky-800 bg-sky-950/40 p-4 text-sm text-sky-200" role="status">
      <TriangleAlert size={18} class="shrink-0" />
      <p>{MODULE_TEXT[status.other_pending]} 有一个待确认的变更，请先到 {MODULE_TEXT[status.other_pending]} 页面确认或回滚。</p>
    </div>
  {/if}

  {#if status?.agent_available}
    <section class="grid gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-5 text-sm sm:grid-cols-3" data-testid="journald-runtime">
      <p><span class="block text-xs text-slate-500">当前占用</span><span class="tabular-nums">{fmtMb(status.usage_bytes)}</span></p>
      <p><span class="block text-xs text-slate-500">当前上限</span>{status.current_mb !== null ? `${status.current_mb} MB` : '未设置（系统默认：分区的 10%，最多 4 GB）'}</p>
      <p><span class="block text-xs text-slate-500">重启后保留</span>
        {#if status.persistent === null}—{:else if status.persistent}<span class="text-emerald-400">是（存在磁盘上）</span>{:else}<span class="text-amber-300">否（只在内存里，重启丢失）</span>{/if}</p>
    </section>
  {/if}

  {#if status?.pending}
    <section class="rounded-xl border border-sky-700 bg-sky-950/50 p-5" data-testid="journald-pending">
      <p class="text-lg font-semibold text-sky-100">新的日志占用上限已生效，请确认是否保留</p>
      <p class="mt-1 text-sm text-sky-200"><strong class="tabular-nums">{remainingSec}</strong> 秒内不确认，会自动恢复到应用前的设置。</p>
      <div class="mt-4 flex gap-3">
        <button class="flex items-center gap-1.5 rounded-md bg-emerald-600 px-4 py-2 font-medium hover:bg-emerald-500 disabled:opacity-50" disabled={busy !== ''} onclick={() => decide(true)}><ShieldCheck size={16} />确认保留</button>
        <button class="flex items-center gap-1.5 rounded-md border border-slate-600 px-4 py-2 hover:bg-slate-800 disabled:opacity-50" disabled={busy !== ''} onclick={() => decide(false)}><RotateCcw size={16} />立即回滚</button>
      </div>
    </section>
  {:else if status?.last}
    <p class="text-sm text-slate-400" data-testid="journald-last">
      上次变更（{new Date(status.last.at_ms).toLocaleString('zh-CN', { hour12: false })}）：
      <span class={status.last.kind === 'confirmed' ? 'text-emerald-400' : 'text-amber-300'}>{OUTCOME_TEXT[status.last.kind]}</span>
    </p>
    {#if !status.last.clean}
      <p class="flex gap-2 rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert"><CircleAlert size={16} class="mt-0.5 shrink-0" />这次回滚没有完全成功，请到「系统日志」看 Ferrite agent 的记录。</p>
    {/if}
  {/if}

  {#if message}
    <p class="rounded-md px-3 py-2 text-sm {message.kind === 'ok' ? 'bg-emerald-950 text-emerald-300' : 'bg-red-950 text-red-300'}" role={message.kind === 'error' ? 'alert' : 'status'}>{message.text}</p>
  {/if}

  {#if applyResult?.result === 'failed'}
    <section class="rounded-xl border border-red-800 bg-red-950/40 p-5" data-testid="journald-apply-failed">
      <p class="flex items-center gap-2 font-semibold text-red-200"><CircleAlert size={18} />应用失败：{STAGE_TEXT[applyResult.stage]}这一步没有通过</p>
      <p class="mt-1 text-sm {applyResult.rolled_back ? 'text-emerald-300' : 'text-red-300'}">
        {#if applyResult.stage === 'preflight'}没有做任何修改，系统保持原样。{:else if applyResult.rolled_back}已自动回滚到应用前的设置。{:else}<strong>回滚没有完全成功</strong>，请按下面的信息检查。{/if}
      </p>
      <p class="mt-2 whitespace-pre-wrap text-sm text-slate-300">{applyResult.message}</p>
      <div class="mt-3"><CheckList checks={applyResult.checks} /></div>
    </section>
  {/if}

  <section class="space-y-4 rounded-xl border border-slate-800 bg-slate-900 p-5 text-sm">
    <div class="flex flex-wrap gap-4">
      <label class="flex items-center gap-2"><input type="radio" name="jcap" checked={limited} onchange={() => (limited = true)} />限制系统日志最多占用</label>
      <label class="flex items-center gap-2"><input type="radio" name="jcap" checked={!limited} onchange={() => (limited = false)} />不设上限（用系统默认）</label>
    </div>
    {#if limited}
      <label class="flex items-center gap-2">
        <input class="w-28 rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-100 outline-none focus:border-sky-500" type="number" min={MIN_MB} max={MAX_MB} step="1" bind:value={mb} aria-label="上限（MB）" />MB
        <span class="text-xs text-slate-500">（{MIN_MB}～{MAX_MB}，推荐 200）</span>
      </label>
      {#if mbInvalid}<p class="text-xs text-red-300">请填 {MIN_MB}～{MAX_MB} 之间的整数</p>{/if}
    {/if}
    {#if shrinking}
      <p class="flex gap-2 rounded-md bg-amber-950 px-3 py-2 text-amber-200" role="alert"><TriangleAlert size={16} class="mt-0.5 shrink-0" />新上限比当前占用（{fmtMb(status?.usage_bytes ?? null)}）小：应用后<strong>最旧的日志会被删除，回滚也恢复不了</strong>，只能恢复设置。</p>
    {/if}
    <p class="text-xs text-slate-500">内存里的临时日志使用同一个上限。审计日志存在面板数据库里，不受这个设置影响。</p>

    <div class="flex flex-wrap items-center gap-3 border-t border-slate-800 pt-4">
      <button class="flex items-center gap-1.5 rounded-md border border-slate-600 px-4 py-2 hover:bg-slate-800 disabled:opacity-50" disabled={busy !== ''} onclick={() => doPreview()}>
        {#if busy === 'preview'}<LoaderCircle size={16} class="animate-spin" />{:else}<Eye size={16} />{/if}预览变更
      </button>
      <button class="flex items-center gap-1.5 rounded-md bg-sky-600 px-4 py-2 font-medium hover:bg-sky-500 disabled:opacity-50" disabled={busy !== '' || !dirty || mbInvalid} onclick={doSave}>
        {#if busy === 'save'}<LoaderCircle size={16} class="animate-spin" />{:else}<Save size={16} />{/if}保存
      </button>
      <button class="flex items-center gap-1.5 rounded-md bg-amber-600 px-4 py-2 font-medium hover:bg-amber-500 disabled:cursor-not-allowed disabled:opacity-40" disabled={busy !== '' || applyBlocker !== ''} title={applyBlocker} onclick={() => (showApply = true)}>
        {#if busy === 'apply'}<LoaderCircle size={16} class="animate-spin" />{:else}<Play size={16} />{/if}应用
      </button>
      {#if busy === 'apply'}<span class="text-slate-400">正在预检、重启 journald 并写一条测试日志…</span>
      {:else if applyBlocker && status}<span class="text-xs text-slate-500" data-testid="apply-blocker">{applyBlocker}</span>{/if}
    </div>
  </section>

  {#if previewResult}
    <section class="space-y-4 rounded-xl border border-slate-800 bg-slate-900 p-5" data-testid="journald-preview">
      <div class="flex items-center justify-between">
        <h3 class="font-semibold">预览</h3>
        {#if previewFor !== formJson}<span class="text-xs text-amber-300">表单已修改，这份预览已过期，请重新预览</span>{/if}
      </div>
      {#if previewResult.issues.length}
        <ul class="space-y-1 text-sm">
          {#each previewResult.issues as i, k (k)}<li class={i.level === 'error' ? 'text-red-300' : 'text-amber-300'}>{i.level === 'error' ? '错误' : '提醒'}：{i.message}</li>{/each}
        </ul>
      {/if}
      <DiffView diffs={previewResult.diff} />
      {#if !previewResult.agent_available}<p class="text-sm text-amber-300">agent 未连接，无法做预检。</p>
      {:else if previewResult.agent_error}<p class="text-sm text-red-300">{previewResult.agent_error}</p>
      {:else if previewResult.checks.length}<CheckList checks={previewResult.checks} />{/if}
    </section>
  {/if}
</div>

{#if showApply}
  <div class="fixed inset-0 z-10 flex items-center justify-center bg-black/60 p-4" role="dialog" aria-modal="true" aria-labelledby="j-apply-title">
    <div class="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6">
      <h3 id="j-apply-title" class="flex items-center gap-2 text-lg font-semibold"><TriangleAlert size={18} class="text-amber-400" />确认应用日志占用上限</h3>
      <ul class="mt-3 list-disc space-y-1 pl-5 text-sm text-slate-300">
        <li>会写入 journald 配置并重启 systemd-journald（一两秒，不影响网络）。</li>
        {#if shrinking}<li class="text-amber-300">新上限比当前占用小，<strong>最旧的日志会被删除，回滚也恢复不了</strong>。</li>{/if}
        <li>成功后你需要在 30 秒内点「确认保留」，否则自动恢复设置。</li>
      </ul>
      <label class="mt-4 flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={ack} />我已了解</label>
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
