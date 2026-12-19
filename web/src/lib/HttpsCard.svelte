<script lang="ts">
  import { Download, ExternalLink, LoaderCircle, Lock, RotateCcw, Save, Zap } from '@lucide/svelte'
  import * as tls from './tls'
  import ProxySites from './ProxySites.svelte'
  import { MODE_TEXT, type TlsConfig, type TlsMode, type TlsStatus } from './tls'
  import type { Issue } from './wan'

  let status = $state<TlsStatus | null>(null)
  let cfg = $state<TlsConfig | null>(null)
  let savedJson = $state('')
  let tokenSet = $state(false)
  let httpPort = $state(0)
  let issues = $state<Issue[]>([])
  let busy = $state<'' | 'save' | 'apply' | 'rollback'>('')
  let message = $state<{ kind: 'ok' | 'error'; text: string } | null>(null)
  let loadError = $state('')
  let now = $state(Date.now())

  const err = (e: unknown) => (e instanceof Error ? e.message : String(e))
  const dirty = $derived(cfg !== null && JSON.stringify(cfg) !== savedJson)
  const left = $derived(status?.pending ? Math.max(0, Math.round((status.pending.deadline_ms - now) / 1000)) : 0)
  const preview = $derived(cfg && cfg.mode !== 'off' ? `https://${cfg.domain || '…'}${cfg.port === 443 ? '' : ':' + cfg.port}` : '')
  const daysLeft = $derived(status?.running ? Math.floor((status.running.cert.not_after * 1000 - now) / 86400000) : 0)

  async function load() {
    try {
      const s = await tls.getStatus()
      status = s
      if (s.proxy_origin) return
      const c = await tls.getConfig()
      const base = c.config ?? c.suggested
      cfg = structuredClone(base)
      savedJson = c.config ? JSON.stringify(base) : ''
      tokenSet = c.token_set
      httpPort = c.http_port
    } catch (e) {
      loadError = err(e)
    }
  }

  async function refreshStatus() {
    try {
      status = await tls.getStatus()
    } catch {
      // 切换监听的瞬间可能连不上，下一轮再试
    }
  }

  $effect(() => {
    load()
    const t = setInterval(() => {
      now = Date.now()
      if (status?.pending) refreshStatus()
    }, 1000)
    return () => clearInterval(t)
  })

  function setMode(m: TlsMode) {
    if (!cfg) return
    cfg.mode = m
    if (m === 'local_ca' && !cfg.domain) cfg.domain = 'ferrite.lan'
  }

  async function doSave() {
    if (!cfg) return
    busy = 'save'
    message = null
    try {
      const r = await tls.save(cfg)
      issues = r.issues
      // 重新读回已保存的内容（令牌不会回传，输入框清空）
      await load()
      message = { kind: 'ok', text: '已保存。还没有生效，点“应用”后才会开启。' }
    } catch (e) {
      message = { kind: 'error', text: err(e) }
    } finally {
      busy = ''
    }
  }

  async function doApply() {
    busy = 'apply'
    message = null
    try {
      const r = await tls.apply()
      message = r.pending
        ? { kind: 'ok', text: `HTTPS 已开启。请在 5 分钟内用 ${r.origin} 打开面板并登录，面板会自动确认；否则自动恢复原设置。` }
        : { kind: 'ok', text: '已关闭 HTTPS。' }
      await refreshStatus()
    } catch (e) {
      message = { kind: 'error', text: err(e) }
    } finally {
      busy = ''
    }
  }

  async function doRollback() {
    busy = 'rollback'
    try {
      await tls.rollbackNow()
      message = { kind: 'ok', text: '已撤销，恢复原设置。' }
      await refreshStatus()
    } catch (e) {
      message = { kind: 'error', text: err(e) }
    } finally {
      busy = ''
    }
  }
</script>

<section class="rounded-xl border border-slate-800 bg-slate-900 p-6">
  <h2 class="flex items-center gap-2 text-lg font-semibold"><Lock size={18} />HTTPS</h2>
  {#if !status?.proxy_origin}
    <p class="mt-2 text-sm text-slate-400">开启后用 https://域名 访问面板，通信全程加密；Passkey 登录也必须在 HTTPS 下才能用。</p>
  {/if}

  {#if loadError}
    <p class="mt-4 rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert">{loadError}</p>
  {:else if status?.proxy_origin}
    <div class="mt-4 space-y-2 rounded-lg bg-slate-950 p-4 text-sm">
      <p class="font-medium text-emerald-300">已通过可信反向代理启用 HTTPS</p>
      <p class="break-all text-slate-200">{status.proxy_origin}</p>
      <p class="text-slate-400">证书和续签由代理管理。请使用上面的地址绑定和使用 Passkey。</p>
    </div>
    <ProxySites />
  {:else if !cfg || !status}
    <p class="mt-4 flex items-center gap-2 text-sm text-slate-400"><LoaderCircle size={16} class="animate-spin" />加载中…</p>
  {:else}
    <!-- 当前状态 -->
    <div class="mt-4 space-y-1 rounded-lg bg-slate-950 p-4 text-sm">
      {#if status.running}
        <p>当前：<strong class="text-emerald-300">{MODE_TEXT[status.running.mode]}</strong>，<a class="text-sky-400 hover:underline" href={status.running.origin}>{status.running.origin}</a></p>
        <p class="text-slate-400">证书包含：{status.running.cert.names.join('、')}；还有 {daysLeft} 天到期（到期前自动续签）</p>
      {:else}
        <p>当前：<strong class="text-slate-300">没有开启 HTTPS</strong></p>
      {/if}
      {#if status.redirect}<p class="text-slate-400">http 地址现在只做跳转（和提供证书下载）。</p>{/if}
      {#if status.last_error}<p class="text-red-300">{status.last_error}</p>{/if}
    </div>

    {#if status.pending}
      <div class="mt-4 rounded-lg border border-amber-700 bg-amber-950/40 p-4 text-sm">
        <p class="font-medium text-amber-200">等待确认：还剩 {left} 秒</p>
        <p class="mt-1 text-amber-100/80">
          请用新地址打开面板并登录，面板会自动确认。没确认就会恢复成{status.pending.previous_origin ? ` ${status.pending.previous_origin}` : '没有 HTTPS'}。
        </p>
        <div class="mt-3 flex flex-wrap gap-2">
          <a class="flex items-center gap-1.5 rounded-md bg-sky-600 px-3 py-2 font-medium hover:bg-sky-500" href={status.pending.origin} target="_blank" rel="noopener">
            <ExternalLink size={16} />打开 {status.pending.origin}
          </a>
          {#if status.pending.mode === 'local_ca'}
            <a class="flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-2 hover:bg-slate-800" href="/ca" target="_blank" rel="noopener">
              <Download size={16} />先安装本地证书
            </a>
          {/if}
          <button class="flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-2 hover:bg-slate-800 disabled:opacity-50" disabled={busy !== ''} onclick={doRollback}>
            <RotateCcw size={16} />立即撤销
          </button>
        </div>
      </div>
    {/if}

    <!-- 设置 -->
    <div class="mt-6 space-y-4">
      <fieldset class="space-y-2 text-sm">
        <legend class="text-slate-300">证书来源</legend>
        {#each ['off', 'local_ca', 'acme_cloudflare'] as const as m}
          <label class="flex cursor-pointer items-start gap-2 rounded-md border px-3 py-2 {cfg.mode === m ? 'border-sky-600 bg-slate-800/50' : 'border-slate-800'}">
            <input type="radio" class="mt-1" name="tls-mode" checked={cfg.mode === m} onchange={() => setMode(m)} />
            <span>
              <span class="font-medium">{MODE_TEXT[m]}</span>
              <span class="block text-slate-400">
                {#if m === 'off'}只用 http 访问（Passkey 不能用）{:else if m === 'local_ca'}面板自己当证书机构，用 ferrite.lan 访问。不需要公网域名；每台设备要先安装一次本地证书{:else}用你在 Cloudflare 的域名向 Let's Encrypt 申请正式证书，所有设备直接信任；需要一个 Cloudflare 令牌（只给这个域名的 DNS 编辑权限）{/if}
              </span>
            </span>
          </label>
        {/each}
      </fieldset>

      {#if cfg.mode !== 'off'}
        <div class="grid gap-4 sm:grid-cols-3">
          <label class="block text-sm sm:col-span-2">
            <span class="text-slate-300">域名</span>
            <input class="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 outline-none focus:border-sky-500" bind:value={cfg.domain}
              placeholder={cfg.mode === 'local_ca' ? 'ferrite.lan' : 'router.home.example.com'} />
          </label>
          <label class="block text-sm">
            <span class="text-slate-300">端口</span>
            <input type="number" min="1" max="65535" class="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 outline-none focus:border-sky-500" bind:value={cfg.port} />
          </label>
        </div>
        <p class="text-xs text-slate-500">访问地址：{preview}（http 端口 {httpPort} 不能和它相同）</p>
      {/if}

      {#if cfg.mode === 'acme_cloudflare'}
        <div class="space-y-3">
          <label class="block text-sm">
            <span class="text-slate-300">Cloudflare API 令牌</span>
            <input type="password" autocomplete="off" class="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 outline-none focus:border-sky-500"
              bind:value={cfg.acme.token} placeholder={tokenSet ? '已设置，留空不改' : '在 Cloudflare 后台创建：区域 → DNS → 编辑'} />
          </label>
          <label class="block text-sm">
            <span class="text-slate-300">邮箱（可选，Let's Encrypt 用来提醒证书问题）</span>
            <input type="email" class="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 outline-none focus:border-sky-500" bind:value={cfg.acme.email} />
          </label>
          <label class="flex items-center gap-2 text-sm">
            <input type="checkbox" bind:checked={cfg.acme.wildcard} />
            <span>申请通配符证书（推荐：公开的证书记录里看不到面板的具体名字）</span>
          </label>
          <p class="text-xs text-slate-500">保存后局域网 DNS 会把这个域名解析到路由器，记得到 DNS 页面应用一次。</p>
        </div>
      {/if}

      {#each issues as i}
        <p class="text-sm {i.level === 'error' ? 'text-red-300' : 'text-amber-300'}">{i.message}</p>
      {/each}
      {#if message}
        <p class="rounded-md px-3 py-2 text-sm {message.kind === 'ok' ? 'bg-emerald-950 text-emerald-200' : 'bg-red-950 text-red-300'}" role="alert">{message.text}</p>
      {/if}

      <div class="flex flex-wrap gap-2">
        <button class="flex items-center gap-1.5 rounded-md bg-sky-600 px-3 py-2 text-sm font-medium hover:bg-sky-500 disabled:opacity-50" disabled={busy !== '' || !dirty} onclick={doSave}>
          {#if busy === 'save'}<LoaderCircle size={16} class="animate-spin" />{:else}<Save size={16} />{/if}保存
        </button>
        <button class="flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800 disabled:opacity-50"
          disabled={busy !== '' || dirty || !savedJson || !!status.pending} onclick={doApply}>
          {#if busy === 'apply'}<LoaderCircle size={16} class="animate-spin" />{:else}<Zap size={16} />{/if}应用
        </button>
        {#if status.ca_domain}
          <a class="flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800" href="/ca" target="_blank" rel="noopener">
            <Download size={16} />本地证书与安装说明
          </a>
        {/if}
      </div>
      {#if busy === 'apply' && cfg.mode === 'acme_cloudflare'}
        <p class="text-xs text-slate-400">正在向 Let's Encrypt 申请证书，通常需要半分钟到两分钟…</p>
      {/if}
    </div>
  {/if}
</section>
