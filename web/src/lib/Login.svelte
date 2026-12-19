<script lang="ts">
  import { Fingerprint, KeyRound, LifeBuoy } from '@lucide/svelte'
  import Card from './Card.svelte'
  import Field from './Field.svelte'
  import * as passkey from './passkey'
  import { login, loginWithRecoveryCode, refresh, session } from './session.svelte'

  // Passkey 只在 HTTPS 域名下出现
  const canPasskey = passkey.supported()
  let conditional: AbortController | null = null

  /** 浏览器支持时，在用户名框的自动填充里提示 Passkey（不弹窗，用户选了就登录） */
  async function startConditional(signal: AbortSignal) {
    try {
      if (!(await passkey.conditionalSupported()) || signal.aborted) return
      await passkey.login(true, signal)
      if (!signal.aborted) await refresh()
    } catch (e) {
      if (signal.aborted) return
      const t = passkey.explain(e)
      // 没开 HTTPS 域名、被取消等情况安静地忽略；真正验证失败才提示
      if (t && !(e instanceof DOMException)) error = t
    }
  }

  $effect(() => {
    if (!canPasskey || useRecovery || busy) return
    const controller = new AbortController()
    conditional = controller
    void startConditional(controller.signal)
    return () => {
      controller.abort()
      conditional = null
    }
  })

  async function withPasskey() {
    conditional?.abort()
    busy = true
    error = ''
    try {
      await passkey.login(false)
      await refresh()
    } catch (e) {
      error = passkey.explain(e)
    } finally {
      busy = false
    }
  }

  let useRecovery = $state(false)
  const renamed = session.value.status === 'anon' ? session.value.renamed : undefined
  let username = $state(renamed ?? '')
  let password = $state('')
  let recoveryCode = $state('')
  let error = $state('')
  let busy = $state(false)

  async function submit(e: SubmitEvent) {
    e.preventDefault()
    if (busy) return
    conditional?.abort()
    busy = true
    error = ''
    try {
      if (useRecovery) await loginWithRecoveryCode(username, recoveryCode)
      else await login(username, password)
    } catch (err) {
      error = err instanceof Error ? err.message : String(err)
    } finally {
      busy = false
    }
  }
</script>

<Card title="Ferrite" subtitle={useRecovery ? '使用一次性恢复码登录' : '登录软路由管理面板'}>
  <form class="space-y-4" onsubmit={submit}>
    {#if renamed}<p role="status" class="text-sm text-emerald-300">用户名已修改，请使用新用户名重新登录。</p>{/if}
    <Field label="用户名" placeholder="首次登录使用 admin" bind:value={username} autocomplete={canPasskey && !useRecovery ? ('username webauthn' as AutoFill) : 'username'} />
    {#if useRecovery}
      <Field label="恢复码" bind:value={recoveryCode} placeholder="XXXX-XXXX-XXXX" />
    {:else}
      <Field label="密码" type="password" bind:value={password} autocomplete="current-password" />
    {/if}

    {#if error}<p class="rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert">{error}</p>{/if}

    <button
      class="flex w-full items-center justify-center gap-2 rounded-md bg-sky-600 px-3 py-2 font-medium hover:bg-sky-500 disabled:opacity-50"
      disabled={busy}
    >
      {#if useRecovery}<LifeBuoy size={16} />{:else}<KeyRound size={16} />{/if}
      {busy ? '登录中…' : '登录'}
    </button>
  </form>

  {#if canPasskey && !useRecovery}
    <button
      class="mt-3 flex w-full items-center justify-center gap-2 rounded-md border border-slate-700 px-3 py-2 font-medium hover:bg-slate-800 disabled:opacity-50"
      disabled={busy}
      onclick={withPasskey}
    >
      <Fingerprint size={16} />使用 Passkey 登录
    </button>
  {/if}

  <button
    class="mt-4 w-full text-center text-sm text-slate-400 hover:text-slate-200"
    disabled={busy}
    onclick={() => { useRecovery = !useRecovery; error = '' }}
  >
    {useRecovery ? '返回密码登录' : '忘记密码？使用恢复码登录'}
  </button>
</Card>
