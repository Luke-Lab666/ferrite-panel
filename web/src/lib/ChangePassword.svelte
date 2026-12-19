<script lang="ts">
  import { ShieldCheck } from '@lucide/svelte'
  import Card from './Card.svelte'
  import Field from './Field.svelte'
  import RecoveryCodes from './RecoveryCodes.svelte'
  import { changePassword, logout, refresh } from './session.svelte'

  // forced=true 表示这是首次登录/恢复码登录后的强制改密码
  let { forced }: { forced: boolean } = $props()

  let current = $state('')
  let next = $state('')
  let confirm = $state('')
  let error = $state('')
  let busy = $state(false)
  let codes = $state<string[] | null>(null)

  // 首次管理员改密才会签发恢复码。已有账号、恢复码登录及只读账号沿用原流程。
  async function continueSetup() {
    if (busy) return
    busy = true
    try {
      history.replaceState(null, '', '#setup')
      await refresh()
    } catch {
      error = '登录状态暂时无法刷新，请重试。'
    } finally {
      busy = false
    }
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault()
    error = ''
    if (next !== confirm) {
      error = '两次输入的新密码不一致'
      return
    }
    busy = true
    try {
      const got = await changePassword(forced ? undefined : current, next)
      current = next = confirm = ''
      if (got) codes = got
      else await refresh()
    } catch (err) {
      error = err instanceof Error ? err.message : String(err)
    } finally {
      busy = false
    }
  }
</script>

{#if codes}
  <Card title="保存恢复码" subtitle="密码已修改">
    <RecoveryCodes {codes} onDone={continueSetup} />
    <p class="dim mt-3">继续后可打开安装向导，也可以跳过。不会自动更改网络。</p>
    {#if error}<p role="alert" class="negative mt-2">{error}</p>{/if}
  </Card>
{:else}
  <Card title="修改密码" subtitle={forced ? '继续之前必须先设置一个新密码' : ''}>
    <form class="space-y-4" onsubmit={submit}>
      {#if !forced}
        <Field label="当前密码" type="password" bind:value={current} autocomplete="current-password" />
      {/if}
      <Field label="新密码（至少 10 位）" type="password" bind:value={next} autocomplete="new-password" />
      <Field label="再输一次新密码" type="password" bind:value={confirm} autocomplete="new-password" />
      {#if error}<p class="rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert">{error}</p>{/if}
      <button class="flex w-full items-center justify-center gap-2 rounded-md bg-sky-600 px-3 py-2 font-medium hover:bg-sky-500 disabled:opacity-50" disabled={busy}>
        <ShieldCheck size={16} />{busy ? '提交中…' : '修改密码'}
      </button>
    </form>
    <button class="mt-4 w-full text-center text-sm text-slate-400 hover:text-slate-200" onclick={logout}>退出登录</button>
  </Card>
{/if}
