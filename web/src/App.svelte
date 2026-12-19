<script lang="ts">
  import ChangePassword from './lib/ChangePassword.svelte'
  import Shell from './lib/Shell.svelte'
  import Login from './lib/Login.svelte'
  import { refresh, session } from './lib/session.svelte'

  let loadError = $state('')

  // 页面打开时先确认登录状态
  $effect(() => {
    refresh().catch((e) => (loadError = e instanceof Error ? e.message : String(e)))
  })
</script>

{#if loadError}
  <main class="flex min-h-screen items-center justify-center bg-slate-950 text-red-400">● {loadError}</main>
{:else if session.value.status === 'loading'}
  <main class="flex min-h-screen items-center justify-center bg-slate-950 text-slate-400">加载中…</main>
{:else if session.value.status === 'anon'}
  <Login />
{:else if session.value.me.must_change_password}
  <ChangePassword forced={true} />
{:else}
  <Shell />
{/if}
