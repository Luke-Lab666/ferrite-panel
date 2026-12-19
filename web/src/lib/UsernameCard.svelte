<script lang="ts">
  import { UserRound } from '@lucide/svelte'
  import { ApiError } from './api'
  import { changeUsername, refresh } from './session.svelte'

  let { username }: { username: string } = $props()
  let editing = $state(false)
  let next = $state('')
  let password = $state('')
  let error = $state('')
  let busy = $state(false)
  const secure = location.protocol === 'https:' || ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname)
  const valid = $derived(/^[a-z][a-z0-9_-]{2,31}$/.test(next))
  const ready = $derived(secure && valid && next !== username && !!password && !busy)

  function cancel() {
    editing = false
    next = password = error = ''
  }

  async function save(event: SubmitEvent) {
    event.preventDefault()
    if (!ready) return
    busy = true
    error = ''
    try {
      await changeUsername(next, password)
    } catch (e) {
      error = e instanceof Error ? e.message : '修改失败，请重试。'
      if (e instanceof ApiError && e.status === 401) await refresh().catch(() => {})
    } finally {
      password = ''
      busy = false
    }
  }
</script>

<section class="surface padded" aria-label="管理员用户名">
  <div class="titlebar">
    <h2><UserRound size={18}/>管理员用户名</h2>
    {#if !editing}<button class="control" disabled={!secure} onclick={() => editing = true}>修改用户名</button>{/if}
  </div>
  <p class="dim">当前用户名　<strong>{username}</strong></p>
  {#if !secure}
    <p class="attention">请通过 HTTPS 或本机回环地址修改用户名。</p>
  {:else if editing}
    <form onsubmit={save}>
      <label>新用户名
        <input class="control" bind:value={next} required minlength="3" maxlength="32" autocomplete="off"
          autocapitalize="none" spellcheck="false" disabled={busy} aria-describedby="username-help"/>
      </label>
      <small id="username-help" class="dim">3～32 位，以小写字母开头，可包含小写字母、数字、下划线和短横线。</small>
      {#if next && !valid}<p class="attention">请按上方格式填写。</p>
      {:else if next === username}<p class="attention">请输入不同的用户名。</p>{/if}
      <label>当前管理员密码
        <input type="password" class="control" bind:value={password} required maxlength="512" autocomplete="current-password" disabled={busy}/>
      </label>
      <p class="dim">保存后，此管理员在所有设备上都会退出登录。密码、Passkey、恢复码和路由配置保持不变。</p>
      {#if error}<p class="negative" role="alert">{error}</p>{/if}
      <div class="actions">
        <button class="control primary" disabled={!ready}>{busy ? '正在保存…' : '保存并退出登录'}</button>
        <button type="button" class="control" disabled={busy} onclick={cancel}>取消</button>
      </div>
    </form>
  {/if}
</section>

<style>
  h2,.actions { display:flex; align-items:center; gap:var(--s2); flex-wrap:wrap; }
  form,label { display:grid; grid-template-columns:minmax(0,1fr); gap:var(--s2); }
  form,label,.titlebar+p,.actions { margin-top:var(--s3); }
  p,label { font-size:var(--sm); line-height:1.6; }
  input { width:100%; }
</style>
