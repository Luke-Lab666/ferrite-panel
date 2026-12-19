<script lang="ts">
  import { LifeBuoy } from '@lucide/svelte'
  import Field from './Field.svelte'
  import SessionsCard from './SessionsCard.svelte'
  import PasskeyCard from './PasskeyCard.svelte'
  import RecoveryCodes from './RecoveryCodes.svelte'
  import UsernameCard from './UsernameCard.svelte'
  import { changePassword, refresh, regenerateRecoveryCodes, session } from './session.svelte'

  const me = $derived(session.value.status === 'authed' ? session.value.me : null)

  let error = $state('')
  let oldPassword = $state('')
  let newPassword = $state('')
  let repeatPassword = $state('')
  let changing = $state(false)
  let busy = $state(false)
  let notice = $state('')
  let sessionsVersion = $state(0)

  function clearPassword() {
    oldPassword=newPassword=repeatPassword=''
    error=notice=''
    changing=false
  }

  async function updatePassword(e:SubmitEvent) {
    e.preventDefault()
    if (busy) return
    error=''
    if(newPassword!==repeatPassword){error='两次输入的新密码不一致';return}
    busy=true
    try {
      await changePassword(oldPassword,newPassword)
      clearPassword()
      notice='密码已修改，其他会话已退出。'
      sessionsVersion++
    }catch(e) {
      error=e instanceof Error?e.message:'修改失败'
      oldPassword=''
    }finally{busy=false}
  }

  // 重新生成恢复码
  let showRegen = $state(false)
  let password = $state('')
  let codes = $state<string[] | null>(null)

  async function regen(e: SubmitEvent) {
    e.preventDefault()
    error = ''
    try {
      codes = await regenerateRecoveryCodes(password)
      password = ''
    } catch (err) {
      error = err instanceof Error ? err.message : String(err)
    }
  }

  async function doneCodes() {
    codes = null
    showRegen = false
    await refresh()
  }
</script>

<div class="mx-auto max-w-2xl space-y-6 p-6">
  {#if me?.role==='admin'}
    <UsernameCard username={me.username}/>
  {/if}
  {#if me?.role==='viewer'}
    <div class="page-heading"><h1>账号安全</h1><span class="dim">只读账号</span></div>
    <section class="surface padded">
      <div class="titlebar"><h2>{me.username}</h2>
        {#if !changing}<button class="control" onclick={()=>{clearPassword();changing=true}}>修改密码</button>{/if}
      </div>
      <p class="dim mt-2">可查看主机、接口和实时流量。忘记密码时，请联系管理员重置。</p>
      {#if notice}<p class="mt-3 good" role="status">{notice}</p>{/if}
      {#if changing}
        <form class="mt-4 space-y-3" onsubmit={updatePassword}>
          <Field label="当前密码" type="password" bind:value={oldPassword} autocomplete="current-password"/>
          <Field label="新密码（至少 10 位）" type="password" bind:value={newPassword} autocomplete="new-password"/>
          <Field label="再输一次新密码" type="password" bind:value={repeatPassword} autocomplete="new-password"/>
          {#if error}<p role="alert" class="text-red-300">{error}</p>{/if}
          <div class="flex gap-2"><button class="control" disabled={busy}>保存新密码</button>
            <button type="button" class="control" disabled={busy} onclick={clearPassword}>取消</button>
          </div>
        </form>
      {/if}
    </section>
  {/if}
  {#key sessionsVersion}<SessionsCard />{/key}
  {#if me?.role==='admin'}
  <PasskeyCard />
  <section class="rounded-xl border border-slate-800 bg-slate-900 p-6">
    <h2 class="flex items-center gap-2 text-lg font-semibold"><LifeBuoy size={18} />账号恢复码</h2>
    <p class="mt-2 text-sm text-slate-400">
      剩余可用 <strong class="text-slate-100">{me?.recovery_codes_remaining ?? 0}</strong> 个。
      忘记密码时可以用恢复码登录。
    </p>

    {#if codes}
      <div class="mt-4"><RecoveryCodes {codes} onDone={doneCodes} /></div>
    {:else if showRegen}
      <form class="mt-4 space-y-3" onsubmit={regen}>
        <p class="text-sm text-amber-300">重新生成后，旧的恢复码会全部作废。</p>
        <Field label="输入当前密码确认" type="password" bind:value={password} autocomplete="current-password" />
        {#if error}<p class="rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert">{error}</p>{/if}
        <div class="flex gap-2">
          <button class="rounded-md bg-sky-600 px-3 py-2 text-sm font-medium hover:bg-sky-500">生成新恢复码</button>
          <button type="button" class="rounded-md border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800" onclick={() => { showRegen = false; error = '' }}>取消</button>
        </div>
      </form>
    {:else}
      <button class="mt-4 rounded-md border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800" onclick={() => (showRegen = true)}>
        重新生成恢复码
      </button>
    {/if}
  </section>
  {/if}
</div>
