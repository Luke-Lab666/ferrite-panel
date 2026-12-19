<script lang="ts">
  import { Copy, Eye, EyeOff, KeyRound, LockKeyhole } from '@lucide/svelte'
  import { canKeep, keyProblem, lengths, type Device } from './bark'

  let { device = $bindable(), previous, secure }: {
    device: Device
    previous?: Device
    secure: boolean
  } = $props()
  let visible = $state(false)
  let generated = $state(false)
  let failure = $state('')
  let copied = $state(false)
  const kept = $derived(canKeep(device,previous))
  const encryption = $derived(device.encryption)
  const length = $derived(encryption ? lengths[encryption.algorithm] : 0)
  const problem = $derived(keyProblem(device,previous))

  function toggle(enabled: boolean) {
    visible = generated = copied = false
    failure = ''
    if (enabled) {
      device.encryption = { algorithm:previous?.encryption?.algorithm ?? 'AES256',
        mode:previous?.encryption?.mode ?? 'GCM', encryption_key:'' }
    } else {
      delete device.encryption
    }
  }
  function resetKey() {
    visible = generated = copied = false
    failure = ''
    if (device.encryption) device.encryption.encryption_key = ''
  }
  async function copyKey() {
    const key = device.encryption?.encryption_key
    if (!secure || !key || problem) return
    try {
      await navigator.clipboard.writeText(key)
      copied = device.encryption?.encryption_key === key
      failure = ''
    } catch {
      failure = '无法访问剪贴板，请显示密钥后手动复制。'
    }
  }

  // 只在当前浏览器生成，保存前由用户同步到对应的 Bark 客户端。
  function generate() {
    if (!secure || !device.encryption) return
    copied = false
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
    try {
      const bytes = crypto.getRandomValues(new Uint8Array(length))
      device.encryption.encryption_key = Array.from(bytes,b=>alphabet[b & 63]).join('')
      bytes.fill(0)
      generated = true
      visible = false
      failure = ''
    } catch {
      failure = '浏览器无法生成安全随机数，请自行填写。'
    }
  }
</script>

<fieldset class="encryption" disabled={!secure}>
  <legend><LockKeyhole size={16}/>推送加密</legend>
  <label class="switch">
    <input type="checkbox" checked={!!encryption} onchange={e=>toggle(e.currentTarget.checked)}/>
    加密此设备的通知内容
  </label>
  {#if encryption && device.encryption}
    <p class="dim">在 iPhone 的 Bark → 推送加密 → 加密设置中，使用相同的算法、模式和加密密钥。</p>
    <div class="options">
      <label>加密算法
        <select class="control" bind:value={device.encryption.algorithm} onchange={resetKey}>
          {#each Object.entries(lengths) as [algo,size]}
            <option value={algo}>{algo} · {size} 字节</option>
          {/each}
        </select>
      </label>
      <label>加密模式
        <select class="control" bind:value={device.encryption.mode} onchange={resetKey}>
          <option value="GCM">GCM（推荐）</option>
          <option value="CBC">CBC</option>
          <option value="ECB">ECB（旧版兼容）</option>
        </select>
      </label>
      <div class="padding">填充方式<strong>{encryption.mode==='GCM'?'noPadding':'pkcs7'}</strong></div>
    </div>
    {#if encryption.mode==='ECB'}
      <p class="attention">ECB 不使用 IV，会暴露重复内容的规律，且不校验消息完整性。新设备建议选 GCM。</p>
    {:else}
      <p class="dim">每次发送自动生成 {encryption.mode==='GCM'?12:16} 位随机 IV，无需填写。
        {#if encryption.mode==='CBC'}CBC 不校验消息完整性。{/if}
      </p>
    {/if}
    <div class="key-area">
      <label>加密密钥
        <span class="secret">
          <input aria-label="加密密钥" type={visible?'text':'password'} bind:value={device.encryption.encryption_key}
            autocomplete="new-password" autocapitalize="none" spellcheck="false" autocorrect="off"
            placeholder={kept?'已设置，留空保留':'与 Bark 中的 Key 一致'}
            aria-invalid={!!problem && !!encryption.encryption_key}
            oninput={()=>{generated=copied=false;failure=''}}/>
        </span>
      </label>
      <div class="actions">
        <button type="button" class="icon-action" disabled={!encryption.encryption_key}
          aria-label={visible?'隐藏加密密钥':'显示加密密钥'} aria-pressed={visible} onclick={()=>visible=!visible}>
          {#if visible}<EyeOff size={17}/>{:else}<Eye size={17}/>{/if}
        </button>
        <button type="button" class="control" disabled={!encryption.encryption_key || !!problem} onclick={copyKey}>
          <Copy size={15}/>复制
        </button>
        <button type="button" class="control" onclick={generate}><KeyRound size={15}/>{generated?'重新生成':'随机生成'}</button>
      </div>
    </div>
    {#if failure}<p role="alert" class="negative">{failure}</p>{/if}
    {#if problem}<p class:negative={!!encryption.encryption_key} class="key-note">{problem}</p>{/if}
    {#if copied}
      <p class="attention" role="status">已复制到剪贴板。请在 Bark 中粘贴并保存，随后清理剪贴板。</p>
    {:else if generated}
      <p class="attention">已在浏览器生成。请先将密钥同步至手机，保存后无法回看。</p>
    {:else}
      <p class="dim">{kept?'已保存的密钥不会回显。更换设备 Key、算法或模式后需重填。':'请与设备 Key 分开设置，保存后无法回看。'}</p>
    {/if}
  {:else if previous?.encryption}
    <p class="attention">保存后将移除此设备的加密密钥，后续通知内容对 Bark 服务器可见。</p>
  {:else}
    <p class="dim">开启后，标题、正文、分组和可选地址只以密文发送。Bark 服务器仍需设备 Key 投递。</p>
  {/if}
</fieldset>

<style>
  .encryption { border-top:1px solid var(--line); min-width:0; display:grid; grid-template-columns:minmax(0,1fr); gap:var(--s3); padding-top:var(--s4); }
  legend,.switch,.actions { display:flex; align-items:center; gap:var(--s2); }
  legend { color:var(--ink); font-weight:600; padding-right:var(--s3); }
  .options,.key-area { display:grid; gap:var(--s4); align-items:end; }
  .options { grid-template-columns:minmax(0,1.2fr) minmax(0,1fr) minmax(100px,.6fr); }
  .key-area { grid-template-columns:minmax(0,1fr) auto; gap:var(--s2); }
  .options label,.key-area label,.padding { display:grid; grid-template-columns:minmax(0,1fr); gap:var(--s2); font-size:var(--sm); }
  .padding strong { display:flex; align-items:center; min-height:var(--control-height); font:var(--sm)/1.5 var(--mono); }
  .secret input { font:var(--sm)/1.5 var(--mono); width:100%; min-height:var(--control-height); border:1px solid var(--line); border-radius:var(--radius); padding:var(--s2) var(--s3); }
  .key-note:not(.negative) { color:var(--dim); }
  .key-note,.attention,.negative { font-size:var(--sm); }
  button:disabled { opacity:.45; }
  @media(max-width:900px) {
    .options { grid-template-columns:repeat(2,minmax(0,1fr)); }
    .padding { grid-column:1/-1; display:flex; gap:var(--s4); align-items:center; }
    .padding strong { min-height:0; }
  }
  @media(max-width:760px) {
    .secret input { font-size:1rem; }
    .key-area { grid-template-columns:minmax(0,1fr); }
    .actions { justify-content:flex-end; }
  }
  @media(max-width:380px) { .actions { flex-wrap:wrap; } }
  @media(max-width:520px) { .options { grid-template-columns:minmax(0,1fr); } }
</style>
