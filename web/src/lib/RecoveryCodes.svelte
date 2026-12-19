<script lang="ts">
  import { Copy, Download, Check } from '@lucide/svelte'
  // 恢复码展示：只显示这一次，提供复制和下载
  let { codes, onDone }: { codes: string[]; onDone: () => void } = $props()
  let copied = $state(false)
  let saved = $state(false)
  let copyError = $state(false)

  const text = () => codes.join('\n')

  async function copy() {
    try {
      await navigator.clipboard.writeText(text())
      copied = true
      copyError = false
    } catch {
      copyError = true
    }
  }

  function download() {
    const url = URL.createObjectURL(new Blob([`Ferrite 恢复码（每个只能用一次）\n\n${text()}\n`], { type: 'text/plain' }))
    const a = document.createElement('a')
    a.href = url
    a.download = 'ferrite-recovery-codes.txt'
    a.click()
    URL.revokeObjectURL(url)
    saved = true
  }
</script>

<p class="text-sm text-amber-300">
  请立即保存这些恢复码。它们<strong>只显示这一次</strong>，每个只能用一次。
  忘记密码时，可以用恢复码登录并重设密码。
</p>
<ul class="mt-4 grid grid-cols-[repeat(auto-fit,minmax(min(100%,8.5rem),1fr))] gap-2 rounded-md border border-slate-700 bg-slate-950 p-3 font-mono text-sm">
  {#each codes as c}<li>{c}</li>{/each}
</ul>
<div class="mt-3 flex gap-2">
  <button class="flex flex-1 items-center justify-center gap-1 rounded-md border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800" onclick={copy}>
    {#if copied}<Check size={16} />已复制{:else}<Copy size={16} />复制{/if}
  </button>
  <button class="flex flex-1 items-center justify-center gap-1 rounded-md border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800" onclick={download}>
    <Download size={16} />下载
  </button>
</div>
{#if copyError}<p role="alert" class="mt-2 text-sm text-amber-300">无法写入剪贴板，请下载恢复码。</p>{/if}
<button
  class="mt-4 w-full rounded-md bg-sky-600 px-3 py-2 font-medium hover:bg-sky-500 disabled:opacity-40"
  disabled={!copied && !saved}
  onclick={onDone}
>
  我已保存，继续
</button>
{#if !copied && !saved}<p class="mt-2 text-center text-xs text-slate-500">请先复制或下载</p>{/if}
