<script lang="ts">
  import { CircleCheck, CircleMinus, CircleX } from '@lucide/svelte'
  import type { Check } from './wan'

  // 预检 / 健康检查结果列表：通过、失败、跳过（附原因）
  let { checks }: { checks: Check[] } = $props()
</script>

<ul class="space-y-2 text-sm">
  {#each checks as c, i (i)}
    <li class="flex gap-2">
      <span class="mt-0.5 shrink-0">
        {#if c.outcome === 'pass'}<CircleCheck size={16} class="text-emerald-400" />
        {:else if c.outcome === 'fail'}<CircleX size={16} class="text-red-400" />
        {:else}<CircleMinus size={16} class="text-slate-500" />{/if}
      </span>
      <div class="min-w-0">
        <p class={c.outcome === 'fail' ? 'text-red-300' : c.outcome === 'skipped' ? 'text-slate-400' : 'text-slate-200'}>
          {c.name}{#if c.outcome === 'skipped'}<span class="text-xs text-slate-500">（未执行）</span>{/if}
        </p>
        {#if c.detail}<p class="whitespace-pre-wrap break-words text-xs text-slate-500">{c.detail}</p>{/if}
      </div>
    </li>
  {/each}
</ul>
