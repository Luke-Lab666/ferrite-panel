<script lang="ts">
  import { ArrowLeft } from '@lucide/svelte'
  import { guide, modes, planIssue, type PortPlan } from './guide'
  import type { WanStatus } from './wan'

  let { target, status, interfaces, saved, blocked, edited, savedWan, fill }: {
    target:'wan'|'lan'
    status:WanStatus|null
    interfaces:string[]
    saved:boolean
    edited:boolean
    blocked:boolean
    savedWan?:string|null
    fill:(plan:PortPlan)=>void
  } = $props()
  const memory=guide()
  const plan=$derived(memory.plan)
  let filled=$state(false)
  const issue=$derived.by(()=>{
    if (!plan) return ''
    if (saved || status?.has_saved || status?.has_applied) return '已有配置，请在下方核对原设置。'
    if (edited) return '已手动选择网口，未覆盖当前输入。'
    if (blocked || !status?.agent_available || status.pending || status.other_pending || status.agent_busy || status.last?.clean===false)
      return '请先核对当前状态。'
    if (savedWan && plan.wan!==savedWan) return '已保存的上网口与规划不一致，请先核对。'
    return planIssue(plan,interfaces)
  })
</script>

{#if plan}
  <div class="suggestion">
    <a class="more-link" href="#setup/network"><ArrowLeft size={15}/>返回安装向导</a>
    {#if filled}
      <p class="dim" role="status">已填入规划。请核对其他字段及下方状态。</p>
    {:else if issue}
      <p class="dim">{issue}</p>
    {:else}
      <span>保留 {plan.management}，{target==='wan' ? plan.wan+' 使用 '+modes[plan.mode] : plan.lan.join('、')+' 加入 br-lan'}</span>
      <button class="control" onclick={()=>{if(plan&&!issue){fill(plan);filled=true}}}>填入规划</button>
    {/if}
  </div>
{/if}

<style>
  .suggestion { display:flex; align-items:center; flex-wrap:wrap; gap:var(--s3); padding-block:var(--s3); border-block:1px solid var(--rule); }
  .suggestion button { margin-left:auto; }
</style>
