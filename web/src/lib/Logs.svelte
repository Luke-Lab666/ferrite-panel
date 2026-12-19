<script lang="ts">
  import AuditLog from './AuditLog.svelte'
  import JournaldCap from './JournaldCap.svelte'
  import SystemLog from './SystemLog.svelte'

  // 日志页：审计日志 / 系统日志 / 占用上限 三个子标签
  type Sub = 'audit' | 'system' | 'cap'
  let sub = $state<Sub>('audit')
  const subs: { id: Sub; label: string }[] = [
    { id: 'audit', label: '审计日志' },
    { id: 'system', label: '系统日志' },
    { id: 'cap', label: '占用上限' },
  ]
</script>

<div>
  <div class="page-heading"><h1>日志</h1></div>
  <div class="tab-strip" role="tablist" aria-label="日志类型">
    {#each subs as s (s.id)}
      <button role="tab" aria-selected={sub === s.id} onclick={() => (sub = s.id)}>{s.label}</button>
    {/each}
  </div>
  {#if sub === 'audit'}<AuditLog />{:else if sub === 'system'}<SystemLog />{:else}<JournaldCap />{/if}
</div>
