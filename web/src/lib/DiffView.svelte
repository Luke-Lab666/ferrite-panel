<script lang="ts">
  import type { FileDiff } from './wan'

  // 统一 diff 展示：新增绿色、删除红色、位置行蓝色
  let { diffs }: { diffs: FileDiff[] } = $props()

  const TITLES: Record<string, string> = {
    network: 'systemd-networkd 配置（/etc/systemd/network/10-ferrite-wan.network）',
    ppp_peer: 'PPPoE 拨号配置（/etc/ppp/peers/ferrite-wan，密码已打码）',
    netdev: '网桥 br-lan（/etc/systemd/network/20-ferrite-lan.netdev）',
    bridge_network: '网桥地址（/etc/systemd/network/21-ferrite-lan-bridge.network）',
    ports_network: '网口挂到网桥（/etc/systemd/network/22-ferrite-lan-ports.network）',
    dnsmasq: 'DHCP 服务（/etc/ferrite/dnsmasq-lan.conf）',
    firewall: '防火墙规则（/etc/ferrite/firewall.nft）',
    dns: 'DNS 服务（/etc/ferrite/dnsmasq-dns.conf）',
    dns_fallback: '备用上游 DNS（/etc/ferrite/dns-fallback.conf）',
    journald: '系统日志占用上限（/etc/systemd/journald.conf.d/90-ferrite.conf）',
  }

  function cls(line: string): string {
    if (line.startsWith('+++') || line.startsWith('---')) return 'text-slate-500'
    if (line.startsWith('+')) return 'bg-emerald-950/60 text-emerald-300'
    if (line.startsWith('-')) return 'bg-red-950/60 text-red-300'
    if (line.startsWith('@@')) return 'text-sky-400'
    return 'text-slate-400'
  }
</script>

{#if diffs.length === 0}
  <p class="text-sm text-slate-400">与当前已生效的配置相比没有变化。</p>
{:else}
  <div class="space-y-3">
    {#each diffs as d (d.file)}
      <div>
        <p class="mb-1 text-xs text-slate-400">{TITLES[d.file] ?? d.file}</p>
        <pre class="whitespace-pre-wrap break-all rounded-md border border-slate-800 bg-slate-950 py-2 text-xs leading-5">{#each d.diff.split('\n') as line, i (i)}<div class="px-3 {cls(line)}">{line || ' '}</div>{/each}</pre>
      </div>
    {/each}
  </div>
{/if}
