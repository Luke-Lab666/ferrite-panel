// 汇总只读接口，不请求外部站点、拉取容器详情或读取磁盘。
import { api } from './api'
import { getStatus as wan, type WanStatus } from './wan'
import { getStatus as lan, getLeaseCount } from './lan'
import { getStatus as firewall } from './firewall'
import { getStatus as ipv6 } from './ipv6'
import { getStatus as dns, getListeners, adminOrigin, type Listener } from './dns'
import { getStatus as ddns } from './ddns'
import { getStatus as tls } from './tls'
import { connectionSummary } from './tailscale'
import { status as guest } from './guest'
import { status as routing } from './routing'
import type { View } from './navigation'

type Runtime = {
  wan: null | {mode:'pppoe'|'dhcp'|'static'; default_matches:boolean|null; address:boolean|null; modem:'static'|'dhcp'|null; modem_address:boolean|null}
  lan: null | {members:number|null; members_match:boolean|null; address:boolean|null; dhcp:boolean}
  config_error: {wan:boolean; lan:boolean}
  exit: string|null
  route_read: boolean
  services: Record<string,string|null>
  traffic: {wan:string|null; fresh:boolean; storage_error:boolean; truncated:boolean}
  queue: null | {kind:'cake'|'none'|'other'; bps:number|null}
  policy?: {active:boolean; rules:number; cake_mbps:number; on_exit:boolean|null}
  notifications: {enabled:boolean; devices:number}
}
type Status = {label:string; detail:string; tone:'good'|'warn'|'plain'; external?:string}
const ok = (label:string,detail:string):Status => ({label,detail,tone:'good'})
const warn = (detail:string,label='需核对'):Status => ({label,detail,tone:'warn'})
const note = (label:string,detail:string):Status => ({label,detail,tone:'plain'})
const unknown = () => warn('本次未取得有效状态，稍后可重新读取。','暂不可用')

function compare(s: WanStatus): Status|undefined {
  if (s.pending) return warn('请在原设置页检查本次变更，超时会自动退回。','待确认')
  if (s.agent_busy) return warn('正在处理变更，请稍后刷新。','处理中')
  if (!s.agent_available) return unknown()
  if (s.has_saved && s.compared_with !== 'disk') return warn('仅有上次应用记录，未能核对系统文件。')
  if (s.unapplied_changes) return warn('草稿或当前版本生成的配置与系统文件不同。请打开预览核对差异。','配置有差异')
}

const service = (rt: Runtime|null, key:string) => rt?.services[key]
const modes = {pppoe:'PPPoE',dhcp:'DHCP',static:'静态 IP'}
async function internet(rt:Runtime|null) {
  const s=await wan()
  const issue=compare(s)
  if (issue) return issue
  if (!rt || rt.config_error.wan) return unknown()
  const w=rt.wan
  if (!w) return note('未配置',rt.exit ? '本机默认出口 '+rt.exit : '没有保存的 WAN 设置。')
  const detail=modes[w.mode]+' · '+(rt.exit ? '默认出口 '+rt.exit : rt.route_read?'未识别唯一默认出口':'默认出口未知')
  if (!w.default_matches || !w.address) return warn(detail+'。请检查出口与 IPv4 地址。')
  if (w.mode==='pppoe' && service(rt,'ferrite-pppoe')!=='active') return warn(detail+'。拨号服务未确认运行。')
  return ok('出口匹配',detail)
}
function modem(rt:Runtime|null) {
  if (!rt || rt.config_error.wan) return unknown()
  if (!rt.wan?.modem) return note('未设置','未在 PPPoE 物理口配置管理地址。')
  const detail=modes[rt.wan.modem]+' · 仅核对物理口地址，未访问光猫。'
  return rt.wan.modem_address ? ok('已取得地址',detail) : warn(detail)
}
async function local(rt:Runtime|null) {
  const s=await lan()
  const issue=compare(s)
  if (issue) return issue
  if (!rt || rt.config_error.lan) return unknown()
  if (!rt.lan) return note('未配置','没有保存的主网设置。')
  const {address,members,members_match}=rt.lan
  if (address==null || members_match==null) return unknown()
  if (!members_match || !address) return warn('br-lan 的地址或成员与面板设置不同。')
  return ok('网桥匹配','br-lan · '+members+' 个成员口，主网地址与配置一致。')
}
async function dhcp(rt:Runtime|null) {
  if (!rt || rt.config_error.lan) return unknown()
  if (!rt.lan?.dhcp) return note('未启用','已保存的配置未启用主网 DHCP。')
  if (service(rt,'ferrite-dnsmasq')!=='active') return warn('已设置 DHCP，未确认 dnsmasq 正在运行。')
  return ok('运行中','dnsmasq · '+await getLeaseCount()+' 条租约记录')
}
async function prefixes() {
  const s=await ipv6()
  const issue=compare(s)
  if (issue) return issue
  const v=s.ipv6
  if (!v) return unknown()
  if (!v.configured) return note('未启用','未在本机启用前缀委派。')
  const problems=[!v.delegated && '未取得委派前缀',!v.default_route && '无默认路由',!v.lan_prefixes.length && '主网无前缀',!v.radvd_running && '通告未运行'].filter(Boolean)
  return problems.length ? warn(problems.join('、')) : ok('通告正常','已取得委派前缀和默认路由，radvd 正在运行。')
}
async function resolver() {
  const s=await dns()
  const issue=compare(s)
  if (issue) return issue
  const l=await getListeners()
  const services={adguard_home:'AdGuard Home',dnsmasq:'dnsmasq',other:'其他服务'}
  const names=(k:Listener[])=>k.map(x=>services[x]).join('、')||'未检测到'
  const detail='UDP 53 · '+names(l.udp)+'　TCP 53 · '+names(l.tcp)
  const both=(v:Listener)=>l.udp.includes(v)&&l.tcp.includes(v)
  const listeners = new Set([...l.udp,...l.tcp])
  if (s.active) return both('dnsmasq') && listeners.size===1 ? ok('面板管理',detail) : warn(detail)
  if (!both('adguard_home')) return l.udp.length && l.tcp.length && listeners.size===1 ? note('外部监听',detail) : warn(detail)
  let saved=''
  try { saved=adminOrigin(localStorage.getItem('ferrite.adguard.origin')??'') } catch { /* 使用主机设置 */ }
  const state=listeners.size===1 ? note('原后台管理',detail) : warn(detail)
  return {...state,external:saved||adminOrigin(l.adguard_origin??'',true)}
}
async function filter() {
  const s=await firewall()
  if (s.active===false && !s.pending) return warn('内核中没有 Ferrite 防火墙表。')
  const issue=compare(s)
  if (issue) return {...issue,detail:(s.active?'现有规则仍在运行。':'')+issue.detail}
  if (!s.active) return unknown()
  return s.has_saved ? ok('文件一致','inet ferrite 表存在，规则文件与当前模板一致。') : note('已有规则','内核表存在，未保存面板草稿。')
}
function counters(rt:Runtime|null) {
  if (!rt) return unknown()
  const t=rt.traffic
  if (t.storage_error || t.truncated || !t.fresh) return warn('采样已过期、数据不完整或写入异常。请查看设备用量。')
  if (!t.wan) return note('未启用','未选择统计出口。')
  return t.wan===rt.exit ? ok('正在采样',t.wan+' · 统计出口与默认出口一致。') : warn('统计出口与当前默认出口未能对应。')
}
function policies(rt:Runtime|null) {
  const p=rt?.policy
  if (!p) return unknown()
  if (!p.rules) return note('未设置','没有生效的限速、配额或时段规则。')
  if (!p.active || !p.on_exit) return warn('策略未生效或出口不匹配，请在流量页检查。')
  return ok('已启用',p.rules+' 条设备规则 · 默认出口匹配。')
}
function shaping(rt:Runtime|null) {
  if (!rt?.queue || !rt.policy) return unknown()
  const {queue:q,policy:p}=rt
  const desc=q.kind==='cake'?'CAKE'+(q.bps?' · '+q.bps/1000000+' Mbps':''):q.kind==='none'?'无整形队列':'其他队列'
  if (p.cake_mbps) return p.active && p.on_exit && q.kind==='cake' && q.bps===p.cake_mbps*1000000
    ? ok('面板管理',desc) : warn(desc+' · 与受管整形配置不一致。')
  return note(q.kind==='none'?'未启用':'外部管理',desc+' · Ferrite 未接管出口队列。')
}
async function domains() {
  const entries=(await ddns()).entries.filter(e=>e.enabled)
  if (!entries.length) return note('未启用','没有启用的动态域名。')
  const families=entries.flatMap(e=>e.families)
  const detail=entries.length+' 条启用 · '+[...new Set(families.map(f=>f.family==='v4'?'A':'AAAA'))].join(' / ')
  // 自动检查拿不到地址时会保留上次结果，首次检查前则没有地址和说明。
  const missing=families.filter(f=>!f.addr && (f.addr_note || f.last))
  if (missing.length) {
    const types=[...new Set(missing.map(f=>f.family==='v4'?'IPv4':'IPv6'))].join('、')
    return warn(detail+' · 当前未取得 '+types+' 地址，请检查地址来源。')
  }
  if (families.some(f=>f.stopped||f.failures||f.last?.result==='failed')) return warn(detail+' · 有失败或暂停的记录。')
  return families.length && families.every(f=>f.last) ? ok('最近成功',detail) : note('已启用',detail+' · 等待检查结果')
}
async function https(rt:Runtime|null) {
  const t=await tls()
  if (t.pending) return warn('请在原页面检查 HTTPS 设置。','待确认')
  if (t.proxy_origin) {
    const nginx=service(rt,'nginx')
    if (nginx==='failed' || nginx==='inactive') return warn('nginx 已停止或启动失败，请核对 HTTPS 代理入口。')
    return nginx==='active' ? note('可信代理','nginx 正在运行，站点和证书由原服务管理。') : note('可信代理','代理入口已配置，未确认 nginx 的运行状态。')
  }
  return t.running ? ok('运行中','由 Ferrite 提供 HTTPS。') : note('未启用','未检测到本机 HTTPS 入口。')
}
type Item={key:View; name:string; check:(rt:Runtime|null)=>Status|Promise<Status>}
export const groups: {title:string;items:Item[]}[]=[
  {title:'网络接入',items:[
    {key:'wan',name:'互联网',check:internet},
    {key:'wan',name:'光猫管理',check:modem},
    {key:'lan',name:'主网网桥',check:local},
    {key:'lan',name:'地址分配',check:dhcp},
    {key:'ipv6',name:'IPv6',check:prefixes},
    {key:'dns',name:'DNS 监听',check:resolver},
  ]},
  {title:'转发与流量',items:[
    {key:'firewall',name:'防火墙',check:filter},
    {key:'traffic',name:'设备计数',check:counters},
    {key:'traffic',name:'出口队列',check:shaping},
    {key:'traffic',name:'设备策略',check:policies},
    {key:'guest',name:'访客网络',check:async()=>{
      const s=await guest()
      if (s.pending) return warn('请核对访客网络变更。','待确认')
      if (JSON.stringify(s.draft.config)!==JSON.stringify(s.live.config)) return warn('访客草稿与当前配置不同。','配置有差异')
      return s.live.active ? ok('已启用','访客网络已生效。') : s.live.config ? warn('访客网络未正常运行。') : note('未启用','未设置访客 VLAN。')
    }},
    {key:'routing',name:'静态与策略路由',check:async()=>{
      const s=await routing()
      if (s.pending) return warn('请核对路由变更。','待确认')
      if (JSON.stringify(s.draft.config)!==JSON.stringify(s.live.config)) return warn('路由草稿与当前配置不同。','配置有差异')
      const n=s.live.config.routes.length
      return !n ? note('未设置','没有额外的受管路由。') : s.live.active ? ok('已启用',n+' 条受管路由') : warn('未核实全部受管路由。')
    }},
  ]},
  {title:'服务与应用',items:[
    {key:'ddns',name:'动态 DNS',check:domains},
    {key:'tailscale',name:'Tailscale',check:async()=>{
      const {label,attention}=await connectionSummary()
      return attention
        ? warn('请核对本机官方客户端状态。',label) : note(label,'官方客户端 · 子网和出口偏好见详情。')
    }},
    {key:'https',name:'管理入口',check:https},
    {key:'bark',name:'Bark 通知',check:rt=>!rt?unknown():note(rt.notifications.enabled?'已启用':'未启用',rt.notifications.devices+' 台设备 · 未发送测试消息。')},
    {key:'apps',name:'Docker',check:rt=>{
      if (!rt) return unknown()
      if (service(rt,'docker')==='failed') return warn('Docker 服务启动失败。')
      return service(rt,'docker')==='active' ? ok('运行中','进入应用查看受管容器和外部只读容器。') : note('未检测到','未确认 Docker 服务运行，进入应用查看。')
    }},
    {key:'storage',name:'文件共享',check:rt=>{
      if (!rt) return unknown()
      const smb=service(rt,'smbd'), nas=service(rt,'ferrite-nas-smb')
      if (smb==='failed' || nas==='failed') return warn('共享服务启动失败，请核对服务和数据卷。')
      if (smb==='active') return note('外部服务','Samba 正在运行。外部共享由原服务管理。')
      return nas==='active' ? ok('面板管理','受管共享服务正在运行。') : note('未检测到','未检测到运行中的 Samba 服务。')
    }},
  ]},
]
export type Results = Record<string,Status>
export async function inspect(visible:()=>boolean, update:(name:string,s:Status)=>void) {
  const rt=await api<Runtime>('GET','/api/maintenance/router').catch(()=>null)
  const items=groups.flatMap(g=>g.items)
  // 限制并发，单项失败不阻塞其他模块。离开页面不再发新请求。
  async function worker() {
    while (visible()) {
      const item=items.shift()
      if (!item) return
      let status:Status
      try { status=await item.check(rt) } catch { status=unknown() }
      if (visible()) update(item.name,status)
    }
  }
  await Promise.all([worker(),worker()])
}
