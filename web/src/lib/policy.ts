import { api } from './api'
import type { Check, PendingInfo, LastOutcome } from './wan'
export type Window = { days: number; start: number; end: number }
export type Action = 'notify' | 'block' | { limit: { mbps: number } }
export type Quota = { monthly: boolean; mib: number; action: Action }
export type Rule = { mac: string; up: number; down: number; window: Window|null; quota: Quota|null }
export type Config = { wan: string; rules: Rule[]; cake_mbps: number }
export type Draft = { revision: string|null; config: Config }
export type Snapshot = {
  draft: Draft
  live: { config: Config; queue: string; active: boolean; simulated: boolean }
  protected: boolean
  server_now_ms: number
  pending: PendingInfo|null
  other_pending: string|null
  warning: boolean
  last: LastOutcome|null
  effects: {blocked:boolean; up:number; down:number}[]
  exceeded: string[]|null
}
export type Summary = Omit<Config, 'rules'> & {rules:(Omit<Rule,'mac'> & {device:string})[]}
export type Preview = {id:string|null; before: Summary; after: Summary; checks: Check[]; exceeded: number}
const base = '/api/policy/'
export const status = () => api<Snapshot>('GET',base+'status')
export const save = (body:Draft) => api<Draft>('POST',base+'save',body)
export const preview = (revision:string) => api<Preview>('POST',base+'preview',{revision})
export const apply = (preview_id:string,password:string) => api<{status:string;message?:string;rolled_back?:boolean}>(
  'POST',base+'apply',{preview_id,password,acknowledge:true})
export const decide = (change_id:number,keep:boolean) => api('POST',base+(keep?'confirm':'rollback-now'),{change_id})
export const minutes = (s:string) => s ? Number(s.slice(0,2))*60+Number(s.slice(3,5)) : -1
export const clock = (n:number) => n<0?'':String(Math.floor(n/60)).padStart(2,'0')+':'+String(n%60).padStart(2,'0')
export const days = ['一','二','三','四','五','六','日']
export function describe(r:Omit<Rule,'mac'>) {
  const fields=[]
  if(r.up) fields.push('上传 '+r.up+' Mbps')
  if(r.down) fields.push('下载 '+r.down+' Mbps')
  if(r.quota){
    const q=r.quota
    fields.push((q.monthly?'每月':'每日')+q.mib+' MiB，超额'+(q.action==='notify'?'提醒':q.action==='block'?'断网':'限至 '+q.action.limit.mbps+' Mbps'))
  }
  if(r.window){
    const w=r.window
    fields.push((w.days===127?'每天':'周'+days.filter((_,i)=>w.days&(1<<i)).join('、'))+' '+clock(w.start)+' 至 '+(w.start>w.end?'次日 ':'')+clock(w.end)+' 禁网')
  }
  return fields.join(' · ')||'未配置'
}
