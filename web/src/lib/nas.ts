import { api } from './api'
import type { Check, LastOutcome, PendingInfo, ChangeModule } from './wan'

export const modes = { off: '关闭', read: '只读', write: '读写' }
export type Config = {
  volume: string | null
  writable: boolean
  auto_mount: boolean
  idle_minutes: number
  files: keyof typeof modes
  user: string
  time_machine_gib: number
}
export const empty = (): Config => ({
  volume: null, writable: false, auto_mount: false, idle_minutes: 0,
  files: 'off', user: '', time_machine_gib: 0,
})
export type Volume = {
  name: string; disk: string; id: string; size: number; read_only: boolean; standby: boolean
}
type Draft = { revision: string | null; config: Config }
export type Status = {
  live: {
    config: Config; mounted: boolean; sharing: boolean; volumes: Volume[]; lan: string | null
    hdparm: boolean; samba: boolean; fruit: boolean; simulated: boolean
  }
  draft: Draft; pending: PendingInfo | null; other_pending: ChangeModule | null
  last: LastOutcome | null; protected: boolean; server_now_ms: number
}
export type Plan = { id: string | null; before: Config; after: Config; checks: Check[] }
type Result = { status: string; message?: string; rolled_back?: boolean; checks?: Check[] }
const base = '/api/nas/'
export const status = () => api<Status>('GET', base+'status')
export const save = (draft: Draft) => api<Draft>('POST', base+'save', draft)
export const preview = (revision: string) => api<Plan>('POST', base+'preview', {revision})
export const apply = (preview_id: string, password: string) =>
  api<Result>('POST',base+'apply',{preview_id,password,acknowledge:true})
export const decide = (change_id: number, keep: boolean) =>
  api('POST',base+(keep?'confirm':'rollback-now'),{change_id})
