import { api } from './api'
import type { ChangeModule, Check, LastOutcome, PendingInfo } from './wan'

export type Config = {
  port: string
  vlan: number
  wan: string
  gateway: string
  prefix: number
  start: string
  end: string
  dns: string
}
export type Draft = { revision: string|null; config: Config|null }
export type Status = {
  draft: Draft
  live: { config: Config|null; ports: string[]; wan: string|null; simulated: boolean; active: boolean }
  pending: PendingInfo|null
  other_pending: ChangeModule|null
  last: LastOutcome|null
  protected: boolean
  server_now_ms: number
}
export type Preview = { id: string|null; before: Config|null; after: Config|null; checks: Check[] }
type Result = { status: string; message?: string; rolled_back?: boolean; checks?: Check[] }
const base = '/api/guest/'
export const status = () => api<Status>('GET', base+'status')
export const save = (draft: Draft) => api<Draft>('POST', base+'save', draft)
export const preview = (revision: string) => api<Preview>('POST', base+'preview', { revision })
export const apply = (preview_id: string, password: string) =>
  api<Result>('POST', base+'apply', { preview_id, password, acknowledge:true })
export const decide = (change_id: number, keep: boolean) =>
  api('POST', base+(keep?'confirm':'rollback-now'), { change_id })
