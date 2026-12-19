import { api } from './api'

export type Viewer = {
  username: string
  enabled: boolean
  sources: string[]
  revision: string
  must_change_password: boolean
  sessions: number
  created_at: number
}

export type Accounts = { accounts: Viewer[]; limit: number; can_edit: boolean }
export type Action =
  | { kind: 'create'; initial_password: string; sources: string[] }
  | { kind: 'sources'; revision: string; sources: string[] }
  | { kind: 'set_enabled'; revision: string; enabled: boolean }
  | { kind: 'reset'; revision: string; initial_password: string }
  | { kind: 'delete'; revision: string; confirm_name: string }

const path = '/api/auth/accounts'
export const list = () => api<Accounts>('GET',path)
export const update = (username:string, action:Action, password:string) =>
  api<{ok:boolean}>('POST',path,{username,action,password})
