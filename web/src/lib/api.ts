// 后端接口封装：统一处理 JSON 与错误

export class ApiError extends Error {
  status: number
  code: string
  constructor(status: number, code: string, message: string) {
    super(message)
    this.status = status
    this.code = code
  }
}

export async function api<T>(method: 'GET' | 'POST' | 'DELETE', path: string, body?: unknown): Promise<T> {
  let resp: Response
  try {
    resp = await fetch(path, {
      method,
      headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'same-origin',
    })
  } catch {
    throw new ApiError(0, 'network', '无法连接后端，请检查 panel 是否在运行')
  }
  const data = await resp.json().catch(() => null)
  if (!resp.ok) {
    throw new ApiError(resp.status, data?.error ?? 'unknown', data?.message ?? `请求失败（${resp.status}）`)
  }
  return data as T
}

export type Me = {
  role: 'admin' | 'viewer'
  username: string
  must_change_password: boolean
  recovery_codes_remaining: number
}
