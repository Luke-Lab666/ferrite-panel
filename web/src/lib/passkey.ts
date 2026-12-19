// Passkey（WebAuthn）：浏览器一侧的格式转换与接口调用。
// 服务器给的选项里二进制字段都是 base64url 字符串，浏览器要的是 ArrayBuffer，回传时再转回来。
import { api } from './api'

export type PasskeyItem = { id: number; name: string; rp_id: string; created_at: number; last_used_at: number | null }
export type PasskeyList = { passkeys: PasskeyItem[]; rp_id: string | null; origin: string | null; usable_here: boolean }

function fromB64(s: string): ArrayBuffer {
  const b = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4))
  const out = new Uint8Array(b.length)
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i)
  return out.buffer
}

function toB64(buf: ArrayBuffer | null | undefined): string | undefined {
  if (!buf) return undefined
  let s = ''
  for (const c of new Uint8Array(buf)) s += String.fromCharCode(c)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** 仅在 HTTPS 域名下展示入口。具体域名和端口由服务端核对。 */
export function supported(): boolean {
  const host = location.hostname
  return window.isSecureContext && location.protocol === 'https:' && host.includes('.') &&
    !host.includes(':') && !/\.\d+$/.test(host) && typeof window.PublicKeyCredential === 'function'
}

/** 浏览器支不支持“在用户名输入框里自动提示 Passkey” */
export async function conditionalSupported(): Promise<boolean> {
  const pkc = window.PublicKeyCredential as unknown as { isConditionalMediationAvailable?: () => Promise<boolean> }
  return supported() && !!pkc.isConditionalMediationAvailable && (await pkc.isConditionalMediationAvailable())
}

type B64Cred = { id: string; type?: string; transports?: string[] }
const credList = (l?: B64Cred[]) => l?.map((c) => ({ ...c, id: fromB64(c.id) })) as PublicKeyCredentialDescriptor[] | undefined

function credBase(c: PublicKeyCredential) {
  return { id: c.id, rawId: toB64(c.rawId), type: c.type, extensions: c.getClientExtensionResults() }
}

export const list = () => api<PasskeyList>('GET', '/api/auth/passkeys')
export const rename = (id: number, name: string) => api<null>('POST', `/api/auth/passkeys/${id}/rename`, { name })
export const revoke = (id: number) => api<null>('DELETE', `/api/auth/passkeys/${id}`)

/** 绑定一个新的 Passkey：先复核密码，再让设备生成密钥 */
export async function register(name: string, password: string): Promise<PasskeyItem> {
  const start = await api<{ ceremony: string; options: { publicKey: Record<string, any> } }>('POST', '/api/auth/passkeys/register/start', { name, password })
  const pk = start.options.publicKey
  const publicKey: PublicKeyCredentialCreationOptions = {
    ...pk,
    challenge: fromB64(pk.challenge),
    user: { ...pk.user, id: fromB64(pk.user.id) },
    excludeCredentials: credList(pk.excludeCredentials),
  } as PublicKeyCredentialCreationOptions
  const cred = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null
  if (!cred) throw new Error('没有创建 Passkey')
  const r = cred.response as AuthenticatorAttestationResponse
  const credential = {
    ...credBase(cred),
    response: {
      attestationObject: toB64(r.attestationObject),
      clientDataJSON: toB64(r.clientDataJSON),
      transports: typeof r.getTransports === 'function' ? r.getTransports() : undefined,
    },
  }
  return api<PasskeyItem>('POST', '/api/auth/passkeys/register/finish', { ceremony: start.ceremony, credential })
}

/** 用 Passkey 登录。`conditional` = 在用户名输入框的自动填充里提示（不弹窗），可用 signal 取消 */
export async function login(conditional = false, signal?: AbortSignal): Promise<void> {
  const start = await api<{ ceremony: string; options: { publicKey: Record<string, any> } }>('POST', '/api/auth/passkey/login/start')
  signal?.throwIfAborted()
  const pk = start.options.publicKey
  const publicKey = { ...pk, challenge: fromB64(pk.challenge), allowCredentials: credList(pk.allowCredentials) } as PublicKeyCredentialRequestOptions
  const cred = (await navigator.credentials.get({
    publicKey,
    signal,
    ...(conditional ? { mediation: 'conditional' as CredentialMediationRequirement } : {}),
  })) as PublicKeyCredential | null
  signal?.throwIfAborted()
  if (!cred) throw new Error('没有选择 Passkey')
  const r = cred.response as AuthenticatorAssertionResponse
  const credential = {
    ...credBase(cred),
    response: {
      authenticatorData: toB64(r.authenticatorData),
      clientDataJSON: toB64(r.clientDataJSON),
      signature: toB64(r.signature),
      userHandle: toB64(r.userHandle),
    },
  }
  await api('POST', '/api/auth/passkey/login/finish', { ceremony: start.ceremony, credential })
}

/** 浏览器报的错翻成人话 */
export function explain(e: unknown): string {
  if (e instanceof DOMException) {
    if (e.name === 'NotAllowedError') return '已取消，或者超时了'
    if (e.name === 'InvalidStateError') return '这台设备上已经有这个面板的 Passkey 了'
    if (e.name === 'SecurityError') return '当前地址不能用 Passkey：请用 https://域名 打开面板（不能用 IP）'
    if (e.name === 'AbortError') return ''
    return `${e.name}：${e.message}`
  }
  return e instanceof Error ? e.message : String(e)
}
