// Talks to the Flask API. Every change request carries the CSRF token.
let csrf = null

async function getToken() {
  if (!csrf) {
    const r = await fetch('/api/auth/csrf', { credentials: 'same-origin' })
    csrf = (await r.json()).csrf_token
  }
  return csrf
}

export function resetCsrf() { csrf = null }

export async function api(method, url, body, { form = false, raw = false } = {}) {
  const opt = { method, credentials: 'same-origin', headers: {} }
  if (method !== 'GET') opt.headers['X-CSRFToken'] = await getToken()
  if (body !== undefined) {
    if (form) opt.body = body
    else { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body) }
  }
  let r
  try { r = await fetch(url, opt) } catch { throw new Error('Cannot reach the server. Check your connection.') }
  if (raw && r.ok) return r
  let data = null
  try { data = await r.json() } catch { /* not JSON */ }
  if (!r.ok) {
    if (r.status === 400 && /token/i.test(data?.error || '')) csrf = null
    const e = new Error(data?.error || `Request failed (${r.status})`)
    e.status = r.status
    throw e
  }
  return data
}

export const get = (u) => api('GET', u)
export const post = (u, b) => api('POST', u, b)
export const patch = (u, b) => api('PATCH', u, b)
export const put = (u, b) => api('PUT', u, b)
export const del = (u) => api('DELETE', u)
export const upload = (u, formData) => api('POST', u, formData, { form: true })

export async function download(url, filename) {
  const r = await api('GET', url, undefined, { raw: true })
  const blob = await r.blob()
  saveBlob(blob, filename)
}

export function saveBlob(blob, filename) {
  const a = document.createElement('a')
  a.href = URL.createObjectURL(blob)
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(a.href), 1000)
}

export async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true } catch { return false }
}
