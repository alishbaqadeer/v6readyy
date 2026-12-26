import React, { useEffect, useRef, useState } from 'react'
import { copyText } from '../lib/api.js'

export function ErrorBox({ error, onRetry }) {
  if (!error) return null
  return (
    <div className="alert err" role="alert">
      <b>Problem:</b> {String(error.message || error)}
      {onRetry && <button className="btn small ghost" onClick={onRetry}>Try again</button>}
    </div>
  )
}

export function Note({ kind = 'info', children }) {
  return <div className={`alert ${kind}`}>{children}</div>
}

export function Empty({ icon = '◌', title, children, action }) {
  return (
    <div className="empty">
      <div className="empty-icon" aria-hidden="true">{icon}</div>
      <h3>{title}</h3>
      {children && <p>{children}</p>}
      {action}
    </div>
  )
}

export function Spinner({ label = 'Loading' }) {
  return <div className="spinner" role="status"><span className="dot" />{label}…</div>
}

export function CopyButton({ text, label = 'Copy' }) {
  const [done, setDone] = useState(false)
  return (
    <button className="btn small ghost" type="button"
      onClick={async () => { setDone(await copyText(text)); setTimeout(() => setDone(false), 1500) }}>
      {done ? 'Copied ✓' : label}
    </button>
  )
}

export function StatusPill({ status }) {
  const label = { dual: 'Dual-stack', v4only: 'IPv4 only', v6only: 'IPv6 only', partial: 'Partial',
    down: 'Shut down', none: 'No address', unknown: 'Unknown' }[status] || status
  return <span className={`pill st-${status}`}>{label}</span>
}

export function ScoreBadge({ score }) {
  if (score === null || score === undefined) return <span className="score-badge na">—</span>
  const c = score >= 80 ? 'good' : score >= 50 ? 'mid' : 'bad'
  return <span className={`score-badge ${c}`}>{score}</span>
}

export function DropZone({ accept, maxBytes, onFile, label, hint }) {
  const [over, setOver] = useState(false)
  const [err, setErr] = useState(null)
  const input = useRef(null)
  function take(file) {
    setErr(null)
    if (!file) return
    if (maxBytes && file.size > maxBytes) { setErr(`File is larger than ${Math.round(maxBytes / 1048576)} MB.`); return }
    onFile(file)
  }
  return (
    <div className={`dropzone ${over ? 'over' : ''}`} tabIndex={0} role="button"
      onClick={() => input.current.click()}
      onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.current.click() } }}
      onDragOver={(e) => { e.preventDefault(); setOver(true) }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => { e.preventDefault(); setOver(false); take(e.dataTransfer.files[0]) }}>
      <input ref={input} type="file" accept={accept} hidden onChange={(e) => { take(e.target.files[0]); e.target.value = '' }} />
      <div className="dz-icon" aria-hidden="true">⇪</div>
      <div><b>{label}</b></div>
      <div className="muted small">{hint}</div>
      {err && <div className="er small">{err}</div>}
    </div>
  )
}

export function useAsync(fn, deps) {
  const [state, set] = useState({ loading: true, error: null, data: null })
  const reload = useRef(null)
  useEffect(() => {
    let live = true
    reload.current = () => {
      set((s) => ({ ...s, loading: true, error: null }))
      fn().then((data) => live && set({ loading: false, error: null, data }))
        .catch((error) => live && set({ loading: false, error, data: null }))
    }
    reload.current()
    return () => { live = false }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)
  return { ...state, reload: () => reload.current && reload.current() }
}
