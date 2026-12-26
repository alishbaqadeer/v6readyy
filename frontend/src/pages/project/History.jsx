import React, { useState } from 'react'
import { del, get } from '../../lib/api.js'
import { Empty, ErrorBox, ScoreBadge, StatusPill } from '../../components/ui.jsx'

function Spark({ scans }) {
  const pts = scans.slice().reverse().filter((s) => s.score !== null)
  if (pts.length < 2) return null
  const w = 240, h = 50
  const xy = pts.map((s, i) => `${(i / (pts.length - 1)) * w},${h - (s.score / 100) * h}`).join(' ')
  return <svg className="spark" viewBox={`-4 -4 ${w + 8} ${h + 8}`} role="img" aria-label="Score over time"><polyline points={xy} /></svg>
}

export default function History({ id, scans, scanId, setScanId, refresh }) {
  const [a, setA] = useState('')
  const [b, setB] = useState('')
  const [cmp, setCmp] = useState(null)
  const [error, setError] = useState(null)
  if (!scans || scans.length === 0) return <Empty icon="⏱" title="No scans yet">Each import is saved here so you can compare progress.</Empty>

  async function compare(e) {
    e.preventDefault()
    setError(null)
    try { setCmp(await get(`/api/projects/${id}/compare?a=${a}&b=${b}`)) } catch (err) { setError(err) }
  }
  async function remove(s) {
    if (!window.confirm(`Delete scan "${s.label || s.id}"?`)) return
    try { await del(`/api/projects/${id}/scans/${s.id}`); setCmp(null); await refresh(s.id === scanId) } catch (err) { setError(err) }
  }
  const opt = scans.map((s) => <option key={s.id} value={s.id}>{new Date(s.created_at).toLocaleString()} · {s.label || s.source} · {s.score ?? '—'}</option>)
  return (
    <div>
      <div className="card">
        <div className="row between"><h3>Scan history</h3><Spark scans={scans} /></div>
        <div className="table-scroll">
          <table className="tbl">
            <thead><tr><th>When</th><th>Label</th><th>Source</th><th>Score</th><th /></tr></thead>
            <tbody>{scans.map((s) => (
              <tr key={s.id} className={s.id === scanId ? 'row-sel' : ''}>
                <td className="small">{new Date(s.created_at).toLocaleString()}</td><td>{s.label}</td><td>{s.source}</td>
                <td><ScoreBadge score={s.score} /></td>
                <td className="nowrap">
                  <button className="btn small ghost" onClick={() => setScanId(s.id)} disabled={s.id === scanId}>{s.id === scanId ? 'Viewing' : 'View'}</button>
                  <button className="btn small ghost" onClick={() => remove(s)}>Delete</button>
                </td>
              </tr>))}
            </tbody>
          </table>
        </div>
      </div>
      <form className="card" onSubmit={compare}>
        <h3>Compare two scans</h3>
        <div className="grid3">
          <div><label htmlFor="ca">Before</label><select id="ca" className="input" value={a} onChange={(e) => setA(e.target.value)} required><option value="">Choose…</option>{opt}</select></div>
          <div><label htmlFor="cb">After</label><select id="cb" className="input" value={b} onChange={(e) => setB(e.target.value)} required><option value="">Choose…</option>{opt}</select></div>
          <div className="end"><button className="btn" disabled={!a || !b || a === b}>Compare</button></div>
        </div>
        <ErrorBox error={error} />
        {cmp && (
          <>
            <p className={`verdict ${cmp.score_delta > 0 ? 'good' : cmp.score_delta < 0 ? 'bad' : 'mid'}`}>
              Score {cmp.a.score ?? '—'} → {cmp.b.score ?? '—'} {cmp.score_delta !== null && `(${cmp.score_delta >= 0 ? '+' : ''}${cmp.score_delta})`}
            </p>
            {cmp.changes.length === 0 ? <p className="muted">No interface changed.</p> : (
              <div className="table-scroll">
                <table className="tbl compact">
                  <thead><tr><th>Device</th><th>Interface</th><th>Change</th><th>Before</th><th>After</th><th>Fixed</th><th>New</th></tr></thead>
                  <tbody>{cmp.changes.map((c, i) => (
                    <tr key={i}><td>{c.device}</td><td className="mono">{c.interface}</td><td>{c.change}</td>
                      <td>{c.before ? <><StatusPill status={c.before.status} /> {c.before.score ?? '—'}</> : '—'}</td>
                      <td>{c.after ? <><StatusPill status={c.after.status} /> {c.after.score ?? '—'}</> : '—'}</td>
                      <td className="ok small mono">{c.fixed.join(', ')}</td><td className="er small mono">{c.new.join(', ')}</td></tr>))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </form>
    </div>
  )
}
