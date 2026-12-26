import React, { useState } from 'react'
import { get, post } from '../lib/api.js'
import { Empty, ErrorBox, ScoreBadge, Spinner, useAsync } from '../components/ui.jsx'

export default function Dashboard({ go }) {
  const projects = useAsync(() => get('/api/projects').then((r) => r.projects), [])
  const [name, setName] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)

  async function create(e) {
    e.preventDefault()
    setBusy(true); setError(null)
    try {
      const r = await post('/api/projects', { name })
      go(`/p/${r.project.id}/import`)
    } catch (err) { setError(err) } finally { setBusy(false) }
  }
  async function demo() {
    setBusy(true); setError(null)
    try {
      const r = await post('/api/demo')
      go(`/p/${r.project.id}/overview`)
    } catch (err) { setError(err) } finally { setBusy(false) }
  }

  return (
    <div className="page">
      <div className="page-head">
        <h1>Projects</h1>
        <button className="btn accent" onClick={demo} disabled={busy}>▶ Load demo network</button>
      </div>
      <form className="card row" onSubmit={create}>
        <label className="sr-only" htmlFor="pn">Project name</label>
        <input id="pn" className="input" placeholder="New project name, e.g. Head office" value={name}
          maxLength={80} onChange={(e) => setName(e.target.value)} required />
        <button className="btn" disabled={busy || !name.trim()}>Create project</button>
      </form>
      <ErrorBox error={error || projects.error} onRetry={projects.error ? projects.reload : null} />
      {projects.loading ? <Spinner /> : projects.data && projects.data.length === 0 ? (
        <Empty icon="⌁" title="No projects yet"
          action={<button className="btn accent" onClick={demo} disabled={busy}>Load demo network</button>}>
          Create a project for each site or network, or load the demo to see every feature with sample data.
        </Empty>
      ) : (
        <div className="cards">
          {(projects.data || []).map((p) => (
            <a key={p.id} className="card project-card" href={`#/p/${p.id}/overview`}>
              <div className="pc-top">
                <h3>{p.name}</h3>
                <ScoreBadge score={p.latest_score} />
              </div>
              <p className="muted small">{p.description || 'No description'}</p>
              <div className="muted small">{p.scan_count} scan{p.scan_count === 1 ? '' : 's'} · created {new Date(p.created_at).toLocaleDateString()}</div>
            </a>
          ))}
        </div>
      )}
    </div>
  )
}
