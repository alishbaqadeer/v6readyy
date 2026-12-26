import React, { useState } from 'react'
import { del, patch } from '../../lib/api.js'
import { ErrorBox, Note } from '../../components/ui.jsx'

export default function Settings({ id, project, setProject, go }) {
  const [name, setName] = useState(project.name)
  const [desc, setDesc] = useState(project.description)
  const [routers, setRouters] = useState((project.approved_routers || []).join('\n'))
  const [confirm, setConfirm] = useState('')
  const [msg, setMsg] = useState(null)
  const [error, setError] = useState(null)

  async function save(e) {
    e.preventDefault()
    setError(null); setMsg(null)
    try {
      const r = await patch(`/api/projects/${id}`, { name, description: desc,
        approved_routers: routers.split(/[\s,]+/).filter(Boolean) })
      setProject(r.project)
      setRouters(r.project.approved_routers.join('\n'))
      setMsg('Saved.')
    } catch (err) { setError(err) }
  }
  async function remove() {
    try { await del(`/api/projects/${id}`); go('/') } catch (err) { setError(err) }
  }
  return (
    <div>
      <form className="card" onSubmit={save}>
        <h3>Project settings</h3>
        <label htmlFor="sn">Name</label>
        <input id="sn" className="input" value={name} maxLength={80} onChange={(e) => setName(e.target.value)} required />
        <label htmlFor="sd">Description</label>
        <textarea id="sd" className="input" rows={2} value={desc} maxLength={500} onChange={(e) => setDesc(e.target.value)} />
        <label htmlFor="ar">Approved routers (MAC or link-local address, one per line)</label>
        <textarea id="ar" className="input mono" rows={4} value={routers} placeholder={'00:1b:54:aa:00:01\nfe80::1'} onChange={(e) => setRouters(e.target.value)} />
        <p className="muted small">Router Advertisements from anything else are flagged in the Traffic tab.</p>
        <ErrorBox error={error} />
        {msg && <Note kind="ok">{msg}</Note>}
        <button className="btn">Save</button>
      </form>
      <div className="card danger">
        <h3>Delete project</h3>
        <p className="small">Deletes the project with all its scans, plan, tokens and traffic statistics. This cannot be undone.</p>
        <label htmlFor="cf">Type the project name to confirm</label>
        <div className="row">
          <input id="cf" className="input" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
          <button className="btn danger" disabled={confirm !== project.name} onClick={remove}>Delete project</button>
        </div>
      </div>
    </div>
  )
}
