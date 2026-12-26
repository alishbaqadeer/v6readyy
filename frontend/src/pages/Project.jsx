import React, { useEffect, useState } from 'react'
import { get } from '../lib/api.js'
import { ErrorBox, ScoreBadge, Spinner } from '../components/ui.jsx'
import Overview from './project/Overview.jsx'
import ImportTab from './project/ImportTab.jsx'
import MapTab from './project/MapTab.jsx'
import Planner from './project/Planner.jsx'
import Fixes from './project/Fixes.jsx'
import Traffic from './project/Traffic.jsx'
import Checklist from './project/Checklist.jsx'
import History from './project/History.jsx'
import Agent from './project/Agent.jsx'
import Settings from './project/Settings.jsx'

const TABS = [
  ['overview', 'Overview', Overview], ['import', 'Import', ImportTab], ['map', 'Map', MapTab],
  ['planner', 'Planner', Planner], ['fixes', 'Fixes', Fixes], ['traffic', 'Traffic', Traffic],
  ['checklist', 'Checklist', Checklist], ['history', 'History', History], ['agent', 'Agent', Agent],
  ['settings', 'Settings', Settings],
]

export default function Project({ id, tab, go }) {
  const [project, setProject] = useState(null)
  const [scans, setScans] = useState(null)
  const [scanId, setScanId] = useState(null)
  const [scan, setScan] = useState(null)
  const [error, setError] = useState(null)

  async function refresh(selectLatest = true) {
    setError(null)
    try {
      const [p, s] = await Promise.all([get(`/api/projects/${id}`), get(`/api/projects/${id}/scans`)])
      setProject(p.project)
      setScans(s.scans)
      if (selectLatest || !s.scans.some((x) => x.id === scanId)) setScanId(s.scans[0]?.id ?? null)
    } catch (e) {
      setError(e)
    }
  }
  useEffect(() => { refresh() }, [id])   // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (!scanId) { setScan(null); return }
    let live = true
    get(`/api/projects/${id}/scans/${scanId}`).then((r) => live && setScan(r.scan)).catch((e) => live && setError(e))
    return () => { live = false }
  }, [id, scanId])

  if (error && !project) return <div className="page"><ErrorBox error={error.status === 404 ? new Error('Project not found.') : error} onRetry={refresh} /></div>
  if (!project) return <div className="page"><Spinner /></div>
  const Current = (TABS.find((t) => t[0] === tab) || TABS[0])[2]
  const ctx = { id, project, setProject, scans, scan, scanId, setScanId, refresh, go }
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <a className="crumb" href="#/">Projects</a>
          <h1>{project.name} <ScoreBadge score={project.latest_score} /></h1>
          {scan && <p className="muted small">Viewing: {scan.label || `scan ${scan.id}`} · {new Date(scan.created_at).toLocaleString()}
            {scans && scans[0] && scan.id !== scans[0].id && <> · <button className="link" onClick={() => setScanId(scans[0].id)}>show latest</button></>}</p>}
        </div>
      </div>
      <nav className="tabs" role="tablist" aria-label="Project sections">
        {TABS.map(([key, label]) => (
          <a key={key} role="tab" aria-selected={tab === key || (!TABS.some((t) => t[0] === tab) && key === 'overview')}
            href={`#/p/${id}/${key}`}>{label}</a>
        ))}
      </nav>
      <ErrorBox error={error} />
      <Current {...ctx} />
    </div>
  )
}
