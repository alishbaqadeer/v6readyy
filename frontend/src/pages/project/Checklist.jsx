import React, { useEffect, useRef, useState } from 'react'
import { get, put } from '../../lib/api.js'
import { ErrorBox, Spinner } from '../../components/ui.jsx'

export default function Checklist({ id }) {
  const [steps, setSteps] = useState(null)
  const [error, setError] = useState(null)
  const [saved, setSaved] = useState('')
  const timer = useRef(null)
  useEffect(() => { get(`/api/projects/${id}/checklist`).then((r) => setSteps(r.steps)).catch(setError) }, [id])

  function change(i, patch) {
    const next = steps.map((s, j) => (j === i ? { ...s, ...patch } : s))
    setSteps(next)
    setSaved('Saving…')
    clearTimeout(timer.current)
    timer.current = setTimeout(() => {
      put(`/api/projects/${id}/checklist`, { steps: next }).then(() => setSaved('Saved')).catch((e) => { setError(e); setSaved('') })
    }, 600)
  }
  if (error && !steps) return <ErrorBox error={error} />
  if (!steps) return <Spinner />
  const done = steps.filter((s) => s.done).length
  return (
    <div className="card">
      <div className="row between">
        <h3>Transition checklist</h3>
        <span className="muted small" aria-live="polite">{saved}</span>
      </div>
      <div className="progress" role="progressbar" aria-valuenow={done} aria-valuemin={0} aria-valuemax={steps.length}>
        <i style={{ width: `${(100 * done) / steps.length}%` }} /><span>{done} / {steps.length} done</span>
      </div>
      <ErrorBox error={error} />
      <ol className="steps">
        {steps.map((s, i) => (
          <li key={s.index} className={s.done ? 'done' : ''}>
            <label className="check">
              <input type="checkbox" checked={s.done} onChange={(e) => change(i, { done: e.target.checked })} />
              <span><b>{s.title}</b><br /><span className="muted small">{s.hint}</span></span>
            </label>
            <input className="input small" placeholder="Notes" maxLength={300} value={s.note} aria-label={`Notes for ${s.title}`}
              onChange={(e) => change(i, { note: e.target.value })} />
          </li>
        ))}
      </ol>
    </div>
  )
}
