import React, { useState } from 'react'
import Gauge from '../../components/Gauge.jsx'
import { Empty, ScoreBadge, StatusPill, useAsync } from '../../components/ui.jsx'
import { get } from '../../lib/api.js'

export function NoScan({ id }) {
  return (
    <Empty icon="⇪" title="No scans in this project yet"
      action={<a className="btn accent" href={`#/p/${id}/import`}>Import network data</a>}>
      Paste a Cisco running-config, upload a CSV or agent file, or enter devices by hand.
    </Empty>
  )
}

function Reasons({ reasons }) {
  if (!reasons.length) return <span className="ok small">No points lost</span>
  return (
    <ul className="reasons">
      {reasons.map((r, i) => (
        <li key={i}><span className="minus">−{r.points}</span> {r.message}
          {r.detail && <span className="mono muted small"> {r.detail}</span>}</li>
      ))}
    </ul>
  )
}

function DeviceRow({ d, inv }) {
  const [open, setOpen] = useState(false)
  const lost = d.reasons.reduce((a, r) => a + r.points, 0)
  return (
    <>
      <tr className="clickable" onClick={() => setOpen(!open)} aria-expanded={open}>
        <td><span className="caret">{open ? '▾' : '▸'}</span> <b>{d.name}</b> <span className="muted small">{d.kind}{d.observed ? ' · observed' : ''}</span></td>
        <td><StatusPill status={d.status} /></td>
        <td><ScoreBadge score={d.score} /></td>
        <td className="small">{d.observed ? 'Not scored: only seen in the neighbour table' :
          d.score === null ? 'No scored interfaces' :
            `${d.interfaces.filter((f) => f.reasons.length).length} interface issue(s)${lost ? `, −${lost} device-level` : ''}`}</td>
      </tr>
      {open && (
        <tr className="detail"><td colSpan={4}>
          {d.reasons.length > 0 && <><h4>Device-level</h4><Reasons reasons={d.reasons} /></>}
          <table className="tbl compact">
            <thead><tr><th>Interface</th><th>Addresses</th><th>Status</th><th>Score</th><th>Why</th></tr></thead>
            <tbody>
              {d.interfaces.map((f) => {
                const src = inv?.interfaces.find((x) => x.name === f.name)
                return (
                  <tr key={f.name}>
                    <td className="mono">{f.name}</td>
                    <td className="mono small">{src ? [...src.ipv4, ...src.ipv6].join(' ') || '—' : ''}</td>
                    <td><StatusPill status={f.status} /></td>
                    <td><ScoreBadge score={f.score} /></td>
                    <td>{f.score === null ? <span className="muted small">not scored</span> : <Reasons reasons={f.reasons} />}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
          {inv?.config_findings?.length > 0 && (
            <details><summary className="small">Original V6READY config check ({inv.config_findings.length})</summary>
              <ul className="small">{inv.config_findings.map((f, i) => <li key={i} className={f[0]}>{f[1] ? `Line ${f[1]}: ` : ''}{f[2]}</li>)}</ul>
            </details>
          )}
        </td></tr>
      )}
    </>
  )
}

export default function Overview({ id, scan }) {
  const rules = useAsync(() => get('/api/scoring/rules'), [])
  if (!scan) return <NoScan id={id} />
  const r = scan.results
  const invBy = Object.fromEntries(scan.inventory.devices.map((d) => [d.name, d]))
  const c = r.counts
  const scoredIf = c.dual + c.v4only + c.v6only
  return (
    <div className="overview">
      <div className="ov-top">
        <div className="card gauge-card">
          <Gauge value={r.score} />
          <p className="muted small center">{r.score === null ? 'Nothing to score in this scan.' : `${100 - r.score} points lost. See below for every reason.`}</p>
        </div>
        <div className="card stats">
          <div className="stat"><div className="stat-v">{c.devices}</div><div className="stat-k">devices</div></div>
          <div className="stat"><div className="stat-v ok">{c.dual}</div><div className="stat-k">dual-stack interfaces</div></div>
          <div className="stat"><div className="stat-v er">{c.v4only}</div><div className="stat-k">IPv4-only interfaces</div></div>
          <div className="stat"><div className="stat-v v6">{c.v6only}</div><div className="stat-k">IPv6-only interfaces</div></div>
          {scoredIf > 0 && (
            <div className="stackbar" aria-label="Interface protocol mix">
              <span className="seg-dual" style={{ flexGrow: c.dual }} />
              <span className="seg-v4" style={{ flexGrow: c.v4only }} />
              <span className="seg-v6" style={{ flexGrow: c.v6only }} />
            </div>
          )}
          {scan.redactions > 0 && <p className="small ok">🔒 {scan.redactions} secret line(s) were removed before saving.</p>}
        </div>
        <div className="card">
          <h3>Where the points went</h3>
          {r.contributions.length === 0 && r.project_reasons.length === 0
            ? <p className="ok">Nothing lost.</p>
            : (
              <ul className="contrib">
                {r.contributions.slice().sort((a, b) => b.points - a.points).map((x) => (
                  <li key={x.device}><span>{x.device}</span><span className="bar"><i style={{ width: `${Math.min(100, x.points / Math.max(1, 100 - (r.score ?? 0)) * 100)}%` }} /></span><b>−{x.points}</b></li>
                ))}
                {r.project_reasons.map((x, i) => <li key={i}><span>{x.detail}</span><span className="bar" /><b>−{x.points}</b></li>)}
              </ul>
            )}
          {r.project_deduction > 0 && <p className="small muted">Project-level deduction (overlapping subnets): −{r.project_deduction}</p>}
        </div>
      </div>
      <div className="card">
        <h3>Devices</h3>
        <div className="table-scroll">
          <table className="tbl">
            <thead><tr><th>Device</th><th>Status</th><th>Score</th><th>Summary</th></tr></thead>
            <tbody>{r.devices.map((d) => <DeviceRow key={d.name} d={d} inv={invBy[d.name]} />)}</tbody>
          </table>
        </div>
      </div>
      <details className="card">
        <summary><b>How the score is calculated</b></summary>
        <p className="small mono">{r.formula}</p>
        {rules.data && (
          <table className="tbl compact">
            <thead><tr><th>Level</th><th>Rule</th><th>Points</th><th>Meaning</th></tr></thead>
            <tbody>{rules.data.rules.map((x) => <tr key={x.code}><td>{x.scope}</td><td className="mono small">{x.code}</td><td>−{x.points}</td><td className="small">{x.message}</td></tr>)}</tbody>
          </table>
        )}
      </details>
    </div>
  )
}
