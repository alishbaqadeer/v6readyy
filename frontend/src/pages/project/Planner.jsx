import React, { useEffect, useState } from 'react'
import { del, download, get, post } from '../../lib/api.js'
import { checkAddr } from '../../lib/cidr.js'
import { Empty, ErrorBox, Note, Spinner } from '../../components/ui.jsx'

export default function Planner({ id, project, setProject }) {
  const [data, setData] = useState(null)
  const [prefix, setPrefix] = useState(project.site_prefix || '')
  const [stride, setStride] = useState(project.plan_stride || 16)
  const [extra, setExtra] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)

  const load = () => get(`/api/projects/${id}/plan`).then(setData).catch(setError)
  useEffect(() => { load() }, [id])   // eslint-disable-line react-hooks/exhaustive-deps

  const prefixErr = prefix.trim() ? (checkAddr(prefix, 6) || (!prefix.includes('/') ? 'Add the prefix length, e.g. /48' : null)) : null
  async function run(e) {
    e.preventDefault()
    setBusy(true); setError(null)
    try {
      const r = await post(`/api/projects/${id}/plan`, { site_prefix: prefix.trim(), stride: Number(stride),
        extra_subnets: extra.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#')) })
      setProject({ ...project, site_prefix: r.site_prefix, plan_stride: r.stride })
      setExtra('')
      await load()
    } catch (err) { setError(err) } finally { setBusy(false) }
  }
  async function release(a) {
    if (!window.confirm(`Release ${a.ipv6 || a.subnet_id} (assigned to ${a.ipv4})? Its subnet ID may be given to another subnet later.`)) return
    try { await del(`/api/projects/${id}/plan/${a.id}`); await load() } catch (err) { setError(err) }
  }

  return (
    <div>
      <form className="card" onSubmit={run}>
        <h3>Dual-stack plan</h3>
        <p className="muted small">Each IPv4 subnet gets its own IPv6 /64 from your site prefix. Assignments are saved, so they stay the same on
          every run; /64s already configured on your devices are kept. Subnet ID 0 is reserved for infrastructure.</p>
        <div className="grid3">
          <div><label htmlFor="sp">IPv6 site prefix (/32 to /64)</label>
            <input id="sp" className={`input mono ${prefixErr ? 'invalid' : ''}`} value={prefix} maxLength={60}
              placeholder="2001:db8:1000::/48" onChange={(e) => setPrefix(e.target.value)} />
            {prefixErr && <div className="er small">{prefixErr}</div>}</div>
          <div><label htmlFor="st">Room for growth</label>
            <select id="st" className="input" value={stride} onChange={(e) => setStride(e.target.value)}>
              {(data?.strides || [1, 2, 4, 8, 16, 32, 64, 256]).map((s) => <option key={s} value={s}>{s === 1 ? 'none (consecutive)' : `${s - 1} spare /64s after each subnet`}</option>)}
            </select></div>
          <div><label htmlFor="ex">Extra IPv4 subnets (optional)</label>
            <textarea id="ex" className="input mono" rows={2} value={extra} placeholder="Future VoIP, 10.50.0.0/24" onChange={(e) => setExtra(e.target.value)} /></div>
        </div>
        <div className="row between">
          <span className="muted small">Growth applies to new assignments; existing ones never move.</span>
          <button className="btn" disabled={busy || !!prefixErr || !prefix.trim()}>{busy ? 'Planning…' : 'Assign /64s'}</button>
        </div>
      </form>
      <ErrorBox error={error} />
      {!data ? <Spinner /> : data.assignments.length === 0 ? (
        <Empty icon="▦" title="No assignments yet">Set a site prefix and click "Assign /64s". IPv4 subnets come from the latest scan plus any extra subnets you list.
          {data.unplanned.length > 0 && <> {data.unplanned.length} subnet(s) are waiting.</>}</Empty>
      ) : (
        <div className="card">
          <div className="row between">
            <h3>Assignments ({data.assignments.length})</h3>
            <button className="btn small" onClick={() => download(`/api/projects/${id}/plan.csv`, `v6ready-plan-${id}.csv`).catch(setError)}>⬇ Export CSV</button>
          </div>
          {data.unplanned.length > 0 && <Note kind="warn">{data.unplanned.length} subnet(s) from the latest scan have no /64 yet: {data.unplanned.map((u) => u.ipv4).join(', ')}. Click "Assign /64s".</Note>}
          <div className="table-scroll">
            <table className="tbl">
              <thead><tr><th>Name</th><th>IPv4 subnet</th><th>Subnet ID</th><th>IPv6 /64</th><th>Router address</th><th>In latest scan</th><th /></tr></thead>
              <tbody>{data.assignments.map((a) => (
                <tr key={a.id}>
                  <td>{a.name}</td><td className="mono">{a.ipv4}</td><td className="mono">{a.subnet_id}</td>
                  <td className="mono">{a.ipv6 || <span className="muted">set a prefix</span>}</td><td className="mono small">{a.router}</td>
                  <td>{a.in_latest_scan ? 'yes' : <span className="muted">no (kept reserved)</span>}</td>
                  <td><button className="btn small ghost" onClick={() => release(a)}>Release</button></td>
                </tr>))}
              </tbody>
            </table>
          </div>
          <p className="muted small">Each /64 holds 2^64 addresses, so host counts only matter on the IPv4 side. Renumbering (a new site prefix) keeps every subnet ID.</p>
        </div>
      )}
    </div>
  )
}
