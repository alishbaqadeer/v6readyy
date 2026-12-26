import React, { useState } from 'react'
import { post, upload } from '../../lib/api.js'
import { checkAddr } from '../../lib/cidr.js'
import { DropZone, ErrorBox, Note } from '../../components/ui.jsx'

const FORMATS = [['auto', 'Detect automatically'], ['cisco', 'Cisco running-config'],
  ['brief', 'show ip / ipv6 interface brief'], ['csv', 'CSV'], ['json', 'JSON (agent output)']]
const KINDS = ['router', 'switch', 'firewall', 'server', 'host', 'other']

export default function ImportTab({ id, refresh, go }) {
  const [mode, setMode] = useState('paste')
  const [text, setText] = useState('')
  const [format, setFormat] = useState('auto')
  const [deviceName, setDeviceName] = useState('')
  const [label, setLabel] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const [done, setDone] = useState(null)

  async function finish(promise) {
    setBusy(true); setError(null); setDone(null)
    try {
      const r = await promise
      setDone(r.scan)
      await refresh(true)
    } catch (e) { setError(e) } finally { setBusy(false) }
  }
  const sendText = (e) => {
    e.preventDefault()
    finish(post(`/api/projects/${id}/import`, { text, format, device_name: deviceName, label }))
  }
  const sendFile = (file) => {
    const fd = new FormData()
    fd.append('file', file); fd.append('format', format); fd.append('device_name', deviceName); fd.append('label', label || file.name)
    finish(upload(`/api/projects/${id}/import`, fd))
  }

  return (
    <div className="card">
      <div className="seg" role="tablist">
        {[['paste', 'Paste text'], ['file', 'Upload file'], ['manual', 'Manual entry']].map(([k, l]) => (
          <button key={k} role="tab" aria-selected={mode === k} onClick={() => setMode(k)}>{l}</button>
        ))}
      </div>
      {mode !== 'manual' && (
        <div className="grid3">
          <div><label htmlFor="fmt">Format</label>
            <select id="fmt" className="input" value={format} onChange={(e) => setFormat(e.target.value)}>
              {FORMATS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
            </select></div>
          <div><label htmlFor="dn">Device name (optional)</label>
            <input id="dn" className="input" value={deviceName} maxLength={64} placeholder="from 'hostname' if empty" onChange={(e) => setDeviceName(e.target.value)} /></div>
          <div><label htmlFor="lb">Scan label (optional)</label>
            <input id="lb" className="input" value={label} maxLength={120} placeholder="e.g. Before maintenance" onChange={(e) => setLabel(e.target.value)} /></div>
        </div>
      )}
      {mode === 'paste' && (
        <form onSubmit={sendText}>
          <label htmlFor="txt">Paste a running-config, interface brief, CSV or JSON</label>
          <textarea id="txt" className="input mono" rows={14} spellCheck="false" value={text}
            onChange={(e) => setText(e.target.value)} placeholder={'hostname R1\n!\ninterface GigabitEthernet0/0\n ip address 192.168.10.1 255.255.255.0\n ipv6 address 2001:db8:10::1/64'} />
          <div className="row between">
            <span className="muted small">Max 1 MB. Passwords, keys and SNMP communities are removed before saving.</span>
            <button className="btn" disabled={busy || !text.trim()}>{busy ? 'Importing…' : 'Import'}</button>
          </div>
        </form>
      )}
      {mode === 'file' && (
        <DropZone accept=".cfg,.txt,.conf,.csv,.json,.log" maxBytes={1048576} onFile={sendFile}
          label={busy ? 'Importing…' : 'Drop a file here or click to choose'}
          hint=".cfg / .txt running-config or interface brief, .csv, or agent .json · max 1 MB" />
      )}
      {mode === 'manual' && <Manual id={id} finish={finish} busy={busy} />}
      <ErrorBox error={error} />
      {done && (
        <Note kind="ok">
          Imported <b>{done.counts?.devices}</b> device(s), <b>{done.counts?.interfaces}</b> interface(s). Score: <b>{done.score ?? 'not scored'}</b>.
          {done.redactions > 0 && <> 🔒 {done.redactions} secret line(s) removed.</>}{' '}
          <button className="link" onClick={() => go(`/p/${id}/overview`)}>See the results →</button>
        </Note>
      )}
      <details className="help">
        <summary>Accepted formats</summary>
        <ul className="small">
          <li><b>Cisco running-config</b>: interfaces, IPv4/IPv6 addresses, shutdown, <span className="mono">ipv6 unicast-routing</span>, IPv6 ACLs.</li>
          <li><b>show ip interface brief</b> and <b>show ipv6 interface brief</b>, together or separately; several devices if the prompt (<span className="mono">R1#show …</span>) is included. Masks are not in this output; V6READY infers them when another device shares the subnet.</li>
          <li><b>CSV</b> with a header row: <span className="mono">device, kind, interface, ipv4, ipv6, status, description</span>. Several addresses per cell can be separated by spaces or <span className="mono">;</span>.</li>
          <li><b>JSON</b> from <span className="mono">agent/discover.py --output</span>, or <span className="mono">{'{"devices": [...]}'}</span>.</li>
        </ul>
      </details>
    </div>
  )
}

const blank = () => ({ device: '', kind: 'router', iface: '', ipv4: '', ipv6: '' })

function Manual({ finish, busy, id }) {
  const [rows, setRows] = useState([blank(), blank()])
  const [routing, setRouting] = useState(true)
  const set = (i, k, v) => setRows(rows.map((r, j) => (j === i ? { ...r, [k]: v } : r)))
  const errs = rows.map((r) => ({
    ipv4: r.ipv4.split(/[\s;,]+/).filter(Boolean).map((a) => checkAddr(a, 4)).find(Boolean),
    ipv6: r.ipv6.split(/[\s;,]+/).filter(Boolean).map((a) => checkAddr(a, 6)).find(Boolean),
  }))
  const filled = rows.filter((r) => r.device.trim() && r.iface.trim())
  const bad = errs.some((e) => e.ipv4 || e.ipv6)
  function submit(e) {
    e.preventDefault()
    const devices = {}
    for (const r of filled) {
      const d = devices[r.device] ||= { name: r.device.trim(), kind: r.kind, ipv6_routing: r.kind === 'router' ? routing : null, interfaces: [] }
      d.interfaces.push({ name: r.iface.trim(), ipv4: r.ipv4, ipv6: r.ipv6 })
    }
    finish(post(`/api/projects/${id}/import`, { format: 'manual', inventory: { devices: Object.values(devices) } }))
  }
  return (
    <form onSubmit={submit}>
      <p className="muted small">One row per interface. Addresses as <span className="mono">address/prefix</span>; several per cell separated by spaces. Checked as you type with the original V6READY validator.</p>
      <div className="table-scroll">
        <table className="tbl manual">
          <thead><tr><th>Device</th><th>Kind</th><th>Interface</th><th>IPv4</th><th>IPv6</th><th /></tr></thead>
          <tbody>
            {rows.map((r, i) => (
              <tr key={i}>
                <td><input className="input" aria-label="Device" value={r.device} maxLength={64} onChange={(e) => set(i, 'device', e.target.value)} placeholder="R1" /></td>
                <td><select className="input" aria-label="Kind" value={r.kind} onChange={(e) => set(i, 'kind', e.target.value)}>{KINDS.map((k) => <option key={k}>{k}</option>)}</select></td>
                <td><input className="input" aria-label="Interface" value={r.iface} maxLength={48} onChange={(e) => set(i, 'iface', e.target.value)} placeholder="Gi0/0" /></td>
                <td><input className={`input mono ${errs[i].ipv4 ? 'invalid' : ''}`} aria-label="IPv4" aria-invalid={!!errs[i].ipv4} value={r.ipv4} onChange={(e) => set(i, 'ipv4', e.target.value)} placeholder="192.168.1.1/24" />
                  {errs[i].ipv4 && <div className="er small">{errs[i].ipv4}</div>}</td>
                <td><input className={`input mono ${errs[i].ipv6 ? 'invalid' : ''}`} aria-label="IPv6" aria-invalid={!!errs[i].ipv6} value={r.ipv6} onChange={(e) => set(i, 'ipv6', e.target.value)} placeholder="2001:db8:1::1/64" />
                  {errs[i].ipv6 && <div className="er small">{errs[i].ipv6}</div>}</td>
                <td><button type="button" className="btn small ghost" aria-label="Remove row" onClick={() => setRows(rows.filter((_, j) => j !== i))}>✕</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="row between">
        <div className="row">
          <button type="button" className="btn small ghost" onClick={() => setRows([...rows, blank()])}>+ Add row</button>
          <label className="check"><input type="checkbox" checked={routing} onChange={(e) => setRouting(e.target.checked)} /> Routers have <span className="mono">ipv6 unicast-routing</span></label>
        </div>
        <button className="btn" disabled={busy || bad || !filled.length}>{busy ? 'Saving…' : `Save ${filled.length} interface(s)`}</button>
      </div>
    </form>
  )
}
