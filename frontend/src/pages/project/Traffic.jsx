import React, { useEffect, useState } from 'react'
import { del, get, upload } from '../../lib/api.js'
import { DropZone, Empty, ErrorBox, Note } from '../../components/ui.jsx'

const fmtBytes = (n) => (n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : n > 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`)

function Result({ r, onDelete }) {
  const s = r.stats
  const v6 = s.share.ipv6_bytes_pct
  return (
    <div className="card">
      <div className="row between">
        <h3>{r.filename} <span className="muted small">{new Date(r.created_at).toLocaleString()}</span></h3>
        <button className="btn small ghost" onClick={onDelete}>Delete</button>
      </div>
      <p className="muted small">{s.packets} packets ({s.format}){s.duration_s !== null ? ` over ${s.duration_s} s` : ''}
        {s.truncated ? ' · capture was cut short or too long; partial statistics' : ''}</p>
      {v6 === null ? <Note>No IPv4 or IPv6 packets in this capture.</Note> : (
        <>
          <div className="share">
            <div className="share-bar" role="img" aria-label={`IPv6 ${v6}% of IP bytes`}>
              <span className="seg-v6" style={{ width: `${v6}%` }}>{v6 >= 12 ? `IPv6 ${v6}%` : ''}</span>
              <span className="seg-v4" style={{ width: `${100 - v6}%` }}>{100 - v6 >= 12 ? `IPv4 ${Math.round((100 - v6) * 10) / 10}%` : ''}</span>
            </div>
          </div>
          <table className="tbl compact">
            <thead><tr><th /><th>Packets</th><th>Bytes</th></tr></thead>
            <tbody>
              {['ipv4', 'ipv6', 'other'].map((k) => <tr key={k}><td>{k === 'other' ? 'Other (ARP…)' : k.toUpperCase()}</td><td>{s.counts[k].packets}</td><td>{fmtBytes(s.counts[k].bytes)}</td></tr>)}
            </tbody>
          </table>
          <p className="small muted">By packets: IPv6 {s.share.ipv6_packets_pct}%.{s.ipv6_in_ipv4_tunnel_packets > 0 && ` ${s.ipv6_in_ipv4_tunnel_packets} IPv6-in-IPv4 tunnel packets were counted as IPv4.`}</p>
        </>
      )}
      <h4>Router advertisements</h4>
      {s.router_advertisements.length === 0 ? <p className="small muted">None seen.</p> : (
        <>
          {s.unapproved_ra_sources > 0 && (
            <Note kind="err"><b>{s.unapproved_ra_sources} unapproved RA source(s).</b>{' '}
              {s.approved_list_empty ? 'No approved routers are set for this project (Settings tab), so every source is flagged.' :
                'A device not on your approved list is advertising itself as an IPv6 router (rogue RA). Hosts may send traffic to it.'}</Note>
          )}
          <table className="tbl compact">
            <thead><tr><th>Source MAC</th><th>Link-local</th><th>Prefixes</th><th>Count</th><th>Status</th></tr></thead>
            <tbody>{s.router_advertisements.map((a, i) => (
              <tr key={i} className={a.approved ? '' : 'row-bad'}>
                <td className="mono small">{a.mac || '—'}</td><td className="mono small">{a.ip}</td>
                <td className="mono small">{a.prefixes.join(', ') || '—'}</td><td>{a.count}</td>
                <td>{a.approved ? <span className="pill st-dual">approved</span> : <span className="pill st-v4only">unapproved</span>}</td>
              </tr>))}
            </tbody>
          </table>
        </>
      )}
    </div>
  )
}

export default function Traffic({ id, project }) {
  const [list, setList] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const load = () => get(`/api/projects/${id}/pcap`).then((r) => setList(r.results)).catch(setError)
  useEffect(() => { load() }, [id])   // eslint-disable-line react-hooks/exhaustive-deps

  async function send(file) {
    setBusy(true); setError(null)
    const fd = new FormData()
    fd.append('file', file)
    try { await upload(`/api/projects/${id}/pcap`, fd); await load() } catch (e) { setError(e) } finally { setBusy(false) }
  }
  return (
    <div>
      <div className="card">
        <h3>Traffic analysis</h3>
        <p className="muted small">Upload a packet capture (Wireshark or tcpdump) to see how much of your traffic is IPv6 and who sends
          Router Advertisements. Only the statistics are kept; the capture is read in memory and discarded.</p>
        <DropZone accept=".pcap,.pcapng,.cap" maxBytes={5 * 1048576} onFile={send}
          label={busy ? 'Analysing…' : 'Drop a .pcap / .pcapng here or click to choose'} hint="Max 5 MB · statistics only" />
        <p className="small">Approved routers: {project.approved_routers.length ? <span className="mono">{project.approved_routers.join(', ')}</span> : <span className="wn">none set</span>}{' '}
          · <a href={`#/p/${id}/settings`}>change in Settings</a> · <a href="/api/sample.pcap">download a sample capture</a></p>
      </div>
      <ErrorBox error={error} />
      {list && list.length === 0 && <Empty icon="〰" title="No captures analysed yet">Capture for a minute with <span className="mono">tcpdump -w lan.pcap</span> or Wireshark, then upload.</Empty>}
      {(list || []).map((r) => (
        <Result key={r.id} r={r} onDelete={async () => { await del(`/api/projects/${id}/pcap/${r.id}`).catch(setError); load() }} />
      ))}
    </div>
  )
}
