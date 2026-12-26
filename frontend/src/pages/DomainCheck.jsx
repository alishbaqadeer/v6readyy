import React, { useState } from 'react'
import { ErrorBox, Note } from '../components/ui.jsx'

// DNS-over-HTTPS straight from the browser (Cloudflare, falling back to Google).
const HOST_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i
const TYPES = { A: 1, AAAA: 28, MX: 15, NS: 2, CNAME: 5 }

async function doh(name, type) {
  const q = `name=${encodeURIComponent(name)}&type=${type}`
  const tries = [`https://cloudflare-dns.com/dns-query?${q}`, `https://dns.google/resolve?${q}`]
  let lastErr
  for (const url of tries) {
    try {
      const r = await fetch(url, { headers: { accept: 'application/dns-json' }, credentials: 'omit', referrerPolicy: 'no-referrer' })
      if (!r.ok) throw new Error(`DNS server answered ${r.status}`)
      const j = await r.json()
      return (j.Answer || []).filter((a) => a.type === TYPES[type]).map((a) => String(a.data))
    } catch (e) { lastErr = e }
  }
  throw lastErr || new Error('DNS lookup failed')
}

async function addrs(host) {
  const [a, aaaa] = await Promise.all([doh(host, 'A'), doh(host, 'AAAA')])
  return { host, a, aaaa }
}

export default function DomainCheck() {
  const [domain, setDomain] = useState('')
  const [res, setRes] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)

  async function run(e) {
    e.preventDefault()
    const d = domain.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/\.$/, '')
    setError(null); setRes(null)
    if (!HOST_RE.test(d)) { setError(new Error('Enter a domain name such as example.com')); return }
    setBusy(true)
    try {
      const [mx, ns] = await Promise.all([doh(d, 'MX'), doh(d, 'NS')])
      const mxHosts = mx.map((m) => m.split(/\s+/).pop().replace(/\.$/, '')).filter(Boolean).slice(0, 6)
      const nsHosts = ns.map((n) => n.replace(/\.$/, '')).slice(0, 8)
      const web = await Promise.all([addrs(d), addrs('www.' + d)])
      const mail = await Promise.all(mxHosts.map(addrs))
      const names = await Promise.all(nsHosts.map(addrs))
      setRes({ domain: d, web, mail, names })
    } catch (err) {
      setError(new Error(`DNS lookup failed: ${err.message}. Your network may block DNS-over-HTTPS.`))
    } finally { setBusy(false) }
  }

  const groups = res ? [['Website', res.web], ['Mail servers (MX)', res.mail], ['Name servers (NS)', res.names]] : []
  const all = groups.flatMap(([, g]) => g).filter((r) => r.a.length || r.aaaa.length)
  const withV6 = all.filter((r) => r.aaaa.length).length
  return (
    <section className="card">
      <h2>Domain IPv6 check</h2>
      <p className="muted">Looks up AAAA (IPv6) records for a domain's website, mail servers and name servers.
        Queries go from your browser to Cloudflare or Google DNS-over-HTTPS; nothing passes through V6READY.</p>
      <form className="row" onSubmit={run}>
        <label className="sr-only" htmlFor="dom">Domain</label>
        <input id="dom" className="input mono" placeholder="example.com" value={domain} maxLength={253}
          onChange={(e) => setDomain(e.target.value)} autoCapitalize="off" spellCheck="false" />
        <button className="btn" disabled={busy}>{busy ? 'Checking…' : 'Check'}</button>
      </form>
      <ErrorBox error={error} />
      {res && (
        <>
          <div className={`verdict ${withV6 === all.length && all.length ? 'good' : withV6 ? 'mid' : 'bad'}`}>
            {withV6} of {all.length} hosts for <b>{res.domain}</b> have IPv6 (AAAA) records.
          </div>
          {groups.map(([title, rows]) => (
            <div key={title} className="dom-group">
              <h3>{title}</h3>
              {rows.length === 0 ? <Note>No records found.</Note> : (
                <div className="table-scroll">
                  <table className="tbl">
                    <thead><tr><th>Host</th><th>IPv4 (A)</th><th>IPv6 (AAAA)</th><th>Status</th></tr></thead>
                    <tbody>{rows.map((r) => (
                      <tr key={r.host}>
                        <td className="mono">{r.host}</td>
                        <td className="mono small">{r.a.join(', ') || '—'}</td>
                        <td className="mono small">{r.aaaa.join(', ') || '—'}</td>
                        <td>{r.aaaa.length ? <span className="pill st-dual">IPv6 ready</span>
                          : r.a.length ? <span className="pill st-v4only">IPv4 only</span>
                            : <span className="pill st-unknown">No address</span>}</td>
                      </tr>))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          ))}
        </>
      )}
    </section>
  )
}
