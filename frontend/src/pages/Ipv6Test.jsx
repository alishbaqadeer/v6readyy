import React, { useEffect, useState } from 'react'

// Ask three public "what is my IP" endpoints from the browser:
// api4 has only an IPv4 address, api6 only IPv6, api64 both (shows which one the browser prefers).
async function probe(url, ms = 7000) {
  const ctl = new AbortController()
  const t = setTimeout(() => ctl.abort(), ms)
  const t0 = performance.now()
  try {
    const r = await fetch(url, { signal: ctl.signal, cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer' })
    const j = await r.json()
    return { ok: true, ip: String(j.ip || ''), ms: Math.round(performance.now() - t0) }
  } catch {
    return { ok: false }
  } finally {
    clearTimeout(t)
  }
}

export default function Ipv6Test() {
  const [res, setRes] = useState(null)
  const [busy, setBusy] = useState(false)
  async function run() {
    setBusy(true)
    setRes(null)
    const [v4, v6, both] = await Promise.all([
      probe('https://api4.ipify.org?format=json'),
      probe('https://api6.ipify.org?format=json'),
      probe('https://api64.ipify.org?format=json'),
    ])
    setRes({ v4, v6, both })
    setBusy(false)
  }
  useEffect(() => { run() }, [])
  const verdict = !res ? null : res.v6.ok
    ? { cls: 'good', text: 'You have working IPv6.' }
    : res.v4.ok ? { cls: 'bad', text: 'No IPv6: your connection reached the test only over IPv4.' }
      : { cls: 'mid', text: 'The test servers could not be reached (offline, or blocked by a filter).' }
  return (
    <section className="card ipv6test" aria-live="polite">
      <div className="card-head">
        <h2>Your IPv6 connectivity</h2>
        <button className="btn small ghost" onClick={run} disabled={busy}>{busy ? 'Testing…' : 'Test again'}</button>
      </div>
      {busy && <div className="probe-row"><span className="dot pulse" /> Contacting IPv4-only, IPv6-only and dual-stack test servers…</div>}
      {res && (
        <>
          <div className={`verdict ${verdict.cls}`}>{verdict.text}</div>
          <div className="probe-grid">
            <Probe label="IPv4" r={res.v4} />
            <Probe label="IPv6" r={res.v6} />
            <div className="probe">
              <div className="probe-k">Preferred</div>
              <div className="probe-v">{res.both.ok ? (res.both.ip.includes(':') ? 'IPv6' : 'IPv4') : '—'}</div>
              <div className="muted small">when both work</div>
            </div>
          </div>
          <p className="muted small">The test runs in your browser and asks ipify.org for your address over each protocol.
            V6READY does not see or store the result.</p>
        </>
      )}
    </section>
  )
}

function Probe({ label, r }) {
  return (
    <div className={`probe ${r.ok ? 'ok' : 'no'}`}>
      <div className="probe-k">{label}</div>
      <div className="probe-v">{r.ok ? '✓ works' : '✗ no'}</div>
      <div className="mono small break">{r.ok ? `${r.ip} · ${r.ms} ms` : 'not reachable'}</div>
    </div>
  )
}
