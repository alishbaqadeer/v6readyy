import React, { useState } from 'react'
import { post, resetCsrf } from '../lib/api.js'
import { ErrorBox } from '../components/ui.jsx'
import Ipv6Test from './Ipv6Test.jsx'

export default function Landing({ onLogin }) {
  const [mode, setMode] = useState('login')
  const [username, setU] = useState('')
  const [password, setP] = useState('')
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)

  async function submit(e) {
    e.preventDefault()
    setError(null); setBusy(true)
    try {
      const r = await post(`/api/auth/${mode}`, { username, password })
      resetCsrf()
      onLogin(r.user)
    } catch (err) { setError(err) } finally { setBusy(false) }
  }

  return (
    <div className="landing">
      <section className="hero">
        <p className="eyebrow">IPv4 → IPv6 transition planner</p>
        <h1>Is your network <span className="accent">IPv6 ready</span>?</h1>
        <p className="lead">Import router configs or let the agent discover your LAN. V6READY scores every interface,
          plans your dual-stack /64s, draws the network and writes the Cisco commands that fix what it finds.</p>
        <ul className="features">
          <li><b>Import</b> running-configs, <span className="mono">show ip int brief</span>, CSV or agent JSON</li>
          <li><b>Score</b> 0–100 with a reason for every lost point</li>
          <li><b>Plan</b> stable /64 assignments with room to grow</li>
          <li><b>Fix</b> with ready-to-review IOS commands, never applied automatically</li>
        </ul>
      </section>
      <div className="landing-side">
        <Ipv6Test />
        <section className="card auth">
          <div className="seg" role="tablist">
            <button role="tab" aria-selected={mode === 'login'} onClick={() => setMode('login')}>Log in</button>
            <button role="tab" aria-selected={mode === 'register'} onClick={() => setMode('register')}>Create account</button>
          </div>
          <form onSubmit={submit}>
            <label htmlFor="u">Username</label>
            <input id="u" className="input" autoComplete="username" value={username} maxLength={32}
              onChange={(e) => setU(e.target.value)} required />
            <label htmlFor="p">Password</label>
            <input id="p" className="input" type="password" value={password} maxLength={128} minLength={mode === 'register' ? 10 : undefined}
              autoComplete={mode === 'login' ? 'current-password' : 'new-password'} onChange={(e) => setP(e.target.value)} required />
            {mode === 'register' && <p className="muted small">3–32 letters, digits, . _ - for the username; at least 10 characters for the password.</p>}
            <ErrorBox error={error} />
            <button className="btn wide" disabled={busy}>{busy ? 'Please wait…' : mode === 'login' ? 'Log in' : 'Create account'}</button>
          </form>
        </section>
      </div>
    </div>
  )
}
