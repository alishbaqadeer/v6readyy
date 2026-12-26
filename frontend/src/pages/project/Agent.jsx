import React, { useEffect, useState } from 'react'
import { del, get, post } from '../../lib/api.js'
import { CopyButton, ErrorBox, Note } from '../../components/ui.jsx'

export default function Agent({ id }) {
  const [tokens, setTokens] = useState(null)
  const [label, setLabel] = useState('')
  const [fresh, setFresh] = useState(null)
  const [error, setError] = useState(null)
  const load = () => get(`/api/projects/${id}/tokens`).then((r) => setTokens(r.tokens)).catch(setError)
  useEffect(() => { load() }, [id])   // eslint-disable-line react-hooks/exhaustive-deps
  const origin = window.location.origin

  async function create(e) {
    e.preventDefault()
    setError(null)
    try { const r = await post(`/api/projects/${id}/tokens`, { label }); setFresh(r.token); setLabel(''); load() } catch (err) { setError(err) }
  }
  async function revoke(t) {
    if (!window.confirm(`Revoke token ${t.hint}…? Agents using it will stop working.`)) return
    try { await del(`/api/projects/${id}/tokens/${t.id}`); load() } catch (err) { setError(err) }
  }
  const cmd = `python discover.py --server ${origin}`
  return (
    <div>
      <div className="card">
        <h3>Discovery agent</h3>
        <p className="muted small">Run the agent on a computer inside your network. It collects that computer's interfaces, addresses, default
          gateways and neighbour table (optionally a ping sweep of its own subnet and Cisco configs over SSH), <b>shows you everything it will
          send, asks for confirmation</b>, then uploads over HTTPS with a token for this project. It never stores or uploads passwords.</p>
        <ol className="small">
          <li><a href="/api/agent/discover.py" download>Download discover.py</a> (Python 3.8+, no extra packages; <span className="mono">pip install netmiko</span> only for SSH).</li>
          <li>Create a token below and keep it private.</li>
          <li>Run it:
            <div className="code-wrap"><pre className="code">{`${cmd}\n${cmd} --sweep\n${cmd} --ssh 192.168.10.1 --ssh-user admin\npython discover.py --output scan.json   # save only, then import it`}</pre><CopyButton text={cmd} /></div>
          </li>
        </ol>
      </div>
      <form className="card" onSubmit={create}>
        <h3>Upload tokens</h3>
        <div className="row">
          <input className="input" placeholder="Label, e.g. office laptop" value={label} maxLength={60} onChange={(e) => setLabel(e.target.value)} />
          <button className="btn">Create token</button>
        </div>
        {fresh && (
          <Note kind="ok">
            <b>Copy this token now. It will not be shown again.</b>
            <div className="code-wrap"><pre className="code">{fresh}</pre><CopyButton text={fresh} /></div>
            The agent asks for it, or set it as the <span className="mono">V6READY_TOKEN</span> environment variable.
          </Note>
        )}
        <ErrorBox error={error} />
        {tokens && tokens.length > 0 && (
          <table className="tbl compact">
            <thead><tr><th>Token</th><th>Label</th><th>Created</th><th>Last used</th><th /></tr></thead>
            <tbody>{tokens.map((t) => (
              <tr key={t.id} className={t.revoked ? 'muted' : ''}>
                <td className="mono">{t.hint}…</td><td>{t.label}</td><td className="small">{new Date(t.created_at).toLocaleDateString()}</td>
                <td className="small">{t.last_used ? new Date(t.last_used).toLocaleString() : 'never'}</td>
                <td>{t.revoked ? 'revoked' : <button type="button" className="btn small ghost" onClick={() => revoke(t)}>Revoke</button>}</td>
              </tr>))}
            </tbody>
          </table>
        )}
      </form>
    </div>
  )
}
