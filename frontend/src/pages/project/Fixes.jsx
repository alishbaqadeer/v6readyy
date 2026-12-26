import React from 'react'
import { download, get } from '../../lib/api.js'
import { CopyButton, Empty, ErrorBox, Note, Spinner, useAsync } from '../../components/ui.jsx'
import { NoScan } from './Overview.jsx'

export default function Fixes({ id, scan }) {
  const fx = useAsync(() => (scan ? get(`/api/projects/${id}/scans/${scan.id}/fixes`) : Promise.resolve(null)), [id, scan?.id])
  if (!scan) return <NoScan id={id} />
  if (fx.loading) return <Spinner />
  if (fx.error) return <ErrorBox error={fx.error} onRetry={fx.reload} />
  const { groups, text } = fx.data
  return (
    <div>
      <Note kind="warn"><b>Review before use.</b> These Cisco IOS commands are suggestions. V6READY never connects to your devices and never applies anything automatically.</Note>
      {groups.length === 0 ? <Empty icon="✓" title="Nothing to fix">No problems in this scan need configuration changes.</Empty> : (
        <>
          <div className="row">
            <CopyButton text={text} label="Copy all" />
            <button className="btn small" onClick={() => download(`/api/projects/${id}/scans/${scan.id}/fixes.txt`, `v6ready-fixes-scan${scan.id}.txt`)}>⬇ Download .txt</button>
            <span className="muted small">Addresses come from the Planner tab; set a site prefix there to fill in placeholders.</span>
          </div>
          {groups.map((g) => (
            <div key={g.device} className="card">
              <div className="row between">
                <h3>{g.device} <span className="muted small">{g.kind}</span></h3>
                <CopyButton text={g.fixes.map((f) => `! ${f.problem}\n${f.commands.join('\n')}`).join('\n!\n')} label="Copy device" />
              </div>
              {g.fixes.map((f, i) => (
                <div key={i} className="fix">
                  <div className="fix-problem">{f.problem}</div>
                  <div className="code-wrap">
                    <pre className="code">{f.commands.join('\n')}</pre>
                    <CopyButton text={f.commands.join('\n')} />
                  </div>
                </div>
              ))}
            </div>
          ))}
        </>
      )}
    </div>
  )
}
