import React, { useMemo, useRef, useState } from 'react'
import { StatusPill } from './ui.jsx'

// Devices are nodes. A line is drawn only between devices that have an
// interface in the same subnet: those links are INFERRED, not discovered.
function buildGraph(inventory, results) {
  const scored = Object.fromEntries((results?.devices || []).map((d) => [d.name, d]))
  const nodes = inventory.devices.map((d, i) => ({
    id: d.name, kind: d.kind, observed: d.observed, status: scored[d.name]?.status || 'unknown',
    score: scored[d.name]?.score ?? null, dev: d, idx: i,
  }))
  const links = {}
  for (const s of inventory.subnets || []) {
    const devs = [...new Set(s.members.map((m) => m.device))]
    for (let i = 0; i < devs.length; i++) {
      for (let j = i + 1; j < devs.length; j++) {
        const key = [devs[i], devs[j]].sort().join('\u0000')
        links[key] = links[key] || { a: devs[i], b: devs[j], subnets: [] }
        links[key].subnets.push(s.cidr)
      }
    }
  }
  return { nodes, links: Object.values(links) }
}

function layout(nodes, links, w, h) {
  // Small force-directed layout, run once (deterministic start on a circle).
  const n = nodes.length
  const pos = nodes.map((_, i) => ({ x: w / 2 + (w / 3) * Math.cos((2 * Math.PI * i) / Math.max(n, 1)),
    y: h / 2 + (h / 3) * Math.sin((2 * Math.PI * i) / Math.max(n, 1)) }))
  const index = Object.fromEntries(nodes.map((nd, i) => [nd.id, i]))
  const k = Math.sqrt((w * h) / Math.max(n, 1)) * 0.6
  for (let it = 0; it < 300; it++) {
    const disp = pos.map(() => ({ x: 0, y: 0 }))
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        let dx = pos[i].x - pos[j].x, dy = pos[i].y - pos[j].y
        const d = Math.max(Math.hypot(dx, dy), 0.01), f = (k * k) / d
        dx /= d; dy /= d
        disp[i].x += dx * f; disp[i].y += dy * f; disp[j].x -= dx * f; disp[j].y -= dy * f
      }
    }
    for (const l of links) {
      const i = index[l.a], j = index[l.b]
      let dx = pos[i].x - pos[j].x, dy = pos[i].y - pos[j].y
      const d = Math.max(Math.hypot(dx, dy), 0.01), f = (d * d) / k
      dx /= d; dy /= d
      disp[i].x -= dx * f; disp[i].y -= dy * f; disp[j].x += dx * f; disp[j].y += dy * f
    }
    const temp = 40 * (1 - it / 300) + 1
    for (let i = 0; i < n; i++) {
      disp[i].x += (w / 2 - pos[i].x) * 0.02; disp[i].y += (h / 2 - pos[i].y) * 0.02   // gentle gravity
      const d = Math.max(Math.hypot(disp[i].x, disp[i].y), 0.01)
      pos[i].x = Math.min(w - 50, Math.max(50, pos[i].x + (disp[i].x / d) * Math.min(d, temp)))
      pos[i].y = Math.min(h - 40, Math.max(40, pos[i].y + (disp[i].y / d) * Math.min(d, temp)))
    }
  }
  return pos
}

const ICON = { router: 'R', switch: 'S', firewall: 'F', server: 'SV', host: 'H', neighbor: '?', other: '•' }

export default function NetworkMap({ inventory, results }) {
  const W = 900, H = 560
  const { nodes, links } = useMemo(() => buildGraph(inventory, results), [inventory, results])
  const initial = useMemo(() => layout(nodes, links, W, H), [nodes, links])
  const [pos, setPos] = useState(initial)
  const [sel, setSel] = useState(null)
  const [hoverLink, setHoverLink] = useState(null)
  const [zoom, setZoom] = useState(1)
  const svg = useRef(null)
  const drag = useRef(null)
  const index = Object.fromEntries(nodes.map((n, i) => [n.id, i]))
  if (pos.length !== nodes.length) setPos(initial)

  function toSvg(e) {
    const pt = svg.current.createSVGPoint()
    pt.x = e.clientX; pt.y = e.clientY
    return pt.matrixTransform(svg.current.getScreenCTM().inverse())
  }
  function down(e, i) {
    e.stopPropagation()
    e.currentTarget.setPointerCapture(e.pointerId)
    drag.current = { i, moved: false }
  }
  function move(e) {
    if (!drag.current) return
    const p = toSvg(e)
    drag.current.moved = true
    setPos((old) => old.map((q, j) => (j === drag.current.i ? { x: p.x, y: p.y } : q)))
  }
  function up() {
    if (drag.current && !drag.current.moved) setSel(nodes[drag.current.i].id)
    drag.current = null
  }

  const vw = W / zoom, vh = H / zoom
  const selNode = nodes.find((n) => n.id === sel)
  return (
    <div className="map-wrap">
      <div className="map-tools">
        <button className="btn small ghost" onClick={() => setZoom((z) => Math.min(3, z * 1.25))} aria-label="Zoom in">＋</button>
        <button className="btn small ghost" onClick={() => setZoom((z) => Math.max(0.5, z / 1.25))} aria-label="Zoom out">－</button>
        <button className="btn small ghost" onClick={() => { setZoom(1); setPos(initial) }}>Reset layout</button>
        <span className="muted small">Drag devices to rearrange. Click one for details.</span>
      </div>
      <div className="map-grid">
        <svg ref={svg} className="netmap" viewBox={`${(W - vw) / 2} ${(H - vh) / 2} ${vw} ${vh}`}
          onPointerMove={move} onPointerUp={up} onPointerLeave={up} role="img"
          aria-label={`Network map with ${nodes.length} devices and ${links.length} inferred links`}>
          <defs>
            <pattern id="grid" width="30" height="30" patternUnits="userSpaceOnUse">
              <path d="M30 0H0V30" className="map-gridline" />
            </pattern>
          </defs>
          <rect x={-W} y={-H} width={W * 3} height={H * 3} fill="url(#grid)" />
          {links.map((l, k) => {
            const a = pos[index[l.a]], b = pos[index[l.b]]
            if (!a || !b) return null
            const hot = hoverLink === k || sel === l.a || sel === l.b
            return (
              <g key={k} onPointerEnter={() => setHoverLink(k)} onPointerLeave={() => setHoverLink(null)}>
                <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} className="map-hit" />
                <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} className={`map-link ${hot ? 'hot' : ''}`} />
                {hot && (
                  <text x={(a.x + b.x) / 2} y={(a.y + b.y) / 2 - 6} className="map-linklabel">
                    inferred · {l.subnets.slice(0, 2).join(', ')}{l.subnets.length > 2 ? ` +${l.subnets.length - 2}` : ''}
                  </text>
                )}
              </g>
            )
          })}
          {nodes.map((n, i) => {
            const p = pos[i]
            if (!p) return null
            return (
              <g key={n.id} transform={`translate(${p.x},${p.y})`} className={`map-node st-${n.status} ${sel === n.id ? 'sel' : ''} ${n.observed ? 'observed' : ''}`}
                onPointerDown={(e) => down(e, i)} tabIndex={0} role="button" aria-label={`${n.id}, ${n.status}`}
                onKeyDown={(e) => { if (e.key === 'Enter') setSel(n.id) }}>
                <circle r={n.kind === 'router' || n.kind === 'switch' ? 24 : 18} />
                <text className="map-icon" y="5">{ICON[n.kind] || '•'}</text>
                <text className="map-label" y={n.kind === 'router' || n.kind === 'switch' ? 42 : 36}>{n.id}</text>
              </g>
            )
          })}
        </svg>
        <aside className="map-side">
          {selNode ? (
            <div>
              <h3>{selNode.id}</h3>
              <p className="muted small">{selNode.kind}{selNode.observed ? ' · seen in neighbour table only' : ''}</p>
              <p><StatusPill status={selNode.status} /> {selNode.score !== null && <span className="muted">score {selNode.score}</span>}</p>
              <table className="tbl compact">
                <thead><tr><th>Interface</th><th>Addresses</th></tr></thead>
                <tbody>
                  {selNode.dev.interfaces.map((f) => (
                    <tr key={f.name}><td className="mono">{f.name}</td>
                      <td className="mono small">{[...f.ipv4, ...f.ipv6].join(' ') || '—'}{f.prefix_inferred ? ' (prefix inferred)' : ''}</td></tr>
                  ))}
                </tbody>
              </table>
              <h4>Inferred links</h4>
              <ul className="small">
                {links.filter((l) => l.a === sel || l.b === sel).map((l, k) => (
                  <li key={k}>{l.a === sel ? l.b : l.a} <span className="muted">via {l.subnets.join(', ')}</span></li>
                ))}
                {!links.some((l) => l.a === sel || l.b === sel) && <li className="muted">No shared subnet with another device.</li>}
              </ul>
            </div>
          ) : (
            <div className="muted small">
              <h3>Legend</h3>
              <ul className="legend">
                <li><span className="sw st-dual" /> Dual-stack</li>
                <li><span className="sw st-partial" /> Partly dual-stack</li>
                <li><span className="sw st-v4only" /> IPv4 only</li>
                <li><span className="sw st-v6only" /> IPv6 only</li>
                <li><span className="sw st-unknown" /> Not scored</li>
                <li><span className="sw-line" /> Inferred link (shared subnet)</li>
              </ul>
              <p>Links are inferred from devices having addresses in the same subnet. They are not
                discovered with CDP/LLDP, so a link may pass through switches that are not shown.</p>
            </div>
          )}
        </aside>
      </div>
      <details className="map-table">
        <summary>Inferred links as a table ({links.length})</summary>
        <table className="tbl compact">
          <thead><tr><th>Device</th><th>Device</th><th>Shared subnets (inferred)</th></tr></thead>
          <tbody>{links.map((l, k) => <tr key={k}><td>{l.a}</td><td>{l.b}</td><td className="mono small">{l.subnets.join(', ')}</td></tr>)}</tbody>
        </table>
      </details>
    </div>
  )
}
