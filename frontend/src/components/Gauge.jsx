import React, { useEffect, useState } from 'react'

// Animated half-circle gauge, 0-100.
export default function Gauge({ value, size = 220, label = 'Readiness' }) {
  const [shown, setShown] = useState(0)
  useEffect(() => {
    if (value === null || value === undefined) return
    const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches
    if (reduce) { setShown(value); return }
    let raf, start
    const from = 0, dur = 900
    const step = (t) => {
      start = start || t
      const k = Math.min(1, (t - start) / dur)
      setShown(Math.round(from + (value - from) * (1 - Math.pow(1 - k, 3))))
      if (k < 1) raf = requestAnimationFrame(step)
    }
    raf = requestAnimationFrame(step)
    return () => cancelAnimationFrame(raf)
  }, [value])
  const r = 80, len = Math.PI * r
  const v = value === null || value === undefined ? 0 : shown
  const cls = value === null || value === undefined ? 'na' : v >= 80 ? 'good' : v >= 50 ? 'mid' : 'bad'
  return (
    <div className="gauge" style={{ width: size }}>
      <svg viewBox="0 0 200 120" role="img" aria-label={`${label}: ${value ?? 'not scored'} out of 100`}>
        <path d="M20 100 A80 80 0 0 1 180 100" className="gauge-track" />
        <path d="M20 100 A80 80 0 0 1 180 100" className={`gauge-val ${cls}`}
          strokeDasharray={len} strokeDashoffset={len * (1 - v / 100)} />
        {[0, 25, 50, 75, 100].map((t) => {
          const a = Math.PI * (1 - t / 100)
          return <line key={t} x1={100 + 68 * Math.cos(a)} y1={100 - 68 * Math.sin(a)}
            x2={100 + 62 * Math.cos(a)} y2={100 - 62 * Math.sin(a)} className="gauge-tick" />
        })}
        <text x="100" y="92" className="gauge-num">{value === null || value === undefined ? '—' : v}</text>
        <text x="100" y="114" className="gauge-label">{label.toUpperCase()}</text>
      </svg>
    </div>
  )
}
