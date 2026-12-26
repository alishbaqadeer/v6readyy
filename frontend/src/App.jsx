import React, { useEffect, useState } from 'react'
import { get, post, resetCsrf } from './lib/api.js'
import { Spinner } from './components/ui.jsx'
import Landing from './pages/Landing.jsx'
import Dashboard from './pages/Dashboard.jsx'
import Project from './pages/Project.jsx'
import DomainCheck from './pages/DomainCheck.jsx'
import Ipv6Test from './pages/Ipv6Test.jsx'

// Hash routes: #/  #/domain  #/p/<id>/<tab>
function useRoute() {
  const read = () => (window.location.hash.replace(/^#/, '') || '/')
  const [route, setRoute] = useState(read)
  useEffect(() => {
    const on = () => { setRoute(read()); window.scrollTo(0, 0) }
    window.addEventListener('hashchange', on)
    return () => window.removeEventListener('hashchange', on)
  }, [])
  return [route, (r) => { window.location.hash = r }]
}

function useTheme() {
  const [theme, setTheme] = useState(() => localStorage.getItem('v6ready.theme') ||
    (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'))
  useEffect(() => {
    document.documentElement.dataset.theme = theme
    try { localStorage.setItem('v6ready.theme', theme) } catch { /* private mode */ }
  }, [theme])
  return [theme, () => setTheme(theme === 'dark' ? 'light' : 'dark')]
}

export default function App() {
  const [route, go] = useRoute()
  const [theme, toggleTheme] = useTheme()
  const [user, setUser] = useState(undefined)
  const [menu, setMenu] = useState(false)
  useEffect(() => { get('/api/auth/me').then((r) => setUser(r.user)).catch(() => setUser(null)) }, [])
  useEffect(() => setMenu(false), [route])

  async function logout() {
    await post('/api/auth/logout').catch(() => {})
    resetCsrf()
    setUser(null)
    go('/')
  }

  let page
  const m = route.match(/^\/p\/(\d+)(?:\/(\w+))?/)
  if (user === undefined) page = <div className="page"><Spinner /></div>
  else if (route.startsWith('/domain')) page = <div className="page narrow"><DomainCheck /></div>
  else if (route.startsWith('/ipv6')) page = <div className="page narrow"><Ipv6Test /></div>
  else if (!user) page = <Landing onLogin={(u) => { setUser(u); go('/') }} />
  else if (m) page = <Project key={m[1]} id={Number(m[1])} tab={m[2] || 'overview'} go={go} />
  else page = <Dashboard go={go} />

  return (
    <>
      <a className="skip" href="#main" onClick={(e) => { e.preventDefault(); document.getElementById('main').focus() }}>Skip to content</a>
      <header className="topbar">
        <a className="brand" href="#/"><span className="led" aria-hidden="true" />V6READY</a>
        <button className="menu-btn" aria-expanded={menu} aria-label="Menu" onClick={() => setMenu(!menu)}>☰</button>
        <nav className={`topnav ${menu ? 'open' : ''}`}>
          {user && <a href="#/">Projects</a>}
          <a href="#/domain">Domain check</a>
          <a href="#/ipv6">My IPv6</a>
          <button className="btn small ghost" onClick={toggleTheme} aria-label="Switch colour theme">{theme === 'dark' ? '☀ Light' : '☾ Dark'}</button>
          {user && <span className="who">{user.username}</span>}
          {user && <button className="btn small ghost" onClick={logout}>Log out</button>}
        </nav>
      </header>
      <main id="main" tabIndex={-1}>{page}</main>
      <footer className="foot">V6READY · IPv6 readiness and dual-stack planning · configs are cleaned of secrets before they are saved · suggested fixes are never applied automatically</footer>
    </>
  )
}
