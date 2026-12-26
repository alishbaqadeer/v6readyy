# V6READY: IPv6 readiness and dual-stack planner

A web app for planning an IPv4 to IPv6 transition. Import your network, get a
readiness score with the reason for every lost point, plan stable IPv6 /64s,
generate the Cisco IOS commands that fix the problems, and track progress.
Computer Networks course project by Alishba Memon and Haram Shahzad, extended into a full web app.

## Features

| Area | What it does |
|---|---|
| Accounts | Register / log in; each user has private projects; every import is saved as a scan with history. |
| Import | Paste or upload Cisco running-configs, `show ip interface brief` / `show ipv6 interface brief`, CSV, or agent JSON. Devices, interfaces and subnets are extracted automatically. Manual entry form with live validation. |
| Secrets removed | Passwords, enable secrets, SNMP communities/users, TACACS/RADIUS/OSPF/BGP/HSRP/NTP keys, certificates and private keys are stripped **before** anything is parsed or saved. |
| Readiness score | 0–100 per interface, device and project. Formula and every rule: [docs/SCORING.md](docs/SCORING.md). |
| Dual-stack planner | One /64 per IPv4 subnet from your site prefix. Assignments are stored, so they never move between runs; /64s already configured are adopted; spare IDs are reserved for growth; CSV export. |
| Fix generator | Cisco IOS commands for each problem, with copy and download. Never applied automatically. |
| Network map | Devices coloured by dual-stack status. Only links inferred from shared subnets are drawn, and they are labelled as inferred. Drag, zoom, click for details. |
| Discovery agent | `agent/discover.py` runs inside your network: interfaces, addresses, gateways, neighbour table, optional ping sweep of its own subnet, optional SSH config pull (Netmiko). Shows what it will send, asks for confirmation, uploads over HTTPS with a revocable per-project token. |
| Traffic (pcap) | Upload a .pcap/.pcapng (max 5 MB): IPv4 vs IPv6 share and Router Advertisements from unapproved devices. Only statistics are kept. |
| Domain checker | AAAA records for a domain's website, mail servers and name servers, queried from the browser over DNS-over-HTTPS. |
| Visitor test | Landing page tests the visitor's own IPv6 connectivity. |
| Checklist & comparison | Eleven transition steps per project; compare any two scans (score change, fixed and new problems). |

Try it with **Load demo network** on the Projects page.

## Repository layout

    app/                 Flask app (create_app in app/__init__.py)
      api/               JSON API: auth, projects, scans/import, planner, agent, pcap
      parsers/           Cisco config, interface brief, CSV, JSON/agent importers
      sanitize.py        secret remover        scoring.py   readiness score
      planner.py         /64 planner           fixes.py     IOS fix generator
      pcap.py            capture statistics    netrules.py  bridge to backend/v6ready.py
    backend/v6ready.py   original validator + CLI (the web app imports its rules)
    frontend/            React + Vite source; frontend/dist is the built site (committed)
    agent/discover.py    discovery agent (standard library only)
    index.html           original single-page tool (kept; its validator is reused in React)
    samples/             original samples + samples/demo (demo network, sample.pcap)
    tests/               pytest suites + original crosscheck.py / ui_tests.js
    lab/                 netns lab, measurement and capture notes
    docs/                SCORING.md, TEST_PLAN.md, DEMO_SCRIPT.md, architecture.svg
    wsgi.py              WSGI entry point

## Run locally

    python -m venv .venv
    source .venv/bin/activate            # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    cp .env.example .env                 # then put a real SECRET_KEY in .env, and APP_ENV=development
    flask --app wsgi init-db
    flask --app wsgi run                 # open http://127.0.0.1:5000

The built frontend in `frontend/dist` is served by Flask, so Node.js is not needed to run the app.
To change the frontend: `cd frontend && npm install && npm run dev` (proxies /api to Flask),
then `npm run build` and commit `frontend/dist`.

## Tests

    python -m pytest                     # parsers, sanitizer, scoring, planner, fixes, pcap, agent, access control
    cd frontend && npm test              # React validator identical to index.html
    cd tests && npm install jsdom && node ui_tests.js && cd .. && python tests/crosscheck.py   # original suites

## Deploy on PythonAnywhere (free account)

1. Push this repository to GitHub.
2. In a PythonAnywhere **Bash console**:

       git clone https://github.com/OWNER/REPO.git v6Ready
       cd v6Ready
       mkvirtualenv --python=python3.12 v6ready
       pip install -r requirements.txt
       cp .env.example .env && nano .env          # set SECRET_KEY
       flask --app wsgi init-db

3. **Web** tab → Add a new web app → Manual configuration → Python 3.12.
   * Source code and Working directory: `/home/YOURNAME/v6Ready`
   * Virtualenv: `/home/YOURNAME/.virtualenvs/v6ready`
   * Static files: URL `/assets/` → directory `/home/YOURNAME/v6Ready/frontend/dist/assets`
   * WSGI configuration file: replace its content with

         import sys
         path = "/home/YOURNAME/v6Ready"
         if path not in sys.path:
             sys.path.insert(0, path)
         from wsgi import app as application

   * Force HTTPS: on.
4. Click **Reload**. Open `https://YOURNAME.pythonanywhere.com`.

**Update after a new commit:** in a Bash console `cd ~/v6Ready && git pull && workon v6ready && pip install -r requirements.txt && flask --app wsgi init-db`, then **Reload** on the Web tab.
`init-db` only adds missing tables. If a release adds columns to an existing table, the release notes will say how to migrate.

The app needs no outbound internet from the server: DNS-over-HTTPS and the IPv6 test run in the visitor's browser, and the agent connects *to* the server.

## Security

- Passwords hashed (scrypt via Werkzeug); login and registration rate-limited (stored in the database, so it works across worker processes).
- Every project route checks ownership; other users' projects return 404.
- CSRF tokens on every browser change request; the agent endpoint uses bearer tokens (only their SHA-256 hash is stored; revocable) and is rate-limited.
- Upload limits: 1 MB for text imports and agent uploads, 5 MB for captures; input validated and size-capped.
- Output is rendered as text by React (no `dangerouslySetInnerHTML`); CSV export neutralises spreadsheet formulas.
- Content-Security-Policy: `default-src 'self'`, no inline scripts or styles; `connect-src` allows only the DNS-over-HTTPS (cloudflare-dns.com, dns.google) and IPv6-test (ipify.org) services. Plus HSTS, nosniff, frame-ancestors none, and a same-origin referrer policy (the browser never sends your page address to outside services).
- Secrets live in `.env` / environment variables, never in git. Configs are cleaned of secrets before saving; captures are never stored.

## Limitations

- Parsers understand common Cisco IOS syntax; other vendors can be imported as CSV.
- `show ip interface brief` has no masks: prefixes are inferred only when another device shares the subnet.
- Map links are inferred from shared subnets, not discovered with CDP/LLDP.
- The original `index.html` still rejects IPv6 text with an embedded IPv4 part and zone IDs, on purpose.
