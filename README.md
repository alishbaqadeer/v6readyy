# V6READY: IPv6 readiness and dual-stack planning

A tool for planning an IPv4 to IPv6 transition. It validates address plans, maps IPv4 subnets to IPv6 /64s,
tracks transition steps and checks router configurations. Computer Networks course project by
Alishba Memon and Haram Shahzad.

**Live page:** https://alishbaqadeer.github.io/v6Ready/

![Architecture](docs/architecture.svg)

## What it does

| Tab | Purpose |
|---|---|
| Address check | Validates IPv4/IPv6 CIDR blocks. Normalises them, labels their type, and flags host bits, prefixes longer than /64, documentation or link-local ranges, and overlaps. |
| Dual-stack map | Turns a site prefix (for example a /48) plus a list of IPv4 subnets into one IPv6 /64 per subnet. |
| Checklist | Eleven transition steps with notes, saved in the browser, with a text report. |
| Config check | Reads a Cisco-style config and reports a missing `ipv6 unicast-routing`, bad addresses or masks, IPv4-only interfaces, and ICMP filtering that breaks Neighbor Discovery. |

## Components

1. **Web interface** (`index.html`): single file, runs fully in the browser.
2. **Local backend** (`backend/v6ready.py`): same rules implemented with Python's `ipaddress` module, with SQLite history.
3. **Verification** (`tests/`): JS vs Python cross-check and a headless UI test suite.
4. **Networking demonstration** (`lab/`): a router and two hosts running dual-stack, with measurement and capture scripts.

## Run it

    # web page
    open index.html            # or any static file server

    # backend
    cd backend
    python v6ready.py check  ../samples/plans.txt
    python v6ready.py plan   2001:db8:1000::/48 ../samples/subnets.txt
    python v6ready.py config ../samples/router.cfg
    python v6ready.py history 10

    # tests
    cd tests && npm install jsdom && node ui_tests.js && python crosscheck.py

    # lab (Linux, needs root; see lab/capture_and_filters.md)
    sudo lab/lab_netns.sh up && sudo lab/measure.sh 5

## Results (details in `docs/TEST_PLAN.md`)

- 0 disagreements with Python's `ipaddress` on 50,000 generated inputs, 269,100 overlap pairs and 602 subnet plans.
- 25 of 25 UI and security checks pass; 3 of 3 deliberately injected bugs were caught.
- 500 lines validated in about 4 to 10 ms in JavaScript.

## Security

- Served over HTTPS (GitHub Pages).
- Content-Security-Policy `default-src 'none'`: no outside scripts, requests or forms.
- Output is written with `textContent` only, so pasted input cannot run as script.
- Input limits (500 lines, size caps), anchored validation, and type-checked local storage.
- No cookies, no third-party code, no server, no secrets in the repository.
- Backend uses parameterised SQL only.

## Limitations

- The config checker understands only simple Cisco-style syntax.
- IPv6 text with an embedded IPv4 part and zone IDs are rejected on purpose.
- Live DNS (AAAA) checks and NAT64/DNS64 planning are not included.
- HTTP headers such as HSTS cannot be set from a page; GitHub Pages does not allow custom headers.

## Repository layout

    index.html            web app
    backend/v6ready.py    Python validator + SQLite history
    tests/                crosscheck.py, run_js.js, ui_tests.js
    lab/                  netns lab, measurement and capture notes, Packet Tracer config
    docs/                 architecture.svg, TEST_PLAN.md, DEMO_SCRIPT.md
    samples/              example inputs
