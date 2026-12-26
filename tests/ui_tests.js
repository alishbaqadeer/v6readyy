// Runs the real index.html in a headless DOM and drives the UI like a user.
const {JSDOM} = require('jsdom'); const fs = require('fs'); const path = require('path');
const html = fs.readFileSync(process.env.HTML || path.join(__dirname, '..', 'index.html'), 'utf8');
function load(pre) {
  const dom = new JSDOM(html, {runScripts: 'dangerously', url: 'https://example.test/', beforeParse(w) { if (pre) pre(w); }});
  return dom.window;
}
const res = [];
function t(no, name, fn) { let ok = false, note = ''; try { const r = fn(); ok = r === true || (r && r.ok); note = (r && r.note) || ''; } catch (e) { note = 'EXC ' + e.message; } res.push([no, name, ok, note]); }
const click = (w, id) => w.document.getElementById(id).dispatchEvent(new w.Event('click'));
const text = (w, id) => w.document.getElementById(id).textContent;
function check(w, v) { w.document.getElementById('i1').value = v; click(w, 'b1'); return text(w, 'o1'); }
function cfg(w, v) { w.document.getElementById('i4').value = v; click(w, 'b4'); return text(w, 'o4'); }

t(1, 'Host bits set (192.168.30.5/24)', () => /Host bits set; network is 192\.168\.30\.0\/24/.test(check(load(), '192.168.30.5/24')));
t(2, 'Longer than /64 + documentation (/80)', () => { const o = check(load(), '2001:db8:1000:30::/80'); return /Longer than \/64 breaks SLAAC/.test(o) && /Documentation range/.test(o); });
t(3, 'Overlap /64 inside /60', () => { const o = check(load(), '2001:db8:1000:10::/64\n2001:db8:1000:10::/60'); return /Overlaps row 2/.test(o) && /Overlaps row 1/.test(o); });
t(4, 'Invalid IPv4 octet (300.1.1.1/24)', () => /Invalid IPv4 address/.test(check(load(), '300.1.1.1/24')));
t(5, 'IPv4 prefix too long (/33)', () => /Prefix too long for IPv4/.test(check(load(), '10.0.0.0/33')));
t(6, 'Invalid IPv6 (2001:::1/64)', () => /Invalid IPv6 address/.test(check(load(), '2001:::1/64')));
t(7, 'ULA accepted (fd12:3456:789a::/48)', () => { const o = check(load(), 'fd12:3456:789a::/48'); return /ULA \(private\)/.test(o) && /OK/.test(o) && !/Errors: [1-9]/.test(o); });
const subs = 'Staff, 192.168.10.0/24\nServers, 10.20.0.0/22\nGuest, 192.168.30.0/24\nLab, 10.99.0.0/24';
function plan(w, p, s) { w.document.getElementById('pfx').value = p; w.document.getElementById('i2').value = s; click(w, 'b2'); return text(w, 'o2'); }
t(8, 'Dual-stack map assigns :: , :1:: , :2:: , :3:: /64s', () => { const o = plan(load(), '2001:db8:1000::/48', subs); return ['2001:db8:1000::/64', '2001:db8:1000:1::/64', '2001:db8:1000:2::/64', '2001:db8:1000:3::/64'].every(x => o.includes(x)); });
t(9, 'IPv4 host count for /22 = 1022', () => plan(load(), '2001:db8:1000::/48', subs).includes('1022'));
t('9b', 'Refuses more subnets than the prefix holds', () => /only holds 2 /.test(plan(load(), '2001:db8:1000::/63', subs)));
t('9c', 'Refuses IPv4 site prefix', () => /must be IPv6/.test(plan(load(), '10.0.0.0/8', subs)));
t(10, 'IPv4-only interface warning', () => /Gi0\/1 is IPv4-only|GigabitEthernet0\/1 is IPv4-only/.test(cfg(load(), 'ipv6 unicast-routing\ninterface GigabitEthernet0/1\n ip address 10.20.0.1 255.255.252.0')));
t(11, 'Blanket ICMP deny with no permit', () => /Blanket ICMP deny/.test(cfg(load(), 'ipv6 access-list X\n deny icmp any any\n deny ipv6 any any')));
t(12, 'Missing ipv6 unicast-routing = FAIL', () => { const o = cfg(load(), 'interface Gi0/0\n ipv6 address 2001:db8::1/64'); return /FAIL/.test(o) && /unicast-routing/.test(o); });
t('12b', 'Non-contiguous mask rejected', () => /Mask is not contiguous/.test(cfg(load(), 'interface Gi0/0\n ip address 10.0.0.1 255.0.255.0')));
t('12c', 'Valid dual-stack config has 0 failures', () => /0 failure\(s\)/.test(cfg(load(), 'ipv6 unicast-routing\ninterface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n ipv6 address 2001:db8:1::1/64')));
t(13, 'Script/img tags in input stay as text', () => {
  const w = load(); const payload = '<img src=x onerror=window.__x=1>, 10.0.0.0/8\n<script>window.__x=1</script>, 192.168.0.0/16';
  w.document.getElementById('i1').value = payload; click(w, 'b1');
  const out = w.document.getElementById('o1');
  const bad = out.querySelector('script, img, iframe, svg, object');
  const cfgOut = (() => { w.document.getElementById('i4').value = 'interface <script>1</script>'; click(w, 'b4'); return w.document.getElementById('o4'); })();
  return {ok: !bad && !cfgOut.querySelector('script') && w.__x === undefined && out.textContent.includes('<script>'), note: 'no active elements created'};
});
t(14, 'Checklist saves to localStorage', () => { const w = load(); const cb = w.document.getElementById('c0'); cb.checked = true; cb.dispatchEvent(new w.Event('change')); return JSON.parse(w.localStorage.getItem('v6ready.steps'))['0'].d === true; });
t(15, 'Tampered localStorage does not break page', () => { const w = load(w => w.localStorage.setItem('v6ready.steps', '{"0":{"d":"yes","n":{"x":1}},"1":{"d":true,"n":"' + 'A'.repeat(1000) + '"}}')); const first = w.document.getElementById('c0').checked; const note = w.document.querySelectorAll('#steps input[type=text]')[1].value.length; return {ok: first === false && note === 300, note: 'bad types dropped, long note cut to 300'}; });
t(16, 'Corrupt (non-JSON) localStorage tolerated', () => { const w = load(w => w.localStorage.setItem('v6ready.steps', '{not json')); return w.document.querySelectorAll('.step').length === 11; });
t(17, 'Line limit: 600 lines -> max 500 rows', () => { const w = load(); const v = Array.from({length: 600}, (_, i) => `10.${i % 250}.${Math.floor(i / 250)}.0/24`).join('\n'); w.document.getElementById('i1').value = v; click(w, 'b1'); return w.document.querySelectorAll('#o1 tr').length === 501; });
t(18, 'Textarea size capped (maxlength)', () => { const w = load(); return ['i1', 'i2', 'i4'].every(i => +w.document.getElementById(i).maxLength > 0 && w.document.getElementById(i).maxLength <= 60000); });

// static security scan of the shipped file
const scan = {'fetch(': /fetch\s*\(/, 'XMLHttpRequest': /XMLHttpRequest/, 'WebSocket': /WebSocket/, 'innerHTML': /\.innerHTML/, 'outerHTML': /outerHTML/, 'insertAdjacentHTML': /insertAdjacentHTML/, 'eval(': /\beval\s*\(/, 'new Function': /new Function/, 'document.write': /document\.write/, 'external src/href (http)': /(src|href)\s*=\s*["']https?:/i, 'cookie': /document\.cookie/};
t(19, 'Static scan: no dangerous APIs / external URLs', () => { const hits = Object.entries(scan).filter(([k, r]) => r.test(html)).map(([k]) => k); return {ok: hits.length === 0, note: hits.length ? 'FOUND ' + hits.join(',') : 'checked ' + Object.keys(scan).length + ' patterns'}; });
t(20, 'CSP meta present with default-src none', () => /Content-Security-Policy"\s+content="default-src 'none'/.test(html));
t(21, 'Referrer policy no-referrer', () => /name="referrer" content="no-referrer"/.test(html));

let pass = 0; for (const [no, name, ok, note] of res) { pass += ok; console.log(String(no).padEnd(4), ok ? 'PASS' : 'FAIL', name, note ? '(' + note + ')' : ''); }
console.log(`\n${pass}/${res.length} passed`);
