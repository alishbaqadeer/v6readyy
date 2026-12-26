// Loads the validator core straight out of index.html (no copy, so the test
// always exercises the code that is actually deployed) and runs test input.
const fs = require('fs');
const src = fs.readFileSync(process.argv[2], 'utf8');
const core = src.slice(src.indexOf('const ALL='), src.indexOf('function lines('));
const J = new Function(core + ';return {cidr,cls,f6,f4,fmt};')();
const inp = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
const out = {};

out.cases = inp.cases.map(s => {
  const c = J.cidr(s);
  return c.err ? {ok: false} : {ok: true, net: J.fmt(c), host: c.host, type: J.cls(c)};
});

// overlap test: same comparison the Address check tab uses
out.overlaps = inp.nets.map(list => {
  const cs = list.map(s => J.cidr(s)), pairs = [];
  for (let i = 0; i < cs.length; i++) for (let j = i + 1; j < cs.length; j++) {
    const a = cs[i], b = cs[j];
    if (a.f === b.f && a.net <= b.end && b.net <= a.end) pairs.push(i + ',' + j);
  }
  return pairs;
});

// dual-stack map test: same formula the Dual-stack map tab uses
out.plans = inp.plans.map(p => {
  const pf = J.cidr(p.prefix);
  if (pf.err || pf.f !== 6 || pf.p > 64) return {refuse: true};
  if (BigInt(p.count) > (1n << BigInt(64 - pf.p))) return {refuse: true};
  const r = [];
  for (let i = 0; i < p.count; i++) r.push(J.f6(pf.net | (BigInt(i) << 64n)) + '/64');
  return {refuse: false, subnets: r};
});

// timing: 500 mixed valid lines, parse + classify, and with the overlap pass
const lines = inp.bench;
const t = [], t2 = [];
for (let k = 0; k < 200; k++) {
  let s = process.hrtime.bigint();
  const cs = lines.map(l => { const c = J.cidr(l); J.cls(c); return c; });
  t.push(Number(process.hrtime.bigint() - s) / 1e6);
  s = process.hrtime.bigint();
  let n = 0;
  for (let i = 0; i < cs.length; i++) for (let j = i + 1; j < cs.length; j++)
    if (cs[i].f === cs[j].f && cs[i].net <= cs[j].end && cs[j].net <= cs[i].end) n++;
  t2.push(t[k] + Number(process.hrtime.bigint() - s) / 1e6);
}
out.bench = {parse: t, full: t2};
console.log(JSON.stringify(out));
