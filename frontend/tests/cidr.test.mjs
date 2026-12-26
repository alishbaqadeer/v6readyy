// The React copy of the validator must stay identical to index.html.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { cidr, cls, fmt, checkAddr } from '../src/lib/cidr.js'

test('validator core matches index.html byte for byte', () => {
  const html = readFileSync(new URL('../../index.html', import.meta.url), 'utf8')
  const core = html.slice(html.indexOf('const ALL='), html.indexOf('function lines('))
  const mine = readFileSync(new URL('../src/lib/cidr.js', import.meta.url), 'utf8')
  assert.ok(mine.includes(core))
})

test('same answers as the original UI tests', () => {
  assert.equal(fmt(cidr('192.168.30.5/24')), '192.168.30.0/24')
  assert.ok(cidr('192.168.30.5/24').host)
  assert.match(cidr('300.1.1.1/24').err, /Invalid IPv4/)
  assert.match(cidr('2001:::1/64').err, /Invalid IPv6/)
  assert.equal(cls(cidr('fd12:3456:789a::/48')), 'ULA (private)')
  assert.equal(checkAddr('10.0.0.1', 4), null)
  assert.match(checkAddr('10.0.0.1', 6), /Not an IPv6/)
})
