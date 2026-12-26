// IPv4/IPv6 validator, copied unchanged from the original V6READY index.html
// (the code cross-checked against Python on 50,000 inputs). Do not edit by
// hand: frontend/tests/cidr.test.mjs checks it still matches index.html.
/* eslint-disable */
const ALL=(1n<<128n)-1n;
function p4(s){const m=/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);if(!m)return null;let v=0n;for(let i=1;i<5;i++){if((m[i].length>1&&m[i][0]==='0')||+m[i]>255)return null;v=(v<<8n)|BigInt(m[i])}return v}
function p6(s){if(!/^[0-9a-fA-F:]{2,39}$/.test(s)||s.includes(':::'))return null;const d=s.split('::');if(d.length>2)return null;const h=d[0]?d[0].split(':'):[];const t=d.length==2&&d[1]?d[1].split(':'):[];let g;if(d.length==1){if(h.length!=8)return null;g=h}else{if(h.length+t.length>7)return null;g=h.concat(Array(8-h.length-t.length).fill('0'),t)}let v=0n;for(const x of g){if(!/^[0-9a-fA-F]{1,4}$/.test(x))return null;v=(v<<16n)|BigInt('0x'+x)}return v}
function f6(v){const g=[];for(let i=7;i>=0;i--)g.push(Number((v>>BigInt(i*16))&0xffffn).toString(16));let bs=-1,bl=0;for(let i=0;i<8;){if(g[i]==='0'){let j=i;while(j<8&&g[j]==='0')j++;if(j-i>bl&&j-i>1){bs=i;bl=j-i}i=j}else i++}return bs<0?g.join(':'):g.slice(0,bs).join(':')+'::'+g.slice(bs+bl).join(':')}
function f4(v){return[24,16,8,0].map(s=>Number((v>>BigInt(s))&255n)).join('.')}
function cidr(s){s=s.trim();const m=/^([^\/]+)\/(\d{1,3})$/.exec(s);if(!m)return{err:'Expected address/prefix'};const p=+m[2],f=m[1].includes(':')?6:4,bits=f==6?128:32;const a=f==6?p6(m[1]):p4(m[1]);if(a===null)return{err:'Invalid IPv'+f+' address'};if(p>bits)return{err:'Prefix too long for IPv'+f+' (max '+bits+')'};const hm=(1n<<BigInt(bits-p))-1n;const net=a&~hm&((1n<<BigInt(bits))-1n);return{f,bits,p,a,net,end:net|hm,host:a!==net}}
const fmt=c=>(c.f==6?f6(c.net):f4(c.net))+'/'+c.p;
const R6=[['::1',128,'loopback'],['::',128,'unspecified'],['fe80::',10,'link-local'],['fc00::',7,'ULA (private)'],['ff00::',8,'multicast'],['2001:db8::',32,'documentation'],['2000::',3,'global unicast']];
const R4=[['10.0.0.0',8,'private'],['172.16.0.0',12,'private'],['192.168.0.0',16,'private'],['127.0.0.0',8,'loopback'],['169.254.0.0',16,'link-local'],['100.64.0.0',10,'CGNAT space'],['192.0.2.0',24,'documentation'],['198.51.100.0',24,'documentation'],['203.0.113.0',24,'documentation'],['224.0.0.0',4,'multicast']];
function cls(c){for(const[b,p,n]of(c.f==6?R6:R4)){const a=c.f==6?p6(b):p4(b),sh=BigInt(c.bits-p);if(c.p>=p&&(c.net>>sh)==(a>>sh))return n}return c.f==6?'unallocated':'public'}

export { p4, p6, f4, f6, cidr, cls, fmt };

// Small helpers for the forms.
export function checkAddr(text, family) {
  const s = String(text || '').trim();
  if (!s) return null;
  const c = cidr(s.includes('/') ? s : s + (s.includes(':') ? '/128' : '/32'));
  if (c.err) return c.err;
  if (family && c.f !== family) return 'Not an IPv' + family + ' address';
  return null;
}
