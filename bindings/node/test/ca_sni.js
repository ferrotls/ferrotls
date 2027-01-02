'use strict';
// Needs FERROTLS_LIB (and `npm install`). Local CA, SNI certificate resolver, delegated-credential refusal paths.
const ft = require('../ferrotls');
let failures = 0;
const check = (ok, what) => { console.log((ok ? 'ok   ' : 'FAIL ') + what); if (!ok) failures++; };
const statusOf = (fn) => { try { fn(); return 0; } catch (e) { return e.status === undefined ? 'js:' + e.message : e.status; } };

function pump(a, b) {
  for (let i = 0; i < 16; i++) {
    let moved = false;
    for (const [src, dst] of [[a, b], [b, a]]) {
      const o = src.takeOutput();
      if (o.length) { dst.feed(o); dst.advance(); moved = true; }
    }
    if (!moved) break;
  }
}
function handshake(cfgServer, cfgClient, name) {
  const c = ft.Session.client(cfgClient, name), s = ft.Session.server(cfgServer);
  c.advance(); pump(c, s);
  return { c, s };
}

const ca = ft.CertificateAuthority.create('node test CA', 30, ['example.test']);
const roots = new ft.Roots(); check(roots.addPem(ca.certPem()) === 1, 'CA certificate loads as one root');
check(ca.certPem().toString().startsWith('-----BEGIN CERTIFICATE-----'), 'CA certificate is PEM');
const again = ft.CertificateAuthority.fromPem(ca.certPem(), ca.keyPem());
check(again.certPem().equals(ca.certPem()), 'CA reloads from PEM');
check(statusOf(() => ft.CertificateAuthority.create('x', 1, ['10.0.0.0/99'])) !== 0, 'a bad permitted range is refused');
check(statusOf(() => ca.issueLeaf('bad name')) !== 0, 'an invalid name is refused');
check(statusOf(() => ft.CertificateAuthority.create('x', 0)) !== 0, 'zero days refused');

const mk = (n) => { const l = ca.issueLeaf(n); return new ft.ServerIdentity(l.certPem, l.keyPem); };
const ids = { 'a.example.test': mk('a.example.test'), 'b.example.test': mk('b.example.test') };
const fb = ca.issueLeaf('fallback.example.test');
const seen = [];
const sc = new ft.ServerConfig(fb.certPem, fb.keyPem);
sc.setAlpn('http/1.1');
sc.setCertResolver((name, alpn) => { seen.push([name, alpn]); return name ? ids[name] || null : null; });

for (const n of ['a.example.test', 'b.example.test']) {
  const cc = new ft.ClientConfig(roots); cc.setAlpn('h2', 'http/1.1');
  const { c, s } = handshake(sc, cc, n);
  check(!c.handshaking && !s.handshaking, `${n}: handshake completes through the resolver`);
  check(s.serverName === n, `${n}: server sees the SNI name`);
  check(c.alpn && c.alpn.toString() === 'http/1.1', `${n}: h2 offer lands on http/1.1`);
}
check(seen.length === 2 && seen[0][0] === 'a.example.test' && seen[0][1].join() === 'h2,http/1.1', 'resolver got the name and the ALPN offer');
{ // no opinion -> fallback certificate (valid for fallback.example.test)
  const cc = new ft.ClientConfig(roots);
  const { c, s } = handshake(sc, cc, 'fallback.example.test');
  check(!c.handshaking && !s.handshaking, 'no opinion: the default certificate is served');
}
{ // untrusted CA
  const other = new ft.Roots(); const ca2 = ft.CertificateAuthority.create('other CA', 30); other.addPem(ca2.certPem());
  const st = statusOf(() => handshake(sc, new ft.ClientConfig(other), 'a.example.test'));
  check(st === -4, 'a client that does not trust the CA refuses the certificate (status -4)');
}
{ // resolver exception is contained
  const sc2 = new ft.ServerConfig(fb.certPem, fb.keyPem);
  sc2.setCertResolver(() => { throw new Error('boom'); });
  const { c, s } = handshake(sc2, new ft.ClientConfig(roots), 'fallback.example.test');
  check(!c.handshaking && !s.handshaking && sc2.resolverError && sc2.resolverError.message === 'boom', 'a throwing resolver is contained, default certificate used');
}
{ // a name the CA's constraint does not cover: issued, but a verifying client refuses it
  const l = ca.issueLeaf('evil.other'); const sc3 = new ft.ServerConfig(l.certPem, l.keyPem);
  // the FerroTLS client enforces the trust anchor's nameConstraints (Step 213): certificate status -4
  check(statusOf(() => handshake(sc3, new ft.ClientConfig(roots), 'evil.other')) === -4, 'a certificate outside the CA constraint is refused by the client');
}
{ // client session has no server name
  const c = ft.Session.client(new ft.ClientConfig(roots), 'a.example.test');
  check(statusOf(() => c.serverName) !== 0, 'serverName on a client session is an error');
}
{ // delegated credentials: refusal paths and offer
  const l = ca.issueLeaf('dc.example.test');
  check(statusOf(() => ft.issueDelegatedCredential(l.certPem, l.keyPem, 3600)) !== 0, 'a certificate without DelegationUsage cannot issue a credential');
  const cc = new ft.ClientConfig(roots); cc.offerDelegatedCredentials();
  const { c, s } = handshake(new ft.ServerConfig(l.certPem, l.keyPem), cc, 'dc.example.test');
  check(!c.handshaking && !s.handshaking && c.delegatedCredential === false, 'offering without a served credential: normal handshake, no credential used');
}
for (const i of Object.values(ids)) i.close();
sc.close(); ca.close(); again.close();
process.exit(failures === 0 ? 0 : 1);
