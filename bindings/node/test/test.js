'use strict';
// Needs FERROTLS_TEST_PKI and FERROTLS_LIB and `npm install` (koffi). STATUS: passes with koffi 2.x on Node 22, Linux x86-64.
const fs = require('fs');
const path = require('path');
const ft = require('../ferrotls');
const pki = process.env.FERROTLS_TEST_PKI;
if (!pki) { console.error('FERROTLS_TEST_PKI not set'); process.exit(2); }
const rd = (n) => fs.readFileSync(path.join(pki, n));
let failures = 0;
const check = (ok, what) => { console.log((ok ? 'ok   ' : 'FAIL ') + what); if (!ok) failures++; };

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
function pair(name) {
  const roots = new ft.Roots(); roots.addPem(rd('ca.pem'));
  const cc = new ft.ClientConfig(roots); cc.setAlpn('h2', 'http/1.1');
  const sc = new ft.ServerConfig(rd('cert.pem'), rd('key.pem')); sc.setAlpn('http/1.1');
  const c = ft.Session.client(cc, name), s = ft.Session.server(sc);
  c.advance();
  return [c, s];
}

check(ft.abiVersion() === 1 && ft.version().length > 0, 'version');
{
  const [c, s] = pair('ferro.test');
  pump(c, s);
  check(!c.handshaking && !s.handshaking, 'handshake completes');
  check(c.protocol === 'TLS 1.3', 'TLS 1.3');
  check(c.alpn !== null && c.alpn.toString() === 'http/1.1', 'ALPN http/1.1');
  c.write('hello from node'); pump(c, s);
  const r = s.read();
  check(r.data.toString() === 'hello from node' && r.status === ft.OK, 'data client->server');
  c.closeNotify(); pump(c, s);
  check(s.read().status === ft.CLEAN_EOF, 'clean EOF after close_notify');
}
{
  const [c, s] = pair('other.example');
  let refused = false;
  try { pump(c, s); } catch (e) { refused = e instanceof ft.FerroError && e.status < 0; }
  check(refused, 'wrong server name is refused');
}

// ---- DTLS (written, not run)
const PEER = Buffer.from('peer-1');
function dpump(c, l, s, now) {
  for (let i = 0; i < 60; i++) {
    let moved = false;
    for (const d of c.transmitAll()) {
      moved = true;
      if (!s) {
        const a = l.accept(PEER, d, now);
        if (a.kind === ft.REPLY) c.handleDatagram(a.reply, now); else if (a.kind === ft.OK) s = a.session;
      } else s.handleDatagram(d, now);
    }
    if (s) for (const d of s.transmitAll()) { moved = true; c.handleDatagram(d, now); }
    if (!moved) break;
  }
  return [c, s];
}
function dpair(cc, sc, v, co, so) {
  const l = new ft.DtlsListener(sc, so, 1000n);
  return dpump(ft.DtlsSession.client(cc, 'ferro.test', v, co, 1000n), l, null, 1000n);
}
const statusOf = (fn) => { try { fn(); return 0; } catch (e) { if (e instanceof ft.FerroError) return e.status; throw e; } };
{
  const roots = new ft.Roots(); roots.addPem(rd('ca.pem'));
  const cc = new ft.ClientConfig(roots), sc = new ft.ServerConfig(rd('cert.pem'), rd('key.pem'));
  for (const v of [13, 12]) {
    const want = `DTLS 1.${v - 10}`;
    const [c, s] = dpair(cc, sc, v, null, null);
    check(!c.handshaking && !s.handshaking && c.protocol === want && s.protocol === want, `${want} handshake completes`);
    c.write('ping'); dpump(c, null, s, 1000n);
    const r = s.read();
    check(r.data.toString() === 'ping' && r.status === ft.OK, `${want} data client->server`);
    check(c.exportKeyingMaterial('EXPERIMENTAL-node', 32).equals(s.exportKeyingMaterial('EXPERIMENTAL-node', 32)), `${want} exporter agrees`);
    c.closeNotify(); dpump(c, null, s, 1000n);
    check(s.read().status === ft.CLEAN_EOF, `${want} clean EOF`);
  }
  const [c13, s13] = dpair(cc, sc, 13, null, null);
  c13.keyUpdate(true); dpump(c13, null, s13, 1000n); c13.write('after'); dpump(c13, null, s13, 1000n);
  check(s13.read().data.toString() === 'after', 'DTLS 1.3 KeyUpdate keeps data flowing');
  const o = { srtpProfiles: [7, 1], srtpRequired: true };
  const [a, b] = dpair(cc, sc, 13, o, o);
  const ka = a.srtpKeys(), kb = b.srtpKeys();
  check(a.srtpProfile === 7 && ka.clientWriteKey.length === 16 && ka.clientWriteKey.equals(kb.clientWriteKey) && ka.serverWriteSalt.equals(kb.serverWriteSalt), 'SRTP keys agree');
  check(statusOf(() => ft.DtlsSession.client(cc, 'ferro.test', 11, null, 0n)) === ft.ERR_ARGUMENT, 'bad DTLS version refused');
  const [ci, si] = dpair(cc, sc, 13, { connectionId: 4 }, { connectionId: 8 });
  check(ci.connectionId.length === 4 && si.connectionId.length === 8 && ci.peerConnectionId.equals(si.connectionId) && si.peerConnectionId.equals(ci.connectionId), 'connection IDs negotiated');
  ci.write('via id'); const dg = ci.pollTransmit();
  check(ft.datagramConnectionId(dg, 8).equals(si.connectionId) && ft.datagramConnectionId(dg, 0) === null, "a datagram names the server's ID");
  check(dpair(cc, sc, 12, { connectionId: 4 }, { connectionId: 8 })[0].connectionId.length === 4, 'DTLS 1.2 has connection IDs too (tls12_cid)');
  const tk = new ft.ServerConfig(rd('cert.pem'), rd('key.pem')); tk.enableSessionTickets(0);
  const first = dpair(cc, tk, 13, null, null), second = dpair(cc, tk, 13, null, null);
  check(!first[0].resumed && second[0].resumed && second[1].resumed, 'DTLS 1.3 resumes from a ticket');
  const psk = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
  for (const mode of ['dhe', 'ke_only']) {
    const ps = ft.ServerConfig.pskOnly(); ps.addExternalPsk('dev-1', psk, { mode });
    const pc = ft.ClientConfig.pskOnly(); pc.setExternalPsk('dev-1', psk, { mode });
    const [x, y] = dpair(pc, ps, 13, null, null), ke = mode === 'ke_only';
    check(x.usedExternalPsk && x.pskKe === ke && y.pskKe === ke && y.pskIdentity.toString() === 'dev-1' && x.pskIdentity === null, `external PSK (${mode}) between certificate-less endpoints`);
  }
  check(statusOf(() => ft.ClientConfig.pskOnly().setExternalPsk('id', 'short')) !== 0, 'a short PSK secret is refused');
  let bad = false; try { ft.ClientConfig.pskOnly().setExternalPsk('id', psk, { mode: 'bogus' }); } catch (e) { bad = e instanceof TypeError; }
  check(bad, 'an unknown PSK mode name is refused');
}
{
  // post-handshake client authentication over TCP (the Node binding has no client identity yet: only the refusal paths are checked)
  const roots = new ft.Roots(); roots.addPem(rd('ca.pem'));
  const sc = new ft.ServerConfig(rd('cert.pem'), rd('key.pem')); sc.setClientAuthPostHandshake(roots);
  const c = ft.Session.client(new ft.ClientConfig(roots), 'ferro.test'), s = ft.Session.server(sc);
  c.advance(); pump(c, s);
  check(s.postAuthState === 'none' && c.postAuthState === null, 'post-auth: states before asking');
  check(statusOf(() => c.requestClientAuth()) === -1, 'a client cannot ask');
  check(statusOf(() => s.requestClientAuth()) === -6, 'no extension offered: PEER_INCOMPATIBLE');
}
{
  // single-use tickets and HelloRetryRequest cookies
  check(statusOf(() => new ft.ServerConfig(rd('cert.pem'), rd('key.pem')).enableTicketReplayProtection(0)) !== 0, 'replay capacity 0 refused');
  const roots = new ft.Roots(); roots.addPem(rd('ca.pem'));
  const sc = new ft.ServerConfig(rd('cert.pem'), rd('key.pem')); sc.enableSessionTickets(); sc.enableTicketReplayProtection(64);
  const cc = new ft.ClientConfig(roots);
  const res = [];
  for (const want of [false, true]) {
    const c = ft.Session.client(cc, 'ferro.test'), s = ft.Session.server(sc);
    c.advance(); pump(c, s); pump(s, c); res.push(c.resumed === want);
  }
  check(res.every(Boolean), 'replay protection on: the first ticket still resumes once');
  check(statusOf(() => new ft.ServerConfig(rd('cert.pem'), rd('key.pem')).enableRetryCookies('short', 60)) !== 0, 'short cookie secret refused');
  const ck = new ft.ServerConfig(rd('cert.pem'), rd('key.pem')); ck.enableRetryCookies('k'.repeat(32), 60, true);
  const c = ft.Session.client(new ft.ClientConfig(roots), 'ferro.test'); c.advance();
  const hrr = ck.statelessHelloRetry(c.takeOutput());
  check(hrr !== null, 'stateless front-end answers with a HelloRetryRequest');
  c.feed(hrr); c.advance();
  const s = ft.Session.server(ck); s.feed(c.takeOutput()); s.advance(); pump(c, s);
  check(!c.handshaking && !s.handshaking, 'handshake completes on a NEW session after the stateless retry');
  const plain = new ft.ServerConfig(rd('cert.pem'), rd('key.pem'));
  const c3 = ft.Session.client(new ft.ClientConfig(roots), 'ferro.test'); c3.advance();
  check(plain.statelessHelloRetry(c3.takeOutput()) === null, 'no cookies configured: the front-end never retries');
}
process.exit(failures === 0 ? 0 : 1);
