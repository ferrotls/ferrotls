'use strict';
// Event-driven API (net.js): echo, large transfer, refusal of wrong name / unknown CA, truncation, SNI, resumption, HTTPS client and server.
const assert = require('assert');
const ft = require('../ferrotls');
const tls = require('../net');

let failures = 0;
const results = [];
async function test(name, fn) {
  try { await Promise.race([fn(), new Promise((_, rej) => setTimeout(() => rej(new Error('timeout (20 s)')), 20000))]); console.log('ok   ' + name); }
  catch (e) { failures++; console.log('FAIL ' + name + ': ' + (e && e.stack || e)); }
}
const listen = (srv) => new Promise((res) => srv.listen(0, '127.0.0.1', () => res(srv.address().port)));
const collect = (s) => new Promise((res, rej) => { const b = []; s.on('data', (d) => b.push(d)); s.on('end', () => res(Buffer.concat(b))); s.on('error', rej); });

const ca = ft.CertificateAuthority.create('node net test CA', 30);
const caPem = ca.certPem();
const leaf = (...names) => ca.issueLeaf(names);
const sOpts = (names, extra = {}) => { const l = leaf(...names); return { cert: l.certPem, key: l.keyPem, ...extra }; };

(async () => {
  await test('echo, ALPN, version, large transfer, clean close', async () => {
    const srv = tls.createServer(sOpts(['localhost'], { alpn: ['h2', 'http/1.1'] }), (s) => s.pipe(s));
    const port = await listen(srv);
    const c = await tls.connectAsync({ host: '127.0.0.1', servername: 'localhost', port, ca: caPem, alpn: ['http/1.1'] });
    assert.strictEqual(c.protocol, 'TLS 1.3');
    assert.strictEqual(c.alpnProtocol, 'http/1.1');
    const big = require('crypto').randomBytes(3 << 20);
    const got = collect(c);
    c.end(big);               // end() sends close_notify after the data; the echo server then ends too
    assert.ok((await got).equals(big));
    srv.close();
  });

  await test('wrong name and unknown CA are refused', async () => {
    const srv = tls.createServer(sOpts(['localhost']), (s) => s.pipe(s));
    srv.on('tlsClientError', () => {});
    const port = await listen(srv);
    await assert.rejects(tls.connectAsync({ host: '127.0.0.1', servername: 'other.test', port, ca: caPem }), /certificate|CERTIFICATE|ferrotls/i);
    const other = ft.CertificateAuthority.create('someone else', 30);
    await assert.rejects(tls.connectAsync({ host: '127.0.0.1', servername: 'localhost', port, ca: other.certPem() }));
    srv.close();
  });

  await test('no usable CA material is an error, not "trust nothing silently"', async () => {
    assert.throws(() => tls.connect({ host: '127.0.0.1', port: 1, servername: 'localhost', ca: 'not a certificate' }));
  });

  await test('truncation without close_notify is an error, not an end', async () => {
    const srv = tls.createServer(sOpts(['localhost']), (s) => { s.session.write('partial'); s._flush(); s.raw.destroy(); });
    const port = await listen(srv);
    const c = await tls.connectAsync({ host: '127.0.0.1', servername: 'localhost', port, ca: caPem });
    const seen = [];
    c.on('data', (d) => seen.push(d));
    await new Promise((res) => c.once('error', (e) => { seen.push(e); res(); }));
    assert.ok(seen.some((x) => x instanceof Error), 'expected an error');
    srv.close();
  });

  await test('SNI chooser and servername', async () => {
    const mk = (n) => { const l = leaf(n); return new ft.ServerIdentity(l.certPem, l.keyPem); };
    const ids = { 'a.example.test': mk('a.example.test'), 'b.example.test': mk('b.example.test') };
    const srv = tls.createServer(sOpts(['fallback.example.test'], { sniCallback: (name) => ids[name] || null }), (s) => { s.end(s.servername || ''); });
    const port = await listen(srv);
    for (const n of Object.keys(ids)) {
      const c = await tls.connectAsync({ host: '127.0.0.1', servername: n, port, ca: caPem });
      assert.strictEqual((await collect(c)).toString(), n);
    }
    srv.close();
  });

  await test('resumption with a shared client config', async () => {
    const srv = tls.createServer(sOpts(['localhost'], { sessionTickets: true }), (s) => s.pipe(s));
    const port = await listen(srv);
    const roots = new ft.Roots(); roots.addPem(caPem);
    const cfg = new ft.ClientConfig(roots);
    const flags = [];
    for (let i = 0; i < 2; i++) {
      const c = await tls.connectAsync({ host: '127.0.0.1', servername: 'localhost', port, config: cfg });
      c.write('x');
      await new Promise((res) => c.once('data', res));
      flags.push(c.resumed);
      c.end();
      await new Promise((res) => c.once('close', res));
    }
    assert.deepStrictEqual(flags, [false, true]);
    srv.close();
  });

  await test('HTTPS client and server', async () => {
    const h = tls.createHttpsServer(sOpts(['localhost'], { alpn: ['http/1.1'] }), (req, res) => {
      if (req.url === '/big') { res.end(Buffer.alloc(900000, 'h')); return; }
      if (req.method === 'POST') { const b = []; req.on('data', (d) => b.push(d)); req.on('end', () => res.end(Buffer.concat(b).reverse())); return; }
      res.setHeader('content-type', 'text/plain'); res.end('hello over FerroTLS');
    });
    const port = await listen(h);
    const base = `https://localhost:${port}`;
    const opt = { ca: caPem };
    const r = await tls.get(base + '/hello', opt);
    assert.strictEqual(r.status, 200); assert.strictEqual(r.body.toString(), 'hello over FerroTLS');
    assert.strictEqual((await tls.get(base + '/big', opt)).body.length, 900000);
    assert.strictEqual((await tls.request(base + '/p', { ...opt, method: 'POST', body: 'abcdef' })).body.toString(), 'fedcba');
    const many = await Promise.all(Array.from({ length: 20 }, () => tls.get(base + '/hello', opt)));
    assert.ok(many.every((x) => x.body.toString() === 'hello over FerroTLS'));
    await assert.rejects(tls.get(`https://127.0.0.1:${port}/hello`, opt));   // IP address not in the certificate
    await assert.rejects(tls.get('http://localhost/'), /https/);
    h.close();
  });

  process.exit(failures === 0 ? 0 : 1);
})();
