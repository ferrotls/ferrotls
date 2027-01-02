'use strict';
// Event-driven API in the style of node:tls, on top of the sans-IO binding: connect(), createServer(), TLSSocket (a stream.Duplex), and HTTPS helpers.
//
//   const ft = require('./ferrotls'), tls = require('./net');
//   const s = tls.connect({ host: 'example.org', port: 443, ca: pem }, () => s.end('GET / HTTP/1.0\r\n\r\n'));
//   s.on('data', (d) => process.stdout.write(d));
//
// Certificate verification cannot be turned off (the C ABI has no switch for it). Without `ca` or `roots` the system trust store is used (Linux).
// STATUS: tested with Node 22 / koffi 2.x on Linux x86-64 (test/net.js). Not Security-reviewed.
const net = require('net');
const http = require('http');
const { Duplex } = require('stream');
const ft = require('./ferrotls');

const CHUNK = 16384;

function makeRoots(o) {
  if (o.roots) return o.roots;
  if (o.ca !== undefined) {
    const r = new ft.Roots();
    const list = Array.isArray(o.ca) ? o.ca : [o.ca];
    let n = 0;
    for (const pem of list) n += r.addPem(pem);
    if (n === 0) throw new Error('no usable certificate in `ca`');
    return r;
  }
  return ft.Roots.fromSystem();
}

/** A TLS connection over a net.Socket (or any Duplex). Events: 'secureConnect' (client) / 'secure' (server) when the handshake is done, 'data', 'end', 'error'. */
class TLSSocket extends Duplex {
  constructor(raw, session, { server = false } = {}) {
    super({ allowHalfOpen: false });
    this.raw = raw;
    this.session = session;
    this.isServer = server;
    this.secure = false;
    this._pending = null;          // a write waiting for the handshake: [chunk, callback]
    this._ended = false;           // peer's close_notify seen
    this._rawEnded = false;
    this._started = false;
    raw.on('data', (d) => this._onRaw(d));
    raw.on('end', () => this._onRawEnd());
    raw.on('error', (e) => this.destroy(e));
    raw.on('close', () => this.destroy());
    raw.on('timeout', () => this.emit('timeout'));
    if (raw.connecting) raw.once('connect', () => this._start()); else this._start();
  }

  _start() {
    if (this._started) return;
    this._started = true;
    if (!this.isServer) this._step(() => this.session.advance());
  }

  _flush() {
    const out = this.session.takeOutput();
    if (out.length && !this.raw.destroyed) this.raw.write(out);
  }

  _step(fn) {
    try {
      fn();
    } catch (e) {
      try { this._flush(); } catch (_) { /* best effort: the alert */ }
      this.destroy(e);
      return false;
    }
    this._flush();
    this._afterStep();
    return true;
  }

  _afterStep() {
    if (!this.secure && !this.session.handshaking) {
      this.secure = true;
      this.emit(this.isServer ? 'secure' : 'secureConnect');
      if (this._pending) { const [c, cb] = this._pending; this._pending = null; this._doWrite(c, cb); }
    }
    if (!this.secure) return;
    for (;;) {
      const { data, status } = this.session.read(CHUNK);
      if (data.length) {
        if (!this.push(data)) this.raw.pause();
      }
      if (status === ft.CLEAN_EOF) { this._ended = true; this.push(null); return; }
      if (status !== ft.OK || data.length === 0) return;
    }
  }

  _onRaw(d) {
    if (this.destroyed) return;
    this._step(() => { this.session.feed(d); this.session.advance(); });
  }

  _onRawEnd() {
    this._rawEnded = true;
    if (this._ended || this.destroyed) return;
    // TCP closed without close_notify: the library reports a truncation as an error (never as a clean end)
    try { this.session.feedEof(); this.session.advance(); } catch (e) { this.destroy(e); return; }
    this._afterStep();
    if (!this._ended) this.destroy(new Error('connection closed without a TLS close_notify'));
  }

  _read() { if (!this.raw.destroyed) this.raw.resume(); }

  _doWrite(chunk, cb) {
    try {
      this.session.write(chunk);
      const out = this.session.takeOutput();
      if (out.length) this.raw.write(out, cb); else cb();
    } catch (e) { cb(e); }
  }

  _write(chunk, enc, cb) {
    if (!this.secure) { this._pending = [chunk, cb]; return; }
    this._doWrite(chunk, cb);
  }

  _final(cb) {
    const done = () => {
      try { this.session.closeNotify(); this._flush(); } catch (_) { /* already closing */ }
      this.raw.end(cb);
    };
    if (!this.secure && this._pending === null && !this.destroyed) return this.once('secureConnect', done).once('secure', done);
    done();
  }

  _destroy(err, cb) {
    try { this.raw.destroy(); } catch (_) { /* ignore */ }
    if (this.session) { this.session.close(); }
    cb(err);
  }

  // facts
  get protocol() { return this.session.protocol; }
  get alpnProtocol() { const a = this.session.alpn; return a ? a.toString() : null; }
  get resumed() { return this.session.resumed; }
  /** Server side: the SNI name the client asked for. */
  get servername() { return this.isServer ? this.session.serverName : undefined; }

  // net.Socket compatibility, so http.Agent and friends accept it
  setTimeout(ms, cb) { this.raw.setTimeout(ms); if (cb) this.once('timeout', cb); return this; }
  setNoDelay(v) { if (this.raw.setNoDelay) this.raw.setNoDelay(v); return this; }
  setKeepAlive(...a) { if (this.raw.setKeepAlive) this.raw.setKeepAlive(...a); return this; }
  ref() { if (this.raw.ref) this.raw.ref(); return this; }
  unref() { if (this.raw.unref) this.raw.unref(); return this; }
  get remoteAddress() { return this.raw.remoteAddress; }
  get remotePort() { return this.raw.remotePort; }
  get localAddress() { return this.raw.localAddress; }
  get localPort() { return this.raw.localPort; }
  address() { return this.raw.address(); }
}

/** tls.connect-style. options: host, port, servername (default host), ca (PEM or array) | roots, alpn: [..], tls13Only, config: a ready ClientConfig (overrides the rest), socket: an existing connected Duplex. */
function connect(options, listener) {
  const o = typeof options === 'object' ? options : { port: arguments[0], host: arguments[1] };
  let cfg = o.config;
  if (!cfg) {
    cfg = new ft.ClientConfig(makeRoots(o));
    if (o.alpn && o.alpn.length) cfg.setAlpn(...o.alpn);
    if (o.tls13Only) cfg.tls13Only();
  }
  const name = o.servername || o.host;
  if (!name) throw new Error('servername (or host) is required: the certificate is checked against it');
  const session = ft.Session.client(cfg, name);
  const raw = o.socket || net.connect({ host: o.host, port: o.port });
  const s = new TLSSocket(raw, session, { server: false });
  s._cfg = cfg;
  if (typeof listener === 'function') s.once('secureConnect', listener);
  return s;
}

/** Promise form: resolves with the connected TLSSocket after the handshake, rejects on any error. */
function connectAsync(options) {
  return new Promise((resolve, reject) => {
    const s = connect(options);
    s.once('secureConnect', () => { s.removeListener('error', reject); resolve(s); });
    s.once('error', reject);
  });
}

function serverConfig(o) {
  if (o.config) return o.config;
  const cfg = new ft.ServerConfig(o.cert, o.key);
  if (o.alpn && o.alpn.length) cfg.setAlpn(...o.alpn);
  if (o.tls13Only) cfg.tls13Only();
  if (o.sessionTickets) cfg.enableSessionTickets(0);
  if (o.sniCallback) cfg.setCertResolver(o.sniCallback);
  return cfg;
}

/** tls.createServer-style: options { cert, key, alpn, tls13Only, sessionTickets, sniCallback(name, alpn) -> ServerIdentity|null } or { config }. Emits 'secureConnection' (TLSSocket)
 *  once the handshake is done and 'tlsClientError' for a client that fails it. Returns a net.Server. */
function createServer(options, listener) {
  const cfg = serverConfig(options);
  const srv = net.createServer((raw) => {
    const s = new TLSSocket(raw, ft.Session.server(cfg), { server: true });
    let ok = false;
    s.once('secure', () => { ok = true; srv.emit('secureConnection', s); });
    s.once('error', (e) => { if (!ok) srv.emit('tlsClientError', e, s); });
  });
  srv._cfg = cfg;
  if (typeof listener === 'function') srv.on('secureConnection', listener);
  return srv;
}

// ---------------------------------------------------------------------- HTTPS
/** An HTTPS server: http.createServer's API (listen, close, request events) over FerroTLS. */
function createHttpsServer(options, requestListener) {
  const h = http.createServer(requestListener);
  const t = createServer(options);
  t.on('secureConnection', (s) => h.emit('connection', s));
  t.on('tlsClientError', (e, s) => h.emit('tlsClientError', e, s));
  h.listen = (...a) => { t.listen(...a); return h; };
  h.address = () => t.address();
  const close = h.close.bind(h);
  h.close = (cb) => { t.close(); close(cb); if (h.closeAllConnections) h.closeAllConnections(); return h; };
  return h;
}

/** One-call HTTPS request. Resolves { status, headers, body: Buffer }. options: ca | roots | config, headers, method, body, timeout (ms). */
function request(url, options = {}) {
  const u = new URL(url);
  if (u.protocol !== 'https:') return Promise.reject(new Error('only https:// URLs are supported'));
  const port = Number(u.port) || 443;
  const agent = new (class extends http.Agent {
    createConnection() { return connect({ host: u.hostname, port, servername: u.hostname, ca: options.ca, roots: options.roots, config: options.config, alpn: ['http/1.1'] }); }
  })({ keepAlive: false });
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: u.hostname, port, method: options.method || 'GET', path: u.pathname + u.search, headers: { 'user-agent': 'ferrotls-node', ...(options.headers || {}) },
      agent,
    }, (res) => {
      const parts = [];
      res.on('data', (d) => parts.push(d));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(parts) }));
      res.on('error', reject);
    });
    req.on('error', reject);
    if (options.timeout) req.setTimeout(options.timeout, () => req.destroy(new Error('timeout')));
    if (options.body !== undefined) req.write(options.body);
    req.end();
  });
}

const get = (url, options) => request(url, { ...options, method: 'GET' });

module.exports = { TLSSocket, connect, connectAsync, createServer, createHttpsServer, request, get };
