// Needs FERROTLS_TEST_PKI and FERROTLS_LIB. STATUS: untested.
import 'dart:io';
import 'package:ferrotls/ferrotls.dart';
import 'package:test/test.dart';

void pump(Session a, Session b) {
  for (var i = 0; i < 16; i++) {
    var moved = false;
    for (final (src, dst) in [(a, b), (b, a)]) {
      final o = src.takeOutput();
      if (o.isNotEmpty) {
        dst.feed(o);
        dst.advance();
        moved = true;
      }
    }
    if (!moved) break;
  }
}

void main() {
  final pki = Platform.environment['FERROTLS_TEST_PKI'];
  List<int> rd(String n) => File('$pki/$n').readAsBytesSync();

  (Session, Session) pair(String name) {
    final roots = Roots()..addPem(rd('ca.pem'));
    final cc = ClientConfig(roots)..setAlpn(['h2', 'http/1.1']);
    final sc = ServerConfig(rd('cert.pem'), rd('key.pem'))..setAlpn(['http/1.1']);
    final c = Session.client(cc, name);
    final s = Session.server(sc);
    c.advance();
    return (c, s);
  }

  test('version', () {
    expect(abiVersion(), 1);
    expect(version(), isNotEmpty);
  }, skip: pki == null ? 'FERROTLS_TEST_PKI not set' : false);

  test('handshake, data, close', () {
    final (c, s) = pair('ferro.test');
    pump(c, s);
    expect(c.handshaking || s.handshaking, isFalse);
    expect(c.protocol, 'TLS 1.3');
    expect(String.fromCharCodes(c.alpn!), 'http/1.1');
    c.write('hello from dart'.codeUnits);
    pump(c, s);
    final (d, st) = s.read();
    expect(String.fromCharCodes(d), 'hello from dart');
    expect(st, ok);
    c.closeNotify();
    pump(c, s);
    expect(s.read().$2, cleanEof);
  }, skip: pki == null ? 'FERROTLS_TEST_PKI not set' : false);

  test('wrong server name is refused', () {
    final (c, s) = pair('other.example');
    expect(() => pump(c, s), throwsA(isA<FerroException>()));
  }, skip: pki == null ? 'FERROTLS_TEST_PKI not set' : false);

  for (final (v, want) in [(13, 'DTLS 1.3'), (12, 'DTLS 1.2')]) {
    test('DTLS $want: listener, handshake, data, close', () {
      final roots = Roots()..addPem(rd('ca.pem'));
      final cc = ClientConfig(roots);
      final sc = ServerConfig(rd('cert.pem'), rd('key.pem'));
      var now = 0;
      final peer = '10.0.0.1:5000'.codeUnits;
      final l = DtlsListener(sc, now);
      final c = DtlsSession.client(cc, 'ferro.test', v, now);
      DtlsSession? s;
      for (var i = 0; i < 40; i++) {
        now += 5;
        for (final d in c.transmitAll()) {
          if (s != null) {
            s.handleDatagram(d, now);
          } else {
            final a = l.accept(peer, d, now);
            if (a.kind == DtlsAcceptKind.reply) c.handleDatagram(a.replyBytes!, now);
            if (a.kind == DtlsAcceptKind.session) s = a.session;
          }
        }
        if (s != null) {
          for (final d in s.transmitAll()) {
            c.handleDatagram(d, now);
          }
        }
      }
      expect(s, isNotNull);
      expect(c.handshaking || s!.handshaking, isFalse);
      expect(c.protocol, want);
      c.write('ping'.codeUnits);
      for (final d in c.transmitAll()) {
        s!.handleDatagram(d, now);
      }
      final (got, st) = s!.read();
      expect(String.fromCharCodes(got), 'ping');
      expect(st, ok);
      c.closeNotify();
      for (final d in c.transmitAll()) {
        s.handleDatagram(d, now);
      }
      expect(s.read().$2, cleanEof);
    }, skip: pki == null ? 'FERROTLS_TEST_PKI not set' : false);
  }
}
