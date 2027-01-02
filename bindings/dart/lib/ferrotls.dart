/// FerroTLS Dart binding (dart:ffi over include/ferrotls.h). Sans-IO.
/// STATUS: written, UNTESTED (no Dart toolchain where it was written). See docs/bindings.md.
/// Certificate verification cannot be disabled through this API. One object, one thread at a time.
library ferrotls;

import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';
import 'package:ffi/ffi.dart';

class FerroException implements Exception {
  final int status;
  final String message;
  FerroException(this.status, this.message);
  @override
  String toString() => 'ferrotls: $message (status $status)';
}

const int ok = 0, wantInput = 1, cleanEof = 2, none = 3, reply = 4;

final DynamicLibrary _lib = DynamicLibrary.open(Platform.environment['FERROTLS_LIB'] ??
    (Platform.isWindows ? 'ferrotls.dll' : Platform.isMacOS ? 'libferrotls.dylib' : 'libferrotls.so'));

typedef _P = Pointer<Void>;
typedef _PP = Pointer<Pointer<Void>>;

final _abi = _lib.lookupFunction<Uint32 Function(), int Function()>('ferrotls_abi_version');
final _ver = _lib.lookupFunction<Pointer<Utf8> Function(), Pointer<Utf8> Function()>('ferrotls_version');
final _last = _lib.lookupFunction<Int32 Function(Pointer<Uint8>, IntPtr, Pointer<IntPtr>), int Function(Pointer<Uint8>, int, Pointer<IntPtr>)>('ferrotls_last_error_message');
final _rootsNew = _lib.lookupFunction<Int32 Function(_PP), int Function(_PP)>('ferrotls_roots_new');
final _rootsAdd = _lib.lookupFunction<Int32 Function(_P, Pointer<Uint8>, IntPtr, Pointer<IntPtr>, Pointer<IntPtr>), int Function(_P, Pointer<Uint8>, int, Pointer<IntPtr>, Pointer<IntPtr>)>('ferrotls_roots_add_pem');
final _rootsFree = _lib.lookupFunction<Void Function(_P), void Function(_P)>('ferrotls_roots_free');
final _ccNew = _lib.lookupFunction<Int32 Function(_P, _PP), int Function(_P, _PP)>('ferrotls_client_config_new');
final _ccAlpn = _lib.lookupFunction<Int32 Function(_P, Pointer<Pointer<Uint8>>, Pointer<IntPtr>, IntPtr), int Function(_P, Pointer<Pointer<Uint8>>, Pointer<IntPtr>, int)>('ferrotls_client_config_set_alpn');
final _ccFree = _lib.lookupFunction<Void Function(_P), void Function(_P)>('ferrotls_client_config_free');
final _scNew = _lib.lookupFunction<Int32 Function(Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr, _PP), int Function(Pointer<Uint8>, int, Pointer<Uint8>, int, _PP)>('ferrotls_server_config_new');
final _scAlpn = _lib.lookupFunction<Int32 Function(_P, Pointer<Pointer<Uint8>>, Pointer<IntPtr>, IntPtr), int Function(_P, Pointer<Pointer<Uint8>>, Pointer<IntPtr>, int)>('ferrotls_server_config_set_alpn');
final _scTix = _lib.lookupFunction<Int32 Function(_P, Uint32), int Function(_P, int)>('ferrotls_server_config_enable_session_tickets');
final _scFree = _lib.lookupFunction<Void Function(_P), void Function(_P)>('ferrotls_server_config_free');
final _csNew = _lib.lookupFunction<Int32 Function(_P, Pointer<Utf8>, _PP), int Function(_P, Pointer<Utf8>, _PP)>('ferrotls_client_session_new');
final _ssNew = _lib.lookupFunction<Int32 Function(_P, _PP), int Function(_P, _PP)>('ferrotls_server_session_new');
final _sFree = _lib.lookupFunction<Void Function(_P), void Function(_P)>('ferrotls_session_free');
final _sFeed = _lib.lookupFunction<Int32 Function(_P, Pointer<Uint8>, IntPtr), int Function(_P, Pointer<Uint8>, int)>('ferrotls_session_feed');
final _sAdv = _lib.lookupFunction<Int32 Function(_P), int Function(_P)>('ferrotls_session_advance');
final _sOutLen = _lib.lookupFunction<IntPtr Function(_P), int Function(_P)>('ferrotls_session_output_len');
final _sTake = _lib.lookupFunction<Int32 Function(_P, Pointer<Uint8>, IntPtr, Pointer<IntPtr>), int Function(_P, Pointer<Uint8>, int, Pointer<IntPtr>)>('ferrotls_session_take_output');
final _sRead = _lib.lookupFunction<Int32 Function(_P, Pointer<Uint8>, IntPtr, Pointer<IntPtr>), int Function(_P, Pointer<Uint8>, int, Pointer<IntPtr>)>('ferrotls_session_read');
final _sWrite = _lib.lookupFunction<Int32 Function(_P, Pointer<Uint8>, IntPtr), int Function(_P, Pointer<Uint8>, int)>('ferrotls_session_write');
final _sClose = _lib.lookupFunction<Int32 Function(_P), int Function(_P)>('ferrotls_session_close');
final _sHs = _lib.lookupFunction<Int32 Function(_P), int Function(_P)>('ferrotls_session_is_handshaking');
final _sProto = _lib.lookupFunction<Pointer<Utf8> Function(_P), Pointer<Utf8> Function(_P)>('ferrotls_session_protocol');
final _sAlpn = _lib.lookupFunction<Int32 Function(_P, Pointer<Uint8>, IntPtr, Pointer<IntPtr>), int Function(_P, Pointer<Uint8>, int, Pointer<IntPtr>)>('ferrotls_session_alpn');

int abiVersion() => _abi();
String version() => _ver().toDartString();

int _check(int st) {
  if (st >= 0) return st;
  final need = calloc<IntPtr>();
  try {
    _last(nullptr, 0, need);
    var msg = '';
    if (need.value > 0) {
      final buf = calloc<Uint8>(need.value);
      try {
        _last(buf, need.value, need);
        msg = String.fromCharCodes(buf.asTypedList(need.value));
      } finally {
        calloc.free(buf);
      }
    }
    throw FerroException(st, msg);
  } finally {
    calloc.free(need);
  }
}

Pointer<Uint8> _copy(List<int> d) {
  final p = calloc<Uint8>(d.isEmpty ? 1 : d.length);
  p.asTypedList(d.length).setAll(0, d);
  return p;
}

void _alpnCall(int Function(_P, Pointer<Pointer<Uint8>>, Pointer<IntPtr>, int) f, _P h, List<String> protos) {
  final ptrs = calloc<Pointer<Uint8>>(protos.length);
  final lens = calloc<IntPtr>(protos.length);
  final owned = <Pointer<Uint8>>[];
  try {
    for (var i = 0; i < protos.length; i++) {
      final b = protos[i].codeUnits;
      final p = _copy(b);
      owned.add(p);
      ptrs[i] = p;
      lens[i] = b.length;
    }
    _check(f(h, ptrs, lens, protos.length));
  } finally {
    for (final p in owned) {
      calloc.free(p);
    }
    calloc.free(ptrs);
    calloc.free(lens);
  }
}

_P _out(int Function(_PP) f) {
  final o = calloc<_P>();
  try {
    _check(f(o));
    return o.value;
  } finally {
    calloc.free(o);
  }
}

class Roots {
  _P _h;
  Roots() : _h = _out(_rootsNew);
  int addPem(List<int> pem) {
    final p = _copy(pem);
    final a = calloc<IntPtr>(), s = calloc<IntPtr>();
    try {
      _check(_rootsAdd(_h, p, pem.length, a, s));
      return a.value;
    } finally {
      calloc.free(p);
      calloc.free(a);
      calloc.free(s);
    }
  }
  void close() {
    if (_h != nullptr) _rootsFree(_h);
    _h = nullptr;
  }
}

class ClientConfig {
  _P _h;
  ClientConfig(Roots r) : _h = _out((o) => _ccNew(r._h, o));
  void setAlpn(List<String> protos) => _alpnCall(_ccAlpn, _h, protos);
  void close() {
    if (_h != nullptr) _ccFree(_h);
    _h = nullptr;
  }
}

class ServerConfig {
  _P _h;
  ServerConfig(List<int> cert, List<int> key) : _h = _newServer(cert, key);
  static _P _newServer(List<int> cert, List<int> key) {
    final c = _copy(cert), k = _copy(key);
    try {
      return _out((o) => _scNew(c, cert.length, k, key.length, o));
    } finally {
      calloc.free(c);
      calloc.free(k);
    }
  }
  void setAlpn(List<String> protos) => _alpnCall(_scAlpn, _h, protos);
  void enableSessionTickets([int lifetimeSecs = 0]) => _check(_scTix(_h, lifetimeSecs));
  void close() {
    if (_h != nullptr) _scFree(_h);
    _h = nullptr;
  }
}

class Session {
  _P _h;
  Session._(this._h);
  factory Session.client(ClientConfig cfg, String serverName) {
    final n = serverName.toNativeUtf8();
    try {
      return Session._(_out((o) => _csNew(cfg._h, n, o)));
    } finally {
      calloc.free(n);
    }
  }
  factory Session.server(ServerConfig cfg) => Session._(_out((o) => _ssNew(cfg._h, o)));

  void feed(List<int> d) {
    final p = _copy(d);
    try {
      _check(_sFeed(_h, p, d.length));
    } finally {
      calloc.free(p);
    }
  }

  int advance() => _check(_sAdv(_h));

  Uint8List takeOutput() {
    final n = _sOutLen(_h);
    if (n == 0) return Uint8List(0);
    final buf = calloc<Uint8>(n);
    final w = calloc<IntPtr>();
    try {
      _check(_sTake(_h, buf, n, w));
      return Uint8List.fromList(buf.asTypedList(w.value));
    } finally {
      calloc.free(buf);
      calloc.free(w);
    }
  }

  void write(List<int> d) {
    final p = _copy(d);
    try {
      _check(_sWrite(_h, p, d.length));
    } finally {
      calloc.free(p);
    }
  }

  /// Returns (data, status): status ok / wantInput / cleanEof.
  (Uint8List, int) read([int cap = 16384]) {
    final buf = calloc<Uint8>(cap);
    final n = calloc<IntPtr>();
    try {
      final st = _check(_sRead(_h, buf, cap, n));
      return (Uint8List.fromList(buf.asTypedList(n.value)), st);
    } finally {
      calloc.free(buf);
      calloc.free(n);
    }
  }

  void closeNotify() => _check(_sClose(_h));
  bool get handshaking => _sHs(_h) != 0;
  String? get protocol {
    final p = _sProto(_h);
    return p == nullptr ? null : p.toDartString();
  }

  Uint8List? get alpn {
    final need = calloc<IntPtr>();
    try {
      final st = _sAlpn(_h, nullptr, 0, need);
      if (st != 0 && st != -9) _check(st);
      if (need.value == 0) return null;
      final buf = calloc<Uint8>(need.value);
      try {
        _check(_sAlpn(_h, buf, need.value, need));
        return Uint8List.fromList(buf.asTypedList(need.value));
      } finally {
        calloc.free(buf);
      }
    } finally {
      calloc.free(need);
    }
  }

  void close() {
    if (_h != nullptr) _sFree(_h);
    _h = nullptr;
  }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// DTLS (RFC 6347 / 9147). STATUS: written, never compiled or run (no Dart toolchain where it was written).
// Datagrams, not a byte stream, and no clock inside: every call that can start or run a timer takes nowMs, a monotonic millisecond counter you
// choose. Options (SRTP, connection IDs, pinning, padding) are not exposed here; the C functions take them.
final _dClient = _lib.lookupFunction<Int32 Function(_P, Pointer<Utf8>, Int32, _P, Uint64, _PP), int Function(_P, Pointer<Utf8>, int, _P, int, _PP)>('ferrotls_dtls_client_new');
final _dFree = _lib.lookupFunction<Void Function(_P), void Function(_P)>('ferrotls_dtls_free');
final _dHandle = _lib.lookupFunction<Int32 Function(_P, Pointer<Uint8>, IntPtr, Uint64), int Function(_P, Pointer<Uint8>, int, int)>('ferrotls_dtls_handle_datagram');
final _dTimeout = _lib.lookupFunction<Int32 Function(_P, Uint64), int Function(_P, int)>('ferrotls_dtls_handle_timeout');
final _dPoll = _lib.lookupFunction<Int32 Function(_P, Pointer<Uint8>, IntPtr, Pointer<IntPtr>), int Function(_P, Pointer<Uint8>, int, Pointer<IntPtr>)>('ferrotls_dtls_poll_transmit');
final _dPollTo = _lib.lookupFunction<Int32 Function(_P, Uint64, Pointer<Uint64>), int Function(_P, int, Pointer<Uint64>)>('ferrotls_dtls_poll_timeout');
final _dWrite = _lib.lookupFunction<Int32 Function(_P, Pointer<Uint8>, IntPtr), int Function(_P, Pointer<Uint8>, int)>('ferrotls_dtls_write');
final _dRead = _lib.lookupFunction<Int32 Function(_P, Pointer<Uint8>, IntPtr, Pointer<IntPtr>), int Function(_P, Pointer<Uint8>, int, Pointer<IntPtr>)>('ferrotls_dtls_read');
final _dClose = _lib.lookupFunction<Int32 Function(_P), int Function(_P)>('ferrotls_dtls_close');
final _dHs = _lib.lookupFunction<Int32 Function(_P), int Function(_P)>('ferrotls_dtls_is_handshaking');
final _dProto = _lib.lookupFunction<Pointer<Utf8> Function(_P), Pointer<Utf8> Function(_P)>('ferrotls_dtls_protocol');
final _dlNew = _lib.lookupFunction<Int32 Function(_P, _P, Uint64, _PP), int Function(_P, _P, int, _PP)>('ferrotls_dtls_listener_new');
final _dlFree = _lib.lookupFunction<Void Function(_P), void Function(_P)>('ferrotls_dtls_listener_free');
final _dlAccept = _lib.lookupFunction<
    Int32 Function(_P, Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr, Uint64, Pointer<Uint8>, IntPtr, Pointer<IntPtr>, _PP),
    int Function(_P, Pointer<Uint8>, int, Pointer<Uint8>, int, int, Pointer<Uint8>, int, Pointer<IntPtr>, _PP)>('ferrotls_dtls_listener_accept');

class DtlsSession {
  _P _h;
  DtlsSession._(this._h);

  /// [version]: 13, 12, or 0 (offer both in one ClientHello).
  factory DtlsSession.client(ClientConfig cfg, String serverName, int version, int nowMs) {
    final n = serverName.toNativeUtf8();
    try {
      return DtlsSession._(_out((o) => _dClient(cfg._h, n, version, nullptr, nowMs, o)));
    } finally {
      calloc.free(n);
    }
  }

  void handleDatagram(List<int> d, int nowMs) {
    final p = _copy(d);
    try {
      _check(_dHandle(_h, p, d.length, nowMs));
    } finally {
      calloc.free(p);
    }
  }

  /// Call when [pollTimeout]'s deadline has passed: retransmits, or throws status -13 (timeout) after the last retry.
  void handleTimeout(int nowMs) => _check(_dTimeout(_h, nowMs));

  /// The next datagram to send, or null when none is pending.
  Uint8List? pollTransmit() {
    var cap = 2048;
    while (true) {
      final buf = calloc<Uint8>(cap);
      final w = calloc<IntPtr>();
      try {
        final st = _dPoll(_h, buf, cap, w);
        if (st == none) return null;
        if (st == -9) {
          cap = w.value;
          continue;
        }
        _check(st);
        return Uint8List.fromList(buf.asTypedList(w.value));
      } finally {
        calloc.free(buf);
        calloc.free(w);
      }
    }
  }

  List<Uint8List> transmitAll() {
    final out = <Uint8List>[];
    for (var d = pollTransmit(); d != null; d = pollTransmit()) {
      out.add(d);
    }
    return out;
  }

  /// The deadline for [handleTimeout] (same unit as nowMs), or null when no timer runs.
  int? pollTimeout(int nowMs) {
    final dl = calloc<Uint64>();
    try {
      final st = _check(_dPollTo(_h, nowMs, dl));
      return st == none ? null : dl.value;
    } finally {
      calloc.free(dl);
    }
  }

  void write(List<int> d) {
    final p = _copy(d);
    try {
      _check(_dWrite(_h, p, d.length));
    } finally {
      calloc.free(p);
    }
  }

  /// Returns (datagram, status): status ok / wantInput / cleanEof.
  (Uint8List, int) read() {
    var cap = 2048;
    while (true) {
      final buf = calloc<Uint8>(cap);
      final n = calloc<IntPtr>();
      try {
        final st = _dRead(_h, buf, cap, n);
        if (st == -9) {
          cap = n.value;
          continue;
        }
        _check(st);
        return (Uint8List.fromList(buf.asTypedList(n.value)), st);
      } finally {
        calloc.free(buf);
        calloc.free(n);
      }
    }
  }

  void closeNotify() => _check(_dClose(_h));
  bool get handshaking => _dHs(_h) != 0;
  String? get protocol {
    final p = _dProto(_h);
    return p == nullptr ? null : p.toDartString();
  }

  void close() {
    if (_h != nullptr) _dFree(_h);
    _h = nullptr;
  }
}

enum DtlsAcceptKind { session, reply, drop }

class DtlsAccepted {
  final DtlsAcceptKind kind;
  final DtlsSession? session;
  final Uint8List? replyBytes;
  DtlsAccepted._(this.kind, this.session, this.replyBytes);
}

/// A DTLS server: answers each peer's first hello statelessly (cookie) and creates a session only for a hello with a valid cookie.
class DtlsListener {
  _P _h;
  DtlsListener._(this._h);
  factory DtlsListener(ServerConfig cfg, int nowMs) => DtlsListener._(_out((o) => _dlNew(cfg._h, nullptr, nowMs, o)));

  /// For a datagram from a peer without a session ([peer] is an opaque sender id, e.g. the address bytes; the cookie is bound to it).
  DtlsAccepted accept(List<int> peer, List<int> datagram, int nowMs) {
    final pp = _copy(peer);
    final dp = _copy(datagram);
    var cap = 2048;
    try {
      while (true) {
        final rbuf = calloc<Uint8>(cap);
        final rl = calloc<IntPtr>();
        final o = calloc<_P>();
        try {
          final st = _dlAccept(_h, pp, peer.length, dp, datagram.length, nowMs, rbuf, cap, rl, o);
          if (st == -9) {
            cap = rl.value;
            continue;
          }
          _check(st);
          if (st == reply) {
            return DtlsAccepted._(DtlsAcceptKind.reply, null, Uint8List.fromList(rbuf.asTypedList(rl.value)));
          }
          if (st == none) return DtlsAccepted._(DtlsAcceptKind.drop, null, null);
          return DtlsAccepted._(DtlsAcceptKind.session, DtlsSession._(o.value), null);
        } finally {
          calloc.free(rbuf);
          calloc.free(rl);
          calloc.free(o);
        }
      }
    } finally {
      calloc.free(pp);
      calloc.free(dp);
    }
  }

  void close() {
    if (_h != nullptr) _dlFree(_h);
    _h = nullptr;
  }
}

