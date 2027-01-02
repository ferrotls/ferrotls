# frozen_string_literal: true
# FerroTLS Ruby binding (Fiddle, standard library) over include/ferrotls.h. Sans-IO.
# Certificate verification cannot be disabled through this API. One object, one thread at a time.
require "fiddle"

module FerroTLS
  OK = 0
  WANT_INPUT = 1
  CLEAN_EOF = 2

  class Error < StandardError
    attr_reader :status
    def initialize(status, message)
      super("ferrotls: #{message} (status #{status})")
      @status = status
    end
  end

  module Native
    T = Fiddle
    path = ENV["FERROTLS_LIB"] ||
           File.expand_path("../../../target/release/libferrotls.#{RbConfig::CONFIG['host_os'] =~ /darwin/ ? 'dylib' : 'so'}", __dir__)
    LIB = T.dlopen(path)
    def self.fn(name, args, ret)
      T::Function.new(LIB[name], args, ret)
    end
    P = T::TYPE_VOIDP
    I = T::TYPE_INT
    Z = T::TYPE_SIZE_T
    V = T::TYPE_VOID
    ABI = fn("ferrotls_abi_version", [], T::TYPE_UINT)
    VER = fn("ferrotls_version", [], P)
    LAST = fn("ferrotls_last_error_message", [P, Z, P], I)
    ROOTS_NEW = fn("ferrotls_roots_new", [P], I)
    ROOTS_ADD = fn("ferrotls_roots_add_pem", [P, P, Z, P, P], I)
    ROOTS_FREE = fn("ferrotls_roots_free", [P], V)
    CC_NEW = fn("ferrotls_client_config_new", [P, P], I)
    CC_PSK = fn("ferrotls_client_config_set_external_psk_ke", [P, P, Z, P, Z, I, I], I)
    CC_PSKONLY = fn("ferrotls_client_config_new_psk_only", [P], I)
    SC_PSK = fn("ferrotls_server_config_add_external_psk_ke", [P, P, Z, P, Z, I, I], I)
    SC_PSKONLY = fn("ferrotls_server_config_new_psk_only", [P], I)
    D_USEDPSK = fn("ferrotls_dtls_used_external_psk", [P], I)
    D_PSKKE = fn("ferrotls_dtls_psk_ke", [P], I)
    D_PSKID = fn("ferrotls_dtls_psk_identity", [P, P, Z, P], I)
    CC_ALPN = fn("ferrotls_client_config_set_alpn", [P, P, P, Z], I)
    CC_13 = fn("ferrotls_client_config_set_tls13_only", [P], I)
    CC_ADDID = fn("ferrotls_client_config_add_identity_pem", [P, P, Z, P, Z], I)
    CC_RESOLVER = fn("ferrotls_client_config_set_cert_resolver", [P, P, P], I)
    ID_NEW = fn("ferrotls_identity_from_pem", [P, Z, P, Z, P], I)
    ID_FREE = fn("ferrotls_identity_free", [P], V)
    SID_NEW = fn("ferrotls_server_identity_from_pem", [P, Z, P, Z, P], I)
    SID_FREE = fn("ferrotls_server_identity_free", [P], V)
    SC_RESOLVER = fn("ferrotls_server_config_set_cert_resolver", [P, P, P], I)
    S_SNAME = fn("ferrotls_session_server_name", [P, P, Z, P], I)
    CA_NEW = fn("ferrotls_ca_create", [P, T::TYPE_UINT, P, Z, P], I)
    CA_LOAD = fn("ferrotls_ca_from_pem", [P, Z, P, Z, P], I)
    CA_CERT = fn("ferrotls_ca_cert_pem", [P, P, Z, P], I)
    CA_KEY = fn("ferrotls_ca_key_pem", [P, P, Z, P], I)
    CA_LEAF = fn("ferrotls_ca_issue_leaf", [P, P, Z, T::TYPE_UINT, P, Z, P, P, Z, P], I)
    CA_FREE = fn("ferrotls_ca_free", [P], V)
    CC_DC = fn("ferrotls_client_config_offer_delegated_credentials", [P], I)
    SC_DC = fn("ferrotls_server_config_set_delegated_credential", [P, P, Z, P, Z], I)
    DC_ISSUE = fn("ferrotls_delegated_credential_issue", [P, Z, P, Z, T::TYPE_UINT, P, Z, P, P, Z, P], I)
    S_DC = fn("ferrotls_session_delegated_credential", [P], I)
    CC_FREE = fn("ferrotls_client_config_free", [P], V)
    SC_NEW = fn("ferrotls_server_config_new", [P, Z, P, Z, P], I)
    SC_ALPN = fn("ferrotls_server_config_set_alpn", [P, P, P, Z], I)
    SC_13 = fn("ferrotls_server_config_set_tls13_only", [P], I)
    SC_EARLY = fn("ferrotls_server_config_enable_early_data", [P, T::TYPE_UINT], I)
    SC_TIX = fn("ferrotls_server_config_enable_session_tickets", [P, T::TYPE_UINT], I)
    SC_CACHE = fn("ferrotls_server_config_enable_session_cache", [P, Z, I, T::TYPE_UINT], I)
    SC_REPLAY = fn("ferrotls_server_config_enable_ticket_replay_protection", [P, Z], I)
    SC_COOKIES = fn("ferrotls_server_config_enable_retry_cookies", [P, P, Z, T::TYPE_UINT, I], I)
    SC_STATELESS = fn("ferrotls_server_config_stateless_hello_retry", [P, P, Z, P, Z, P], I)
    S_RCA = fn("ferrotls_session_request_client_auth", [P], I)
    S_PAS = fn("ferrotls_session_post_auth_state", [P], I)
    SC_AUTH = fn("ferrotls_server_config_set_client_auth", [P, P, I], I)
    S_NCERTS = fn("ferrotls_session_peer_certificate_count", [P], Z)
    SC_FREE = fn("ferrotls_server_config_free", [P], V)
    CS_NEW = fn("ferrotls_client_session_new", [P, P, P], I)
    SS_NEW = fn("ferrotls_server_session_new", [P, P], I)
    S_FREE = fn("ferrotls_session_free", [P], V)
    S_FEED = fn("ferrotls_session_feed", [P, P, Z], I)
    S_EOF = fn("ferrotls_session_feed_eof", [P], I)
    S_ADV = fn("ferrotls_session_advance", [P], I)
    S_OUTLEN = fn("ferrotls_session_output_len", [P], Z)
    S_TAKE = fn("ferrotls_session_take_output", [P, P, Z, P], I)
    S_READ = fn("ferrotls_session_read", [P, P, Z, P], I)
    S_WRITE = fn("ferrotls_session_write", [P, P, Z], I)
    S_CLOSE = fn("ferrotls_session_close", [P], I)
    S_HS = fn("ferrotls_session_is_handshaking", [P], I)
    S_ALPN = fn("ferrotls_session_alpn", [P, P, Z, P], I)
    S_PROTO = fn("ferrotls_session_protocol", [P], P)
    S_RESUMED = fn("ferrotls_session_resumed", [P], I)
    U64 = T::TYPE_LONG_LONG
    CC_PINNED = fn("ferrotls_client_config_new_for_pinned_peers", [P], I)
    D_CLIENT_EARLY = fn("ferrotls_dtls_client_new_early", [P, P, P, P, Z, U64, P], I)
    D_EARLY_OFF = fn("ferrotls_dtls_early_data_offered", [P], I)
    D_EARLY_ACC = fn("ferrotls_dtls_early_data_accepted", [P], I)
    D_READ_EARLY = fn("ferrotls_dtls_read_early", [P, P, Z, P], I)
    D_CLIENT = fn("ferrotls_dtls_client_new", [P, P, I, P, U64, P], I)
    D_FREE = fn("ferrotls_dtls_free", [P], V)
    DL_NEW = fn("ferrotls_dtls_listener_new", [P, P, U64, P], I)
    DL_FREE = fn("ferrotls_dtls_listener_free", [P], V)
    DL_ACCEPT = fn("ferrotls_dtls_listener_accept", [P, P, Z, P, Z, U64, P, Z, P, P], I)
    D_HANDLE = fn("ferrotls_dtls_handle_datagram", [P, P, Z, U64], I)
    D_TIMEOUT = fn("ferrotls_dtls_handle_timeout", [P, U64], I)
    D_TX = fn("ferrotls_dtls_poll_transmit", [P, P, Z, P], I)
    D_DEADLINE = fn("ferrotls_dtls_poll_timeout", [P, U64, P], I)
    D_WRITE = fn("ferrotls_dtls_write", [P, P, Z], I)
    D_READ = fn("ferrotls_dtls_read", [P, P, Z, P], I)
    D_CLOSE = fn("ferrotls_dtls_close", [P], I)
    D_KU = fn("ferrotls_dtls_key_update", [P, I], I)
    D_RCA = fn("ferrotls_dtls_request_client_auth", [P], I)
    D_PAS = fn("ferrotls_dtls_post_auth_state", [P], I)
    D_HS = fn("ferrotls_dtls_is_handshaking", [P], I)
    D_ALERT = fn("ferrotls_dtls_peer_alert", [P], I)
    D_RESUMED = fn("ferrotls_dtls_resumed", [P], I)
    D_PROTO = fn("ferrotls_dtls_protocol", [P], P)
    D_ALPN = fn("ferrotls_dtls_alpn", [P, P, Z, P], I)
    D_CID = fn("ferrotls_dtls_connection_id", [P, P, Z, P], I)
    D_PCID = fn("ferrotls_dtls_peer_connection_id", [P, P, Z, P], I)
    D_REQCID = fn("ferrotls_dtls_request_connection_ids", [P, I], I)
    D_PROVCID = fn("ferrotls_dtls_provide_connection_ids", [P, Z, I], I)
    D_SPARECID = fn("ferrotls_dtls_spare_connection_ids", [P], Z)
    D_NEXTCID = fn("ferrotls_dtls_use_next_connection_id", [P], I)
    D_RETCID = fn("ferrotls_dtls_retired_connection_ids", [P], Z)
    D_NCID = fn("ferrotls_dtls_connection_id_count", [P], Z)
    D_CIDAT = fn("ferrotls_dtls_connection_id_at", [P, Z, P, Z, P], I)
    D_DCID = fn("ferrotls_dtls_datagram_connection_id", [P, Z, Z, P, Z, P], I)
    D_NCERTS = fn("ferrotls_dtls_peer_certificate_count", [P], Z)
    D_CERT = fn("ferrotls_dtls_peer_certificate", [P, Z, P, Z, P], I)
    D_EXPORT = fn("ferrotls_dtls_export_keying_material", [P, P, Z, P, Z, P, Z], I)
    D_SRTP_PROFILE = fn("ferrotls_dtls_srtp_profile", [P], I)
    D_SRTP_KEYS = fn("ferrotls_dtls_srtp_keys", [P, P], I)
    SRTP_WIPE = fn("ferrotls_srtp_keys_wipe", [P], V)
  end

  N = Native

  def self.size_out = Fiddle::Pointer.malloc(Fiddle::SIZEOF_SIZE_T, Fiddle::RUBY_FREE).tap { |p| p[0, Fiddle::SIZEOF_SIZE_T] = "\0" * Fiddle::SIZEOF_SIZE_T }
  def self.read_size(p) = p[0, Fiddle::SIZEOF_SIZE_T].unpack1(Fiddle::SIZEOF_SIZE_T == 8 ? "Q" : "L")
  def self.ptr_out = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP, Fiddle::RUBY_FREE).tap { |p| p[0, Fiddle::SIZEOF_VOIDP] = "\0" * Fiddle::SIZEOF_VOIDP }
  def self.read_ptr(p) = p[0, Fiddle::SIZEOF_VOIDP].unpack1("J")
  def self.bytes(s) = Fiddle::Pointer[String(s).b]

  def self.last_message
    need = size_out
    N::LAST.call(nil, 0, need)
    n = read_size(need)
    return "" if n.zero?
    buf = Fiddle::Pointer.malloc(n, Fiddle::RUBY_FREE)
    N::LAST.call(buf, n, need)
    buf[0, n].force_encoding("UTF-8")
  end

  def self.check(st)
    raise Error.new(st, last_message) if st.negative?
    st
  end

  def self.abi_version = N::ABI.call
  def self.version = N::VER.call.to_s

  # Calls fn(*lead, buf, cap, &needed) with the (buf, cap, needed) protocol.
  def self.sized(fn, *lead)
    need = size_out
    st = fn.call(*lead, nil, 0, need)
    check(st) unless [0, -9].include?(st)
    n = read_size(need)
    return nil if n.zero?
    buf = Fiddle::Pointer.malloc(n, Fiddle::RUBY_FREE)
    check(fn.call(*lead, buf, n, need))
    buf[0, n]
  end

  # (buf, cap, needed) protocol where status NONE means "no such ID" (nil) and an empty ID is "".
  PSK_MODES = { dhe: 0, dhe_or_ke: 1, ke_only: 2 }.freeze

  def self.psk_args(identity, secret, sha384, mode)
    m = PSK_MODES.fetch(mode) { raise ArgumentError, "mode must be :dhe, :dhe_or_ke or :ke_only" }
    [FerroTLS.bytes(identity), identity.bytesize, FerroTLS.bytes(secret), secret.bytesize, sha384 ? 1 : 0, m]
  end

  def self.cid_call(fn, *lead)
    need = size_out
    buf = Fiddle::Pointer.malloc(64, Fiddle::RUBY_FREE)
    st = fn.call(*lead, buf, 64, need)
    return nil if st == NONE
    check(st)
    buf[0, read_size(need)]
  end

  # The connection ID of a DTLS datagram for a session whose IDs are cid_len bytes long (what a server routes by), or nil.
  def self.datagram_connection_id(datagram, cid_len)
    d = Fiddle::Pointer[bytes(datagram)]
    cid_call(N::D_DCID, d, datagram.bytesize, cid_len)
  end

  def self.alpn_call(fn, handle, protos)
    strs = protos.map { |p| bytes(p) }
    ptrs = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP * [strs.size, 1].max, Fiddle::RUBY_FREE)
    lens = Fiddle::Pointer.malloc(Fiddle::SIZEOF_SIZE_T * [strs.size, 1].max, Fiddle::RUBY_FREE)
    strs.each_with_index do |s, i|
      ptrs[i * Fiddle::SIZEOF_VOIDP, Fiddle::SIZEOF_VOIDP] = [s.to_i].pack("J")
      lens[i * Fiddle::SIZEOF_SIZE_T, Fiddle::SIZEOF_SIZE_T] = [protos[i].bytesize].pack("J")
    end
    check(fn.call(handle, ptrs, lens, strs.size))
    strs # keep alive until here
  end

  class Roots
    attr_reader :handle
    def initialize
      out = FerroTLS.ptr_out
      FerroTLS.check(N::ROOTS_NEW.call(out))
      @handle = FerroTLS.read_ptr(out)
    end

    def add_pem(pem)
      a = FerroTLS.size_out
      s = FerroTLS.size_out
      FerroTLS.check(N::ROOTS_ADD.call(@handle, FerroTLS.bytes(pem), pem.bytesize, a, s))
      FerroTLS.read_size(a)
    end

    def close
      N::ROOTS_FREE.call(@handle) if @handle && @handle != 0
      @handle = nil
    end
  end

  # A client certificate chain and private key (PEM), checked when loaded. Keep it alive while a resolver may return it.
  class Identity
    attr_reader :handle
    def initialize(cert_pem, key_pem)
      out = FerroTLS.ptr_out
      FerroTLS.check(N::ID_NEW.call(FerroTLS.bytes(cert_pem), cert_pem.bytesize, FerroTLS.bytes(key_pem), key_pem.bytesize, out))
      @handle = FerroTLS.read_ptr(out)
    end

    def close
      N::ID_FREE.call(@handle) if @handle
      @handle = nil
    end
  end

  # A server certificate chain and private key (PEM), checked when loaded; for ServerConfig#set_cert_resolver.
  class ServerIdentity
    attr_reader :handle
    def initialize(cert_pem, key_pem)
      out = FerroTLS.ptr_out
      FerroTLS.check(N::SID_NEW.call(FerroTLS.bytes(cert_pem), cert_pem.bytesize, FerroTLS.bytes(key_pem), key_pem.bytesize, out))
      @handle = FerroTLS.read_ptr(out)
    end

    def close
      N::SID_FREE.call(@handle) if @handle
      @handle = nil
    end
  end

  # Array of NUL-terminated C strings: returns [pointer to the array (or nil when empty), objects to keep alive].
  def self.cstring_array(list)
    keep = list.map { |x| Fiddle::Pointer[x.to_s.b + "\0"] }
    return [nil, keep] if keep.empty?
    [Fiddle::Pointer[keep.map(&:to_i).pack("J*")], keep]
  end

  # Output with the (buf, cap, needed) protocol where each call may differ slightly in size (a new signature each time): retry with the reported size.
  def self.sized_pair(fn, *lead)
    cn = size_out
    kn = size_out
    st = fn.call(*lead, nil, 0, cn, nil, 0, kn)
    check(st) unless st == -9
    cap_c = read_size(cn)
    cap_k = read_size(kn)
    cb = Fiddle::Pointer.malloc([cap_c, 1].max, Fiddle::RUBY_FREE)
    kb = Fiddle::Pointer.malloc([cap_k, 1].max, Fiddle::RUBY_FREE)
    check(fn.call(*lead, cb, cap_c, cn, kb, cap_k, kn))
    [cb[0, read_size(cn)], kb[0, read_size(kn)]]
  end

  # RFC 9345: for a certificate carrying the DelegationUsage extension, returns [credential, delegated_key_pem]. valid_secs: at most 7 days.
  def self.issue_delegated_credential(cert_pem, cert_key_pem, valid_secs)
    sized_pair(N::DC_ISSUE, bytes(cert_pem), cert_pem.bytesize, bytes(cert_key_pem), cert_key_pem.bytesize, valid_secs)
  end

  # A local P-256 certificate authority that signs TLS server certificates. Holds the private key: keep it secret.
  # permitted limits the names it may vouch for (critical nameConstraints): DNS names ("example.com" covers everything below it)
  # and address ranges ("10.0.0.0/8").
  class CertificateAuthority
    attr_reader :handle
    def initialize(common_name, days = 365, permitted: [])
      out = FerroTLS.ptr_out
      arr, keep = FerroTLS.cstring_array(permitted)
      FerroTLS.check(N::CA_NEW.call(FerroTLS.bytes(common_name + "\0"), days, arr, permitted.size, out))
      keep.clear
      @handle = FerroTLS.read_ptr(out)
    end

    def self.from_pem(cert_pem, key_pem)
      out = FerroTLS.ptr_out
      FerroTLS.check(N::CA_LOAD.call(FerroTLS.bytes(cert_pem), cert_pem.bytesize, FerroTLS.bytes(key_pem), key_pem.bytesize, out))
      ca = allocate
      ca.instance_variable_set(:@handle, FerroTLS.read_ptr(out))
      ca
    end

    # The authority certificate: what clients trust.
    def cert_pem = FerroTLS.sized(N::CA_CERT, @handle)
    # The authority private key (PKCS#8 PEM). Secret.
    def key_pem = FerroTLS.sized(N::CA_KEY, @handle)

    # A server certificate for DNS names / IP literals; returns [cert_pem, key_pem]. Its validity ends inside the authority's.
    def issue_leaf(names, days = 3)
      names = [names] if names.is_a?(String)
      arr, keep = FerroTLS.cstring_array(names)
      r = FerroTLS.sized_pair(N::CA_LEAF, @handle, arr, names.size, days)
      keep.clear
      r
    end

    def close
      N::CA_FREE.call(@handle) if @handle
      @handle = nil
    end
  end

  class ClientConfig
    attr_reader :handle
    def initialize(roots)
      out = FerroTLS.ptr_out
      FerroTLS.check(N::CC_NEW.call(roots.handle, out))
      @handle = FerroTLS.read_ptr(out)
      @roots = roots
    end

    # A client with no trust roots, for a server reached by a pre-shared key only (see #set_external_psk).
    def self.psk_only
      out = FerroTLS.ptr_out
      FerroTLS.check(N::CC_PSKONLY.call(out))
      c = allocate
      c.instance_variable_set(:@handle, FerroTLS.read_ptr(out))
      c
    end

    # DTLS 1.3 external pre-shared key (secret of at least 16 bytes). mode: :dhe (default), :dhe_or_ke (offer both) or :ke_only (psk_ke: no key
    # exchange, NO forward secrecy). A server that does not take it runs the certificate handshake.
    def set_external_psk(identity, secret, sha384: false, mode: :dhe)
      FerroTLS.check(N::CC_PSK.call(@handle, *FerroTLS.psk_args(identity, secret, sha384, mode))) && nil
    end

    def set_alpn(*protos) = FerroTLS.alpn_call(N::CC_ALPN, @handle, protos) && nil
    def tls13_only = FerroTLS.check(N::CC_13.call(@handle)) && nil
    # TLS 1.3: tell servers this client accepts a delegated credential (RFC 9345).
    def offer_delegated_credentials = FerroTLS.check(N::CC_DC.call(@handle)) && nil

    # One more client identity; with several, the library picks by the server's signature schemes and CA hint.
    def add_identity(cert_pem, key_pem)
      FerroTLS.check(N::CC_ADDID.call(@handle, FerroTLS.bytes(cert_pem), cert_pem.bytesize, FerroTLS.bytes(key_pem), key_pem.bytesize)) && nil
    end

    # The block gets (sig_algs, authorities) and returns an Identity or nil (nil = send no certificate, final). It runs during a
    # handshake, possibly on any thread driving a session of this configuration: keep it quick and thread-safe. The Identity must stay
    # alive while the config is in use. An exception in the block is swallowed and counts as nil (no certificate is sent); it is kept
    # in #resolver_error.
    attr_reader :resolver_error

    def set_cert_resolver(&block)
      raise ArgumentError, "a block is required" unless block
      @resolver_error = nil
      @closure = Fiddle::Closure::BlockCaller.new(Fiddle::TYPE_VOIDP, [Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP, Fiddle::TYPE_SIZE_T,
                                                                       Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP, Fiddle::TYPE_SIZE_T]) do |_user, sigs, n_sig, auths, lens, n_auth|
        begin
          sig_list = n_sig.zero? ? [] : Fiddle::Pointer.new(sigs)[0, 2 * n_sig].unpack("S#{n_sig}")
          auth_list = (0...n_auth).map do |i|
            ptr = Fiddle::Pointer.new(auths)[i * Fiddle::SIZEOF_VOIDP, Fiddle::SIZEOF_VOIDP].unpack1("J")
            len = Fiddle::Pointer.new(lens)[i * Fiddle::SIZEOF_SIZE_T, Fiddle::SIZEOF_SIZE_T].unpack1("J")
            Fiddle::Pointer.new(ptr)[0, len]
          end
          ident = block.call(sig_list, auth_list)
          ident ? ident.handle : 0
        rescue Exception => e # never let an exception cross into the library
          @resolver_error = e
          0
        end
      end
      FerroTLS.check(N::CC_RESOLVER.call(@handle, @closure, nil)) && nil
    end

    def close
      N::CC_FREE.call(@handle) if @handle
      @handle = nil
    end
  end

  class ServerConfig
    attr_reader :handle, :resolver_error

    # The block gets (server_name, alpn) and returns a ServerIdentity or nil. server_name is the lower-case SNI name, or nil when the client
    # sent none or an IP literal; alpn lists the protocols it offered. nil means "no opinion": the certificate of this config is served. It runs
    # during the handshake, possibly on any thread driving a session of this config: quick and thread-safe; build identities once and reuse them.
    # An exception is swallowed, counts as nil and is kept in #resolver_error.
    def set_cert_resolver(&block)
      raise ArgumentError, "a block is required" unless block
      @resolver_error = nil
      @closure = Fiddle::Closure::BlockCaller.new(Fiddle::TYPE_VOIDP, [Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP,
                                                                       Fiddle::TYPE_VOIDP, Fiddle::TYPE_SIZE_T]) do |_user, name, alpn, lens, n|
        begin
          sname = name.to_i.zero? ? nil : Fiddle::Pointer.new(name).to_s
          list = (0...n).map do |i|
            ptr = Fiddle::Pointer.new(alpn)[i * Fiddle::SIZEOF_VOIDP, Fiddle::SIZEOF_VOIDP].unpack1("J")
            len = Fiddle::Pointer.new(lens)[i * Fiddle::SIZEOF_SIZE_T, Fiddle::SIZEOF_SIZE_T].unpack1("J")
            Fiddle::Pointer.new(ptr)[0, len]
          end
          ident = block.call(sname, list)
          ident ? ident.handle : 0
        rescue Exception => e # never let an exception cross into the library
          @resolver_error = e
          0
        end
      end
      FerroTLS.check(N::SC_RESOLVER.call(@handle, @closure, nil)) && nil
    end

    # Serve a delegated credential (from FerroTLS.issue_delegated_credential) to TLS 1.3 clients that offered the extension.
    def set_delegated_credential(cred, key_pem)
      FerroTLS.check(N::SC_DC.call(@handle, FerroTLS.bytes(cred), cred.bytesize, FerroTLS.bytes(key_pem), key_pem.bytesize)) && nil
    end

    def initialize(cert_pem, key_pem)
      out = FerroTLS.ptr_out
      FerroTLS.check(N::SC_NEW.call(FerroTLS.bytes(cert_pem), cert_pem.bytesize, FerroTLS.bytes(key_pem), key_pem.bytesize, out))
      @handle = FerroTLS.read_ptr(out)
    end

    # A server with NO certificate: only clients that prove a PSK added with #add_external_psk are served (DTLS 1.3).
    def self.psk_only
      out = FerroTLS.ptr_out
      FerroTLS.check(N::SC_PSKONLY.call(out))
      c = allocate
      c.instance_variable_set(:@handle, FerroTLS.read_ptr(out))
      c
    end

    # Accept an external PSK, once per identity. :dhe_or_ke / :ke_only also accept psk_ke (no forward secrecy) from a client that offers nothing better.
    def add_external_psk(identity, secret, sha384: false, mode: :dhe)
      FerroTLS.check(N::SC_PSK.call(@handle, *FerroTLS.psk_args(identity, secret, sha384, mode))) && nil
    end

    def set_alpn(*protos) = FerroTLS.alpn_call(N::SC_ALPN, @handle, protos) && nil
    def tls13_only = FerroTLS.check(N::SC_13.call(@handle)) && nil
    # Accept up to max_size bytes of 0-RTT data per resumed connection (needs session tickets). 0-RTT data is REPLAYABLE.
    def enable_early_data(max_size) = FerroTLS.check(N::SC_EARLY.call(@handle, max_size)) && nil
    def enable_session_tickets(lifetime_secs = 0) = FerroTLS.check(N::SC_TIX.call(@handle, lifetime_secs)) && nil

    # Server-side session cache: bounded (1..10_000_000), this process only; single_use makes TLS 1.3 tickets redeemable once.
    def enable_session_cache(capacity, single_use: false, lifetime_secs: 0)
      FerroTLS.check(N::SC_CACHE.call(@handle, capacity, single_use ? 1 : 0, lifetime_secs)) && nil
    end

    # TLS 1.3 / DTLS 1.3: nothing is asked in the handshake; the server asks later with Session#request_client_auth or DtlsSession#request_client_auth.
    # A client that cannot do it (TLS 1.2, no post_handshake_auth extension) is asked in the handshake, as with optional client auth.
    def set_client_auth_post_handshake(roots) = FerroTLS.check(N::SC_AUTH.call(@handle, roots.handle, 2)) && nil

    # Single-use TLS 1.3 sealed tickets (call enable_session_tickets first): a ticket redeemed once gets a full handshake the second time.
    # In memory, per process, bounded to +capacity+ (1..10_000_000), fails closed when full. TLS 1.2 tickets stay reusable.
    def enable_ticket_replay_protection(capacity) = FerroTLS.check(N::SC_REPLAY.call(@handle, capacity)) && nil

    # TLS 1.3 HelloRetryRequest cookies: +secret+ >= 16 bytes, +lifetime_secs+ >= 1; +always+ forces a cookie-only round. Not bound to the client's
    # address; not used with ECH. A failed call leaves this configuration unusable (as every failed edit).
    def enable_retry_cookies(secret, lifetime_secs, always: false)
      FerroTLS.check(N::SC_COOKIES.call(@handle, FerroTLS.bytes(secret), secret.bytesize, lifetime_secs, always ? 1 : 0)) && nil
    end

    # Stateless front-end for the cookies: returns the bytes to send back (a HelloRetryRequest record, plus a ChangeCipherSpec record when needed;
    # forget +first_flight+, keep no state, give the client's NEXT flight to a new Session.server) or nil when the flight belongs to a session as
    # usual. Freezes the configuration.
    def stateless_hello_retry(first_flight)
      out = Fiddle::Pointer.malloc(1024, Fiddle::RUBY_FREE)
      n = FerroTLS.size_out
      r = FerroTLS.check(N::SC_STATELESS.call(@handle, FerroTLS.bytes(first_flight), first_flight.bytesize, out, 1024, n))
      r == 1 ? out[0, FerroTLS.read_size(n)] : nil
    end
    def set_client_auth(roots, optional: false) = FerroTLS.check(N::SC_AUTH.call(@handle, roots.handle, optional ? 1 : 0)) && nil

    def close
      N::SC_FREE.call(@handle) if @handle
      @handle = nil
    end
  end

  class Session
    def self.client(cfg, server_name)
      out = FerroTLS.ptr_out
      FerroTLS.check(N::CS_NEW.call(cfg.handle, FerroTLS.bytes(server_name + "\0"), out))
      new(FerroTLS.read_ptr(out), cfg)
    end

    def self.server(cfg)
      out = FerroTLS.ptr_out
      FerroTLS.check(N::SS_NEW.call(cfg.handle, out))
      new(FerroTLS.read_ptr(out), cfg)
    end

    def initialize(handle, cfg)
      @h = handle
      @cfg = cfg
    end

    def feed(data) = FerroTLS.check(N::S_FEED.call(@h, FerroTLS.bytes(data), data.bytesize)) && nil
    def feed_eof = FerroTLS.check(N::S_EOF.call(@h)) && nil
    def advance = FerroTLS.check(N::S_ADV.call(@h))

    def take_output
      n = N::S_OUTLEN.call(@h)
      return "".b if n.zero?
      buf = Fiddle::Pointer.malloc(n, Fiddle::RUBY_FREE)
      w = FerroTLS.size_out
      FerroTLS.check(N::S_TAKE.call(@h, buf, n, w))
      buf[0, FerroTLS.read_size(w)]
    end

    def write(data) = FerroTLS.check(N::S_WRITE.call(@h, FerroTLS.bytes(data), data.bytesize)) && nil

    # Returns [data, status]; status is OK, WANT_INPUT or CLEAN_EOF.
    def read(cap = 16_384)
      buf = Fiddle::Pointer.malloc(cap, Fiddle::RUBY_FREE)
      n = FerroTLS.size_out
      st = FerroTLS.check(N::S_READ.call(@h, buf, cap, n))
      [buf[0, FerroTLS.read_size(n)], st]
    end

    def close_notify = FerroTLS.check(N::S_CLOSE.call(@h)) && nil
    def handshaking? = N::S_HS.call(@h) != 0
    def resumed? = N::S_RESUMED.call(@h) == 1

    # TLS 1.3 server: ask the client for a certificate after the handshake (server config set_client_auth_post_handshake). Send the output, keep
    # feeding; the answer is handled by #advance. Raises Error with status -2 (STATE) before the handshake ends or while a request is open, -6
    # (PEER_INCOMPATIBLE) when the client did not offer post_handshake_auth (or on 1.2), -1 (ARGUMENT) on a client.
    def request_client_auth = FerroTLS.check(N::S_RCA.call(@h)) && nil

    # Server: :none, :requested, :authenticated or :declined; nil on a client.
    def post_auth_state = { 0 => :none, 1 => :requested, 2 => :authenticated, 3 => :declined }[N::S_PAS.call(@h)]
    def peer_certificate_count = N::S_NCERTS.call(@h)

    def protocol
      p = N::S_PROTO.call(@h)
      p.null? ? nil : p.to_s
    end

    def alpn = FerroTLS.sized(N::S_ALPN, @h)
    # On a server session: the SNI name the client asked for, or nil.
    def server_name = FerroTLS.sized(N::S_SNAME, @h)&.force_encoding("UTF-8")
    # True when a delegated credential signed the server's CertificateVerify.
    def delegated_credential? = N::S_DC.call(@h) == 1

    def close
      N::S_FREE.call(@h) if @h
      @h = nil
    end
  end
  NONE = 3
  REPLY = 4
  ERR_BUFFER_TOO_SMALL = -9
  ERR_TIMEOUT = -13

  def self.now_ms = Process.clock_gettime(Process::CLOCK_MONOTONIC, :millisecond)

  # A client configuration with no trust roots, only for DTLS sessions that pin the server by fingerprint.
  def self.pinned_client_config
    cc = ClientConfig.allocate
    out = ptr_out
    check(N::CC_PINNED.call(out))
    cc.instance_variable_set(:@handle, read_ptr(out))
    cc
  end

  # srtp_profiles: RFC 5764/7714 numbers (1, 2, 7, 8), most preferred first. peer_fingerprint: "sha-256 AA:BB:.." - accept exactly
  # that certificate and examine no chain (on a listener this also requires a client certificate).
  class DtlsOptions
    # record_padding: 0 (none) or a block size: pad every application record we send to a multiple of it (DTLS 1.3, and DTLS 1.2 with a connection ID).
    # connection_id: nil (not used) or the length 0..32 of the DTLS connection ID to ask the peer to put in records to us (0 = "send yours, I need none")
    def initialize(srtp_profiles: [], srtp_required: false, peer_fingerprint: nil, connection_id: nil, record_padding: 0, record_padding_random: 0)
      @record_padding_random = record_padding_random
      @record_padding = record_padding
      @connection_id = connection_id
      @profiles = srtp_profiles
      @required = srtp_required
      @fingerprint = peer_fingerprint
    end

    # [struct pointer, objects to keep alive during the call]
    def to_c
      prof = Fiddle::Pointer.malloc([@profiles.size, 1].max * 2, Fiddle::RUBY_FREE)
      prof[0, @profiles.size * 2] = @profiles.pack("S*") unless @profiles.empty?
      fp = @fingerprint ? Fiddle::Pointer[(@fingerprint + "\0").b] : nil
      st = Fiddle::Pointer.malloc(64, Fiddle::RUBY_FREE)
      st[0, 64] = [@profiles.empty? ? 0 : prof.to_i, @profiles.size, @required ? 1 : 0, 0, fp ? fp.to_i : 0,
                   @connection_id.nil? ? 0 : 1, 0, @connection_id || 0, @record_padding, @record_padding_random].pack("QQlLQlLQQQ")
      [st, [prof, fp]]
    end
  end

  # RFC 5764 section 4.2 keying material. Treat as secret.
  class SrtpKeys
    attr_reader :profile, :client_write_key, :server_write_key, :client_write_salt, :server_write_salt
    def initialize(raw)
      @profile, kl, sl = raw.unpack("SCC")
      @client_write_key = raw[4, kl]
      @server_write_key = raw[36, kl]
      @client_write_salt = raw[68, sl]
      @server_write_salt = raw[82, sl]
    end

    def inspect = "#<FerroTLS::SrtpKeys profile=#{@profile}>" # never prints key material
  end

  # A DTLS session (client from DtlsSession.client, server from DtlsListener#accept). One datagram per call, both ways.
  class DtlsSession
    # version is 12, 13, or 0 for ONE ClientHello that offers both (the server decides). There is no retry-after-failure fallback (it would be a downgrade lever).
    def self.client(cfg, server_name, version = 13, options = nil, now_ms = FerroTLS.now_ms)
      out = FerroTLS.ptr_out
      st, keep = options ? options.to_c : [nil, nil]
      FerroTLS.check(N::D_CLIENT.call(cfg.handle, FerroTLS.bytes(server_name + "\0"), version, st, now_ms, out))
      keep # the option buffers lived until here
      new(FerroTLS.read_ptr(out), cfg)
    end

    # A DTLS 1.3 client that sends `early` as 0-RTT data with its ClientHello when a ticket from an earlier connection (same ClientConfig) allows it.
    # REPLAYABLE: use it only for requests that are safe to repeat. Check early_data_offered? / early_data_accepted; when refused, write the data again.
    def self.client_early(cfg, server_name, early, options = nil, now_ms = FerroTLS.now_ms)
      out = FerroTLS.ptr_out
      st, keep = options ? options.to_c : [nil, nil]
      data = early.b
      FerroTLS.check(N::D_CLIENT_EARLY.call(cfg.handle, FerroTLS.bytes(server_name + "\0"), st, FerroTLS.bytes(data.empty? ? "\0" : data), data.bytesize, now_ms, out))
      keep
      new(FerroTLS.read_ptr(out), cfg)
    end

    def initialize(handle, owner = nil)
      @h = handle
      @owner = owner
    end

    def early_data_offered? = N::D_EARLY_OFF.call(@h) == 1

    # Client: true/false once the server answered, nil before. Server: true when this connection accepted early data.
    def early_data_accepted
      v = N::D_EARLY_ACC.call(@h)
      v < 0 ? nil : v == 1
    end

    # Server: the next 0-RTT datagram, or nil. REPLAYABLE data.
    def read_early
      cap = 2048
      loop do
        buf = Fiddle::Pointer.malloc(cap, Fiddle::RUBY_FREE)
        n = FerroTLS.size_out
        st = N::D_READ_EARLY.call(@h, buf, cap, n)
        if st == ERR_BUFFER_TOO_SMALL
          cap = FerroTLS.read_size(n)
          next
        end
        return nil if st == WANT_INPUT
        FerroTLS.check(st)
        return buf[0, FerroTLS.read_size(n)]
      end
    end

    def handle_datagram(data, now_ms = FerroTLS.now_ms) = FerroTLS.check(N::D_HANDLE.call(@h, FerroTLS.bytes(data), data.bytesize, now_ms)) && nil

    # Call when poll_timeout has passed: retransmits, or raises Error(ERR_TIMEOUT) after the last retry.
    def handle_timeout(now_ms = FerroTLS.now_ms) = FerroTLS.check(N::D_TIMEOUT.call(@h, now_ms)) && nil

    # The next datagram to send, or nil.
    def poll_transmit
      cap = 2048
      loop do
        buf = Fiddle::Pointer.malloc(cap, Fiddle::RUBY_FREE)
        n = FerroTLS.size_out
        st = N::D_TX.call(@h, buf, cap, n)
        return nil if st == NONE
        if st == ERR_BUFFER_TOO_SMALL
          cap = FerroTLS.read_size(n)
          next
        end
        FerroTLS.check(st)
        return buf[0, FerroTLS.read_size(n)]
      end
    end

    def transmit_all
      out = []
      while (d = poll_transmit)
        out << d
      end
      out
    end

    # The deadline (same unit as now_ms) for handle_timeout, or nil when no timer is running.
    def poll_timeout(now_ms = FerroTLS.now_ms)
      dl = Fiddle::Pointer.malloc(8, Fiddle::RUBY_FREE)
      st = FerroTLS.check(N::D_DEADLINE.call(@h, now_ms, dl))
      st == NONE ? nil : dl[0, 8].unpack1("Q")
    end

    def write(data) = FerroTLS.check(N::D_WRITE.call(@h, FerroTLS.bytes(data), data.bytesize)) && nil

    # Returns [datagram, status]: status OK, WANT_INPUT (nothing waiting) or CLEAN_EOF (the peer sent close_notify).
    def read
      cap = 2048
      loop do
        buf = Fiddle::Pointer.malloc(cap, Fiddle::RUBY_FREE)
        n = FerroTLS.size_out
        st = N::D_READ.call(@h, buf, cap, n)
        if st == ERR_BUFFER_TOO_SMALL
          cap = FerroTLS.read_size(n)
          next
        end
        FerroTLS.check(st)
        return [buf[0, FerroTLS.read_size(n)], st]
      end
    end

    def close_notify = FerroTLS.check(N::D_CLOSE.call(@h)) && nil
    # DTLS 1.3 only (raises Error(PEER_INCOMPATIBLE) on 1.2); raises while a flight or an earlier KeyUpdate is still being delivered.
    # DTLS 1.3 server: ask the client for a certificate after the handshake (raises on 1.2, or when the client did not offer it).
    def request_client_auth = FerroTLS.check(N::D_RCA.call(@h)) && nil
    # :none, :requested, :authenticated, :declined (nil on a client)
    def post_auth_state = { 0 => :none, 1 => :requested, 2 => :authenticated, 3 => :declined }[N::D_PAS.call(@h)]
    def key_update(request_peer = false) = FerroTLS.check(N::D_KU.call(@h, request_peer ? 1 : 0)) && nil
    def handshaking? = N::D_HS.call(@h) != 0
    def resumed? = N::D_RESUMED.call(@h) == 1
    # Client: the server took our external PSK (no certificates were exchanged).
    def used_external_psk? = N::D_USEDPSK.call(@h) == 1
    # The PSK was taken in psk_ke mode: no key exchange, no forward secrecy.
    def psk_ke? = N::D_PSKKE.call(@h) == 1
    # Server: the identity of the PSK that authenticated the client, or nil.
    def psk_identity = FerroTLS.cid_call(N::D_PSKID, @h)

    def peer_alert
      a = N::D_ALERT.call(@h)
      a.negative? ? nil : a
    end

    def protocol
      p = N::D_PROTO.call(@h)
      p.null? ? nil : p.to_s
    end

    def alpn = FerroTLS.sized(N::D_ALPN, @h)
    # The connection ID the peer puts in records to us (route datagrams by it), nil when none was negotiated.
    def connection_id = FerroTLS.cid_call(N::D_CID, @h)
    # The connection ID we put in the records we send, or nil.
    def peer_connection_id = FerroTLS.cid_call(N::D_PCID, @h)
    # DTLS 1.3 only (PeerIncompatible on 1.2): connection ID updates.
    def request_connection_ids(num) = FerroTLS.check(N::D_REQCID.call(@h, num)) && nil
    def provide_connection_ids(count, immediate = false) = FerroTLS.check(N::D_PROVCID.call(@h, count, immediate ? 1 : 0)) && nil
    def spare_connection_ids = N::D_SPARECID.call(@h)
    def use_next_connection_id = N::D_NEXTCID.call(@h) == 1
    def retired_connection_ids = N::D_RETCID.call(@h)
    def connection_ids = (0...N::D_NCID.call(@h)).map { |i| FerroTLS.cid_call(N::D_CIDAT, @h, i) }
    def peer_certificates = (0...N::D_NCERTS.call(@h)).map { |i| FerroTLS.sized(N::D_CERT, @h, i) }

    def export_keying_material(label, length, context = nil)
      out = Fiddle::Pointer.malloc(length, Fiddle::RUBY_FREE)
      ctx = context ? FerroTLS.bytes(context) : nil
      FerroTLS.check(N::D_EXPORT.call(@h, FerroTLS.bytes(label), label.bytesize, ctx, context ? context.bytesize : 0, out, length))
      out[0, length]
    end

    def srtp_profile
      p = N::D_SRTP_PROFILE.call(@h)
      p.zero? ? nil : p
    end

    def srtp_keys
      k = Fiddle::Pointer.malloc(96, Fiddle::RUBY_FREE)
      st = FerroTLS.check(N::D_SRTP_KEYS.call(@h, k))
      return nil if st == NONE
      keys = SrtpKeys.new(k[0, 96])
      N::SRTP_WIPE.call(k)
      keys
    end

    def close
      N::D_FREE.call(@h) if @h
      @h = nil
    end
  end

  # Serves DTLS 1.2 and 1.3 clients. The first hello of each peer is answered statelessly (cookie bound to the peer id).
  class DtlsListener
    def initialize(cfg, options = nil, now_ms = FerroTLS.now_ms)
      out = FerroTLS.ptr_out
      st, keep = options ? options.to_c : [nil, nil]
      FerroTLS.check(N::DL_NEW.call(cfg.handle, st, now_ms, out))
      keep
      @h = FerroTLS.read_ptr(out)
      @cfg = cfg
    end

    # For a datagram from a peer without a session. Returns [:session, DtlsSession] (it consumed the datagram; route this peer's later
    # datagrams to it), [:reply, bytes] (send back to the peer) or [:drop, nil].
    def accept(peer, datagram, now_ms = FerroTLS.now_ms)
      cap = 2048
      loop do
        reply = Fiddle::Pointer.malloc(cap, Fiddle::RUBY_FREE)
        rl = FerroTLS.size_out
        out = FerroTLS.ptr_out
        st = N::DL_ACCEPT.call(@h, FerroTLS.bytes(peer), peer.bytesize, FerroTLS.bytes(datagram), datagram.bytesize, now_ms, reply, cap, rl, out)
        if st == ERR_BUFFER_TOO_SMALL
          cap = FerroTLS.read_size(rl)
          next
        end
        FerroTLS.check(st)
        return [:reply, reply[0, FerroTLS.read_size(rl)]] if st == REPLY
        return [:drop, nil] if st == NONE
        return [:session, DtlsSession.new(FerroTLS.read_ptr(out), @cfg)]
      end
    end

    def close
      N::DL_FREE.call(@h) if @h
      @h = nil
    end
  end
end
require_relative "ferrotls_net"
