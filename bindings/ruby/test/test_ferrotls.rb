# frozen_string_literal: true
# Needs FERROTLS_TEST_PKI (ca.pem cert.pem key.pem for ferro.test) and FERROTLS_LIB.
require "minitest/autorun"
require_relative "../lib/ferrotls"

class FerroTLSTest < Minitest::Test
  PKI = ENV["FERROTLS_TEST_PKI"]
  def rd(n) = File.binread(File.join(PKI, n))

  def pump(a, b)
    16.times do
      moved = false
      [[a, b], [b, a]].each do |src, dst|
        o = src.take_output
        next if o.empty?
        dst.feed(o)
        dst.advance
        moved = true
      end
      break unless moved
    end
  end

  def pair(name)
    roots = FerroTLS::Roots.new
    assert_equal 1, roots.add_pem(rd("ca.pem"))
    cc = FerroTLS::ClientConfig.new(roots)
    cc.set_alpn("h2", "http/1.1")
    sc = FerroTLS::ServerConfig.new(rd("cert.pem"), rd("key.pem"))
    sc.set_alpn("http/1.1")
    c = FerroTLS::Session.client(cc, name)
    s = FerroTLS::Session.server(sc)
    c.advance
    [c, s]
  end

  def setup = skip("FERROTLS_TEST_PKI not set") unless PKI

  def test_version
    assert_equal 1, FerroTLS.abi_version
    refute_empty FerroTLS.version
  end

  def test_handshake_data_alpn_close
    c, s = pair("ferro.test")
    pump(c, s)
    refute c.handshaking?
    refute s.handshaking?
    assert_equal "TLS 1.3", c.protocol
    assert_equal "http/1.1", c.alpn
    c.write("hello from ruby")
    pump(c, s)
    assert_equal ["hello from ruby", FerroTLS::OK], s.read
    c.close_notify
    pump(c, s)
    assert_equal FerroTLS::CLEAN_EOF, s.read[1]
  end

  def test_wrong_server_name_is_refused
    c, s = pair("other.example")
    e = assert_raises(FerroTLS::Error) { pump(c, s) }
    assert_operator e.status, :<, 0
  end

  def test_error_text
    e = assert_raises(FerroTLS::Error) { FerroTLS::ServerConfig.new("not pem", "not pem") }
    refute_empty e.message
  end

  def mtls(resolver: nil, add_identity: false)
    roots = FerroTLS::Roots.new
    roots.add_pem(rd("ca.pem"))
    cc = FerroTLS::ClientConfig.new(roots)
    cc.set_cert_resolver(&resolver) if resolver
    cc.add_identity(rd("cert.pem"), rd("key.pem")) if add_identity
    sc = FerroTLS::ServerConfig.new(rd("cert.pem"), rd("key.pem"))
    sc.set_client_auth(roots, optional: false)
    c = FerroTLS::Session.client(cc, "ferro.test")
    s = FerroTLS::Session.server(sc)
    c.advance
    ok = begin
      pump(c, s)
      !s.handshaking?
    rescue FerroTLS::Error
      false
    end
    [cc, s, ok]
  end

  def test_client_cert_resolver_returns_identity
    ident = FerroTLS::Identity.new(rd("cert.pem"), rd("key.pem"))
    seen = []
    cc, s, ok = mtls(resolver: ->(sigs, auths) { seen << [sigs.size, auths.size]; ident })
    assert ok
    assert_equal 1, seen.size
    assert_operator seen[0][0], :>, 0
    assert_operator s.peer_certificate_count, :>=, 1
    assert_nil cc.resolver_error
  end

  def test_client_cert_resolver_nil_and_exception_send_no_certificate
    _, _, ok = mtls(resolver: ->(_s, _a) { nil })
    refute ok
    cc, _, ok = mtls(resolver: ->(_s, _a) { raise "resolver bug" })
    refute ok
    assert_kind_of RuntimeError, cc.resolver_error
  end

  def test_add_identity_and_bad_identity
    _, _, ok = mtls(add_identity: true)
    assert ok
    assert_raises(FerroTLS::Error) { FerroTLS::Identity.new(rd("cert.pem"), "not a key") }
  end

  def test_server_session_cache_resumes
    roots = FerroTLS::Roots.new
    roots.add_pem(rd("ca.pem"))
    cc = FerroTLS::ClientConfig.new(roots)
    sc = FerroTLS::ServerConfig.new(rd("cert.pem"), rd("key.pem"))
    sc.enable_session_cache(16, single_use: true, lifetime_secs: 600)
    [false, true].each do |want|
      c = FerroTLS::Session.client(cc, "ferro.test")
      s = FerroTLS::Session.server(sc)
      c.advance
      pump(c, s)
      c.write("x")
      pump(c, s)
      s.write("y")
      pump(s, c)
      c.read
      assert_equal want, c.resumed?
    end
    assert_raises(FerroTLS::Error) { FerroTLS::ServerConfig.new(rd("cert.pem"), rd("key.pem")).enable_session_cache(0) }
  end

  def test_post_handshake_client_auth_over_tcp
    roots = FerroTLS::Roots.new
    roots.add_pem(rd("ca.pem"))
    sc = FerroTLS::ServerConfig.new(rd("cert.pem"), rd("key.pem"))
    sc.set_client_auth_post_handshake(roots)
    cc = FerroTLS::ClientConfig.new(roots)
    cc.add_identity(rd("cert.pem"), rd("key.pem"))
    c = FerroTLS::Session.client(cc, "ferro.test")
    s = FerroTLS::Session.server(sc)
    c.advance
    pump(c, s)
    assert_equal :none, s.post_auth_state
    assert_nil c.post_auth_state
    assert_equal 0, s.peer_certificate_count
    e = assert_raises(FerroTLS::Error) { c.request_client_auth }
    assert_equal(-1, e.status)
    s.request_client_auth
    assert_equal :requested, s.post_auth_state
    pump(c, s)
    assert_equal :authenticated, s.post_auth_state
    assert_operator s.peer_certificate_count, :>=, 1
    c2 = FerroTLS::Session.client(FerroTLS::ClientConfig.new(roots), "ferro.test")
    s2 = FerroTLS::Session.server(sc)
    c2.advance
    pump(c2, s2)
    e = assert_raises(FerroTLS::Error) { s2.request_client_auth }
    assert_equal(-6, e.status)
  end

  def test_ticket_replay_protection_and_retry_cookies
    assert_raises(FerroTLS::Error) { FerroTLS::ServerConfig.new(rd("cert.pem"), rd("key.pem")).enable_ticket_replay_protection(0) }
    roots = FerroTLS::Roots.new
    roots.add_pem(rd("ca.pem"))
    sc = FerroTLS::ServerConfig.new(rd("cert.pem"), rd("key.pem"))
    sc.enable_session_tickets
    sc.enable_ticket_replay_protection(64)
    cc = FerroTLS::ClientConfig.new(roots)
    [false, true].each do |want|
      c = FerroTLS::Session.client(cc, "ferro.test")
      s = FerroTLS::Session.server(sc)
      c.advance
      pump(c, s)
      pump(s, c)
      assert_equal want, c.resumed?
    end
    [["short", 60], ["k" * 32, 0]].each do |secret, life|
      assert_raises(FerroTLS::Error) { FerroTLS::ServerConfig.new(rd("cert.pem"), rd("key.pem")).enable_retry_cookies(secret, life) }
    end
    ck = FerroTLS::ServerConfig.new(rd("cert.pem"), rd("key.pem"))
    ck.enable_retry_cookies("k" * 32, 60, always: true)
    c = FerroTLS::Session.client(FerroTLS::ClientConfig.new(roots), "ferro.test")
    c.advance
    hrr = ck.stateless_hello_retry(c.take_output)
    refute_nil hrr
    c.feed(hrr)
    c.advance
    s = FerroTLS::Session.server(ck) # a NEW session: nothing was kept
    s.feed(c.take_output)
    s.advance
    pump(c, s)
    refute c.handshaking?
    refute s.handshaking?
    plain = FerroTLS::ServerConfig.new(rd("cert.pem"), rd("key.pem"))
    c3 = FerroTLS::Session.client(FerroTLS::ClientConfig.new(roots), "ferro.test")
    c3.advance
    assert_nil plain.stateless_hello_retry(c3.take_output)
  end
end
