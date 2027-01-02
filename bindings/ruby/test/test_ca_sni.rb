# frozen_string_literal: true
# Certificate authority, server certificate callback (SNI) and delegated-credential entry points. Needs only FERROTLS_LIB.
require "minitest/autorun"
require_relative "../lib/ferrotls"

class CaSniTest < Minitest::Test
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

  def setup
    @ca = FerroTLS::CertificateAuthority.new("ruby binding CA", 30, permitted: ["example.test", "10.0.0.0/8"])
    @roots = FerroTLS::Roots.new
    assert_equal 1, @roots.add_pem(@ca.cert_pem)
  end

  def server(&resolver)
    c, k = @ca.issue_leaf("fallback.example.test")
    sc = FerroTLS::ServerConfig.new(c, k)
    sc.set_alpn("http/1.1")
    sc.set_cert_resolver(&resolver)
    sc
  end

  def connect(sc, name, roots = @roots)
    cc = FerroTLS::ClientConfig.new(roots)
    cc.set_alpn("h2", "http/1.1")
    c = FerroTLS::Session.client(cc, name)
    s = FerroTLS::Session.server(sc)
    c.advance
    pump(c, s)
    [c, s]
  end

  def test_authority_and_leaf
    again = FerroTLS::CertificateAuthority.from_pem(@ca.cert_pem, @ca.key_pem)
    cert, key = again.issue_leaf(["www.example.test", "10.1.2.3"], 2)
    assert cert.start_with?("-----BEGIN CERTIFICATE-----")
    assert key.start_with?("-----BEGIN PRIVATE KEY-----")
    assert_raises(FerroTLS::Error) { @ca.issue_leaf("bad name") }
    assert_raises(FerroTLS::Error) { FerroTLS::CertificateAuthority.new("x", 1, permitted: ["10.0.0.0/99"]) }
    assert_raises(FerroTLS::Error) { FerroTLS::CertificateAuthority.from_pem(cert, key) }
    100.times { @ca.issue_leaf("www.example.test") } # every call signs anew: the retry size must always fit
  end

  def test_the_name_picks_the_identity
    ids = %w[a.example.test b.example.test].to_h do |n|
      c, k = @ca.issue_leaf(n)
      [n, FerroTLS::ServerIdentity.new(c, k)]
    end
    seen = []
    sc = server { |name, alpn| seen << [name, alpn]; ids[name] }
    %w[a.example.test b.example.test].each do |n|
      c, s = connect(sc, n)
      refute c.handshaking?
      assert_equal n, s.server_name
    end
    assert_equal ["a.example.test", ["h2", "http/1.1"]], seen[0].map { |x| x.is_a?(Array) ? x.map { |y| y.dup.force_encoding("UTF-8") } : x }
    assert_raises(FerroTLS::Error) { connect(server { nil }, "c.example.test") }
  end

  def test_exception_in_resolver_is_contained
    sc = server { |_n, _a| raise "boom" }
    assert_raises(FerroTLS::Error) { connect(sc, "x.example.test") }
    assert_equal "boom", sc.resolver_error.message
  end

  def test_untrusted_authority_is_refused
    other = FerroTLS::CertificateAuthority.new("other", 30)
    roots = FerroTLS::Roots.new
    roots.add_pem(other.cert_pem)
    c, k = @ca.issue_leaf("a.example.test")
    id = FerroTLS::ServerIdentity.new(c, k)
    assert_raises(FerroTLS::Error) { connect(server { id }, "a.example.test", roots) }
  end

  def test_delegated_credential_entry_points
    cc = FerroTLS::ClientConfig.new(@roots)
    cc.offer_delegated_credentials
    cert, key = @ca.issue_leaf("a.example.test")
    assert_raises(FerroTLS::Error) { FerroTLS.issue_delegated_credential(cert, key, 3600) }
    assert_raises(FerroTLS::Error) { FerroTLS::ServerConfig.new(cert, key).set_delegated_credential("junk", key) }
    refute FerroTLS::Session.client(cc, "a.example.test").delegated_credential?
  end
end
