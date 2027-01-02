# frozen_string_literal: true
# DTLS part of the Ruby binding. Needs FERROTLS_TEST_PKI (ca.pem cert.pem key.pem for ferro.test) and FERROTLS_LIB.
require "minitest/autorun"
require "openssl"
require_relative "../lib/ferrotls"

class FerroTLSDtlsTest < Minitest::Test
  PKI = ENV["FERROTLS_TEST_PKI"]
  def rd(n) = File.binread(File.join(PKI, n))
  def setup = skip("FERROTLS_TEST_PKI not set") unless PKI

  def client_cfg
    roots = FerroTLS::Roots.new
    roots.add_pem(rd("ca.pem"))
    FerroTLS::ClientConfig.new(roots)
  end

  # Moves datagrams between a client session and a listener/session, with a manual clock.
  class Net
    attr_reader :client, :server

    def initialize(test, version, copts: nil, sopts: nil, ccfg: nil, scfg: nil, early: nil)
      @now = 1000
      ccfg ||= test.client_cfg
      scfg ||= FerroTLS::ServerConfig.new(test.rd("cert.pem"), test.rd("key.pem"))
      @listener = FerroTLS::DtlsListener.new(scfg, sopts, @now)
      @client = early ? FerroTLS::DtlsSession.client_early(ccfg, "ferro.test", early, copts, @now) : FerroTLS::DtlsSession.client(ccfg, "ferro.test", version, copts, @now)
      @server = nil
      pump
    end

    def pump
      60.times do
        moved = false
        @client.transmit_all.each do |d|
          moved = true
          if @server.nil?
            kind, v = @listener.accept("peer-1", d, @now)
            @client.handle_datagram(v, @now) if kind == :reply
            @server = v if kind == :session
          else
            @server.handle_datagram(d, @now)
          end
        end
        @server&.transmit_all&.each do |d|
          moved = true
          @client.handle_datagram(d, @now)
        end
        return unless moved
      end
      raise "did not settle"
    end
  end

  def test_both_versions_data_export_close
    [[13, "DTLS 1.3"], [12, "DTLS 1.2"]].each do |version, text|
      n = Net.new(self, version)
      refute n.client.handshaking?
      refute n.server.handshaking?
      assert_equal [text, text], [n.client.protocol, n.server.protocol]
      refute_empty n.client.peer_certificates.first
      n.client.write("ping")
      n.pump
      assert_equal ["ping", FerroTLS::OK], n.server.read
      n.server.write("pong")
      n.pump
      assert_equal ["pong", FerroTLS::OK], n.client.read
      assert_equal ["", FerroTLS::WANT_INPUT], n.client.read
      assert_equal n.client.export_keying_material("EXPERIMENTAL-rb", 32), n.server.export_keying_material("EXPERIMENTAL-rb", 32)
      n.client.close_notify
      n.pump
      assert_equal ["", FerroTLS::CLEAN_EOF], n.server.read
    end
  end

  def test_post_handshake_client_auth_in_dtls13
    pair = lambda do |version, identity|
      roots = FerroTLS::Roots.new
      roots.add_pem(rd("ca.pem"))
      cc = FerroTLS::ClientConfig.new(roots)
      cc.add_identity(rd("cert.pem"), rd("key.pem")) if identity
      sc = FerroTLS::ServerConfig.new(rd("cert.pem"), rd("key.pem"))
      sc.set_client_auth_post_handshake(roots)
      Net.new(self, version, ccfg: cc, scfg: sc)
    end
    n = pair.call(13, true)
    assert_equal :none, n.server.post_auth_state
    assert_nil n.client.post_auth_state
    assert_empty n.server.peer_certificates
    n.server.request_client_auth
    assert_equal :requested, n.server.post_auth_state
    n.pump
    assert_equal :authenticated, n.server.post_auth_state
    assert_equal 1, n.server.peer_certificates.size
    err = assert_raises(FerroTLS::Error) { pair.call(13, false).server.request_client_auth }
    assert_equal(-6, err.status)
  end

  def test_external_psk_modes_and_certificate_less_endpoints
    psk = (0...32).map(&:chr).join.b
    %i[dhe ke_only].each do |mode|
      sc = FerroTLS::ServerConfig.psk_only
      sc.add_external_psk("dev-1", psk, mode: mode)
      cc = FerroTLS::ClientConfig.psk_only
      cc.set_external_psk("dev-1", psk, mode: mode)
      n = Net.new(self, 13, ccfg: cc, scfg: sc)
      assert n.client.used_external_psk?
      assert_equal(mode == :ke_only, n.client.psk_ke?)
      assert_equal(mode == :ke_only, n.server.psk_ke?)
      assert_equal "dev-1", n.server.psk_identity
      assert_nil n.client.psk_identity
      n.client.write("hi")
      n.pump
      assert_equal "hi", n.server.read[0]
    end
    cc = client_cfg
    cc.set_external_psk("other", psk)
    sc = FerroTLS::ServerConfig.new(rd("cert.pem"), rd("key.pem"))
    sc.add_external_psk("dev-1", psk)
    n = Net.new(self, 13, ccfg: cc, scfg: sc)
    refute n.client.used_external_psk?
    assert_nil n.server.psk_identity
    assert_raises(FerroTLS::Error) { client_cfg.set_external_psk("id", "short") }
    assert_raises(ArgumentError) { client_cfg.set_external_psk("id", psk, mode: :bogus) }
  end

  def test_key_update_is_dtls13_only
    n = Net.new(self, 13)
    n.client.key_update(true)
    n.pump
    n.client.write("after")
    n.pump
    assert_equal "after", n.server.read[0]
    err = assert_raises(FerroTLS::Error) { Net.new(self, 12).client.key_update }
    assert_equal(-6, err.status)
  end

  def test_srtp
    o = FerroTLS::DtlsOptions.new(srtp_profiles: [7, 1], srtp_required: true)
    n = Net.new(self, 13, copts: o, sopts: o)
    assert_equal [7, 7], [n.client.srtp_profile, n.server.srtp_profile]
    a = n.client.srtp_keys
    b = n.server.srtp_keys
    assert_equal 16, a.client_write_key.bytesize
    assert_equal 12, a.client_write_salt.bytesize
    assert_equal [a.client_write_key, a.server_write_key, a.client_write_salt, a.server_write_salt],
                 [b.client_write_key, b.server_write_key, b.client_write_salt, b.server_write_salt]
    refute_includes a.inspect, a.client_write_key.unpack1("H*")
    assert_nil Net.new(self, 12).client.srtp_keys
  end

  def test_timer_and_timeout
    c = FerroTLS::DtlsSession.client(client_cfg, "ferro.test", 13, nil, 5000)
    assert_equal 1, c.transmit_all.size
    assert_nil c.poll_transmit
    dl = c.poll_timeout(5000)
    assert_includes 5001..6000, dl
    err = assert_raises(FerroTLS::Error) do
      now = 5000
      30.times do
        now = c.poll_timeout(now)
        c.handle_timeout(now)
        c.transmit_all
      end
    end
    assert_equal(-13, err.status)
  end

  def test_errors_and_garbage
    err = assert_raises(FerroTLS::Error) { FerroTLS::DtlsSession.client(client_cfg, "ferro.test", 11) }
    assert_equal(-1, err.status)
    listener = FerroTLS::DtlsListener.new(FerroTLS::ServerConfig.new(rd("cert.pem"), rd("key.pem")))
    assert_equal [:drop, nil], listener.accept("x", "\0" * 80)
    err = assert_raises(FerroTLS::Error) { Net.new(self, 13).client.write("x" * 4000) }
    assert_equal(-14, err.status)
  end

  def test_fingerprint_pinning_without_trust_roots
    der = OpenSSL::X509::Certificate.new(rd("cert.pem")).to_der
    fp = "sha-256 " + OpenSSL::Digest::SHA256.digest(der).bytes.map { |b| format("%02X", b) }.join(":")
    n = Net.new(self, 13, copts: FerroTLS::DtlsOptions.new(peer_fingerprint: fp), ccfg: FerroTLS.pinned_client_config)
    refute n.client.handshaking?
    bad = "sha-256 " + (["00"] * 32).join(":")
    assert_raises(FerroTLS::Error) { Net.new(self, 13, copts: FerroTLS::DtlsOptions.new(peer_fingerprint: bad), ccfg: FerroTLS.pinned_client_config) }
  end

  def test_dtls13_resumes_from_a_ticket_and_dtls12_does_not
    ccfg = client_cfg
    scfg = FerroTLS::ServerConfig.new(rd("cert.pem"), rd("key.pem"))
    scfg.enable_session_tickets
    first = Net.new(self, 13, ccfg: ccfg, scfg: scfg)
    assert_equal [false, false], [first.client.resumed?, first.server.resumed?]
    second = Net.new(self, 13, ccfg: ccfg, scfg: scfg)
    assert_equal [true, true], [second.client.resumed?, second.server.resumed?]
    old = Net.new(self, 12, ccfg: ccfg, scfg: scfg)
    assert_equal [false, false], [old.client.resumed?, old.server.resumed?]
  end

  def test_dtls13_zero_rtt_rides_on_the_client_hello_after_a_first_connection
    ccfg = client_cfg
    scfg = FerroTLS::ServerConfig.new(rd("cert.pem"), rd("key.pem"))
    scfg.enable_session_tickets
    scfg.enable_early_data(4096)
    first = Net.new(self, 13, ccfg: ccfg, scfg: scfg, early: "GET /once")
    refute first.client.early_data_offered?
    assert_nil first.server.read_early
    first.server.write("hi")
    first.pump
    second = Net.new(self, 13, ccfg: ccfg, scfg: scfg, early: "GET /once")
    assert second.client.early_data_offered?
    assert second.client.resumed?
    assert_equal [true, true], [second.client.early_data_accepted, second.server.early_data_accepted]
    assert_equal "GET /once", second.server.read_early
    assert_nil second.server.read_early
    old = Net.new(self, 12, ccfg: ccfg, scfg: scfg)
    refute old.client.early_data_offered?
    assert_nil old.client.early_data_accepted
    assert_nil old.server.read_early
  end

  def padded_len(version, cid, block, n)
    o = FerroTLS::DtlsOptions.new(connection_id: cid ? 4 : nil, record_padding: block)
    net = Net.new(self, version, copts: o, sopts: o)
    net.client.write("x" * n)
    d = net.client.poll_transmit
    net.server.handle_datagram(d)
    assert_equal ["x" * n, FerroTLS::OK], net.server.read
    d.bytesize
  end

  def test_record_padding_grows_records_to_whole_blocks
    [[13, false], [13, true], [12, true]].each do |version, cid|
      a = padded_len(version, cid, 0, 10)
      assert_equal a + 64 - 11, padded_len(version, cid, 64, 10)
      assert_equal a + 64 - 11 + 64, padded_len(version, cid, 64, 100)
    end
    assert_equal padded_len(12, false, 0, 10), padded_len(12, false, 64, 10)
  end

  def test_random_padding_varies_lengths
    o = FerroTLS::DtlsOptions.new(record_padding_random: 30)
    net = Net.new(self, 13, copts: o, sopts: o)
    lens = 60.times.map do
      net.client.write("x" * 20)
      d = net.client.poll_transmit
      net.server.handle_datagram(d)
      assert_equal ["x" * 20, FerroTLS::OK], net.server.read
      d.bytesize
    end.uniq
    assert_operator lens.size, :>=, 8
    assert_operator lens.max - lens.min, :<=, 30
  end

  def test_connection_ids_negotiated_routed_and_also_on_dtls12
    n = Net.new(self, 13, copts: FerroTLS::DtlsOptions.new(connection_id: 4), sopts: FerroTLS::DtlsOptions.new(connection_id: 8))
    c_in, s_in = n.client.connection_id, n.server.connection_id
    assert_equal [4, 8], [c_in.bytesize, s_in.bytesize]
    assert_equal [s_in, c_in], [n.client.peer_connection_id, n.server.peer_connection_id]
    n.client.write("via id")
    d = n.client.poll_transmit
    assert_equal s_in, FerroTLS.datagram_connection_id(d, 8)
    assert_nil FerroTLS.datagram_connection_id(d, 0)
    n.server.handle_datagram(d)
    assert_equal "via id", n.server.read.first
    assert_nil Net.new(self, 13).client.connection_id
    old = Net.new(self, 12, copts: FerroTLS::DtlsOptions.new(connection_id: 4), sopts: FerroTLS::DtlsOptions.new(connection_id: 8))
    assert_equal [4, 8], [old.client.connection_id.bytesize, old.server.connection_id.bytesize] # DTLS 1.2 too (tls12_cid)
    assert_raises(FerroTLS::Error) { Net.new(self, 13, copts: FerroTLS::DtlsOptions.new(connection_id: 33)) }
  end

  def test_connection_id_updates
    n = Net.new(self, 13, copts: FerroTLS::DtlsOptions.new(connection_id: 4), sopts: FerroTLS::DtlsOptions.new(connection_id: 8))
    n.client.provide_connection_ids(2, false)
    n.pump
    assert_equal [2, 0], [n.server.spare_connection_ids, n.client.retired_connection_ids]
    ids = n.client.connection_ids
    assert_equal [3, n.client.connection_id], [ids.size, ids[0]]
    assert n.server.use_next_connection_id
    n.server.write("on the new id")
    d = n.server.poll_transmit
    assert_equal ids[1], FerroTLS.datagram_connection_id(d, 4)
    n.client.handle_datagram(d)
    assert_equal "on the new id", n.client.read.first
    n.server.request_connection_ids(2)
    n.pump
    assert_equal 3, n.server.spare_connection_ids
    old = Net.new(self, 12, copts: FerroTLS::DtlsOptions.new(connection_id: 4), sopts: FerroTLS::DtlsOptions.new(connection_id: 8))
    assert_raises(FerroTLS::Error) { old.client.provide_connection_ids(1, true) }
    refute old.client.use_next_connection_id
    assert_raises(FerroTLS::Error) { n.client.request_connection_ids(0) }
  end
end
