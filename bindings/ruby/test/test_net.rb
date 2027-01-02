# frozen_string_literal: true
# Socket layer (lib/ferrotls_net.rb) over loopback TCP. Needs FERROTLS_TEST_PKI and FERROTLS_LIB.
require "minitest/autorun"
require_relative "../lib/ferrotls"

class NetTest < Minitest::Test
  PKI = ENV.fetch("FERROTLS_TEST_PKI")

  def rd(f) = File.binread(File.join(PKI, f))

  def setup
    @roots = FerroTLS::Roots.new
    @roots.add_pem(rd("ca.pem"))
    @cc = FerroTLS::ClientConfig.new(@roots)
    @cc.set_alpn("http/1.1")
    @sc = FerroTLS::ServerConfig.new(rd("cert.pem"), rd("key.pem"))
    @sc.set_alpn("http/1.1")
    @sc.enable_session_tickets
  end

  def test_echo_with_resumption_and_close_notify
    srv = FerroTLS::TLSServer.new("127.0.0.1", 0, @sc, timeout: 5)
    t = Thread.new do
      2.times do
        s = srv.accept
        while (b = (s.readpartial(7000) rescue nil))
          s.write(b)
        end
        s.close_write
        s.close
      end
    end
    big = (0...300_000).map { |i| (i * 31 + i / 251) & 255 }.pack("C*")
    2.times do |round|
      c = FerroTLS::TLSSocket.connect("127.0.0.1", srv.port, @cc, server_name: "ferro.test", timeout: 5)
      assert_equal "TLS 1.3", c.protocol
      assert_equal "http/1.1", c.alpn
      got = nil
      r = Thread.new { got = c.read }   # one reader, one writer
      c.write(big)
      c.close_write
      r.join
      assert_equal big, got, "round #{round}"
      assert c.resumed? if round == 1
      c.close
    end
    t.join
    srv.close
  end

  def test_line_io
    srv = FerroTLS::TLSServer.new("127.0.0.1", 0, @sc, timeout: 5)
    t = Thread.new do
      s = srv.accept
      s.each_line { |l| s.puts("echo:#{l.chomp}") }
      s.close
    end
    c = FerroTLS::TLSSocket.connect("127.0.0.1", srv.port, @cc, server_name: "ferro.test", timeout: 5)
    c.puts("one")
    c.print("two\n")
    assert_equal "echo:one\n", c.gets
    assert_equal "echo:two\n", c.gets
    c.close_write
    assert_nil c.gets
    assert_nil c.read(10)
    assert_raises(EOFError) { c.readpartial(10) }
    c.close
    t.join
    srv.close
  end

  def test_truncation_without_close_notify_is_an_error
    srv = FerroTLS::TLSServer.new("127.0.0.1", 0, @sc, timeout: 5)
    t = Thread.new do
      s = srv.accept
      s.write("partial")
      s.io.close   # no close_notify
    end
    c = FerroTLS::TLSSocket.connect("127.0.0.1", srv.port, @cc, server_name: "ferro.test", timeout: 5)
    assert_equal "partial", c.readpartial(100)
    assert_raises(FerroTLS::Error) { c.readpartial(100) }
    c.abort
    t.join
    srv.close
  end

  def test_timeout_wrong_name_and_closed_port
    srv = FerroTLS::TLSServer.new("127.0.0.1", 0, @sc)
    t = Thread.new { s = srv.accept; sleep 0.8; s.abort }
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    assert_raises(FerroTLS::TimeoutError) { FerroTLS::TLSSocket.connect("127.0.0.1", srv.port, @cc, server_name: "ferro.test", timeout: 0.2) }
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0, :<, 0.7
    t.join
    t2 = Thread.new { s = srv.accept; (s.handshake rescue nil); s.abort }
    assert_raises(FerroTLS::Error) { FerroTLS::TLSSocket.connect("127.0.0.1", srv.port, @cc, server_name: "wrong.test", timeout: 3) }
    t2.join
    srv.close
    assert_raises(SystemCallError) { FerroTLS::TLSSocket.connect("127.0.0.1", 1, @cc, server_name: "ferro.test", timeout: 1) }
  end

  def test_https_server_and_client
    http = FerroTLS::HTTPSServer.new("127.0.0.1", 0, @sc) do |req|
      case req.path.split("?").first
      when "/hello" then [200, { "Content-Type" => "text/plain" }, "hello"]
      when "/up" then [200, {}, "got #{req.body.bytesize} bytes"]
      else [404, { "X-Test" => "yes" }, "nope"]
      end
    end
    base = "https://127.0.0.1:#{http.port}"
    r = FerroTLS.https_get(@cc, "#{base}/hello?x=1", server_name: "ferro.test")
    assert_equal [200, "hello", "text/plain"], [r.status, r.body, r.header("Content-Type")]
    r = FerroTLS.https_request(@cc, "POST", "#{base}/up", body: "x" * 50_000, server_name: "ferro.test")
    assert_equal "got 50000 bytes", r.body
    r = FerroTLS.https_get(@cc, "#{base}/missing", server_name: "ferro.test")
    assert_equal [404, "yes"], [r.status, r.header("x-test")]
    c = FerroTLS::TLSSocket.connect("127.0.0.1", http.port, @cc, server_name: "ferro.test", timeout: 5)
    2.times do
      c.write("GET /hello HTTP/1.1\r\nHost: x\r\n\r\n")
      assert_match(/200/, c.gets)
      h = FerroTLS.read_headers(c)
      assert_equal "hello", c.read(h["content-length"].to_i)
    end
    c.close
    http.close
  end
end
