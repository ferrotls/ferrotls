# frozen_string_literal: true

# Socket-style layer over the sans-IO FerroTLS::Session: TLSSocket (IO-like), TLSServer, an HTTPS client and a small HTTPS server.
# Blocking I/O with timeouts through IO.select. One reader and one writer thread per socket are safe (the session is behind a Mutex;
# the network read happens outside it). #read / #readpartial treat the peer's close_notify as end of file; a connection that ends without
# it raises FerroTLS::Error (truncation attack). Not here: non-blocking/fiber-scheduler integration, HTTP/2, redirects, pools.
require "socket"
require "uri"
require "timeout"

module FerroTLS
  # A wait for the network exceeded the timeout.
  class TimeoutError < StandardError; end

  class TLSSocket
    attr_reader :io, :session

    # Wraps an already connected IO. +session+ is a FerroTLS::Session (client or server). +timeout+ in seconds (nil = no limit).
    def initialize(io, session, timeout: nil)
      @io = io
      @session = session
      @timeout = timeout
      @lock = Mutex.new
      @rbuf = "".b
      @eof_fed = false
      @sent_close = false
      @closed = false
      begin
        @io.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
      rescue StandardError
        nil
      end
    end

    # Connects to host:port, runs the handshake and returns the socket. +server_name+ is checked against the certificate and sent as SNI (default host).
    def self.connect(host, port, config, server_name: nil, timeout: nil)
      io = Socket.tcp(host, port, connect_timeout: timeout)
      s = new(io, Session.client(config, server_name || host), timeout: timeout)
      begin
        s.handshake
      rescue Exception
        s.abort
        raise
      end
      s
    end

    attr_accessor :timeout
    def to_io = @io
    def protocol = @lock.synchronize { @session.protocol }
    def resumed? = @lock.synchronize { @session.resumed? }
    def alpn = @lock.synchronize { a = @session.alpn; a.nil? || a.empty? ? nil : a.dup.force_encoding("US-ASCII") }
    def server_name = @lock.synchronize { @session.server_name }
    def peer_certificate_count = @lock.synchronize { @session.peer_certificate_count }
    def sync = true
    def sync=(_v); end

    def handshake
      flush_output
      loop do
        break unless @lock.synchronize { @session.handshaking? }
        receive
      end
      flush_output
      self
    end

    # IO#read semantics: read(n) returns up to n bytes (nil at end of file), read() returns everything until close_notify.
    def read(length = nil, outbuf = nil)
      handshake
      if length.nil?
        out = "".b
        while (chunk = readpartial_or_nil(16_384))
          out << chunk
        end
        return outbuf ? outbuf.replace(out) : out
      end
      return (outbuf ? outbuf.replace("") : "".b) if length.zero?
      out = "".b
      while out.bytesize < length
        chunk = readpartial_or_nil(length - out.bytesize)
        break if chunk.nil?
        out << chunk
      end
      return nil if out.empty?
      outbuf ? outbuf.replace(out) : out
    end

    # Returns what is available (at least 1 byte, up to maxlen); raises EOFError after close_notify.
    def readpartial(maxlen, outbuf = nil)
      handshake
      chunk = readpartial_or_nil(maxlen)
      raise EOFError, "end of file reached" if chunk.nil?
      outbuf ? outbuf.replace(chunk) : chunk
    end

    def gets(sep = "\n", limit = nil)
      handshake
      loop do
        i = @rbuf.index(sep.b) if sep
        if i
          cut = i + sep.bytesize
          cut = [cut, limit].min if limit
          return take_rbuf(cut)
        end
        return take_rbuf(limit) if limit && @rbuf.bytesize >= limit
        more = fill
        if more.nil?
          return @rbuf.empty? ? nil : take_rbuf(@rbuf.bytesize)
        end
      end
    end

    def each_line(sep = "\n")
      return enum_for(:each_line, sep) unless block_given?
      while (l = gets(sep))
        yield l
      end
    end

    def write(*parts)
      data = parts.map(&:to_s).join.b
      handshake
      @lock.synchronize do
        off = 0
        while off < data.bytesize
          @session.write(data.byteslice(off, 16_384))
          off += 16_384
          send_all(@session.take_output)
        end
      end
      data.bytesize
    end
    def <<(s) = (write(s); self)
    def print(*a) = (write(*a); nil)
    def puts(*a)
      a = [""] if a.empty?
      a.flatten.each { |x| s = x.to_s; write(s.end_with?("\n") ? s : s + "\n") }
      nil
    end
    def flush = (flush_output; self)

    # Sends close_notify and half-closes the TCP connection; reading remains possible until the peer closes.
    def close_write
      @lock.synchronize do
        return if @sent_close
        @sent_close = true
        @session.close_notify
        send_all(@session.take_output)
        @io.close_write
      end
    end

    # close_notify (best effort), then close the socket and free the session.
    def close
      @lock.synchronize do
        return if @closed
        @closed = true
        begin
          unless @sent_close || @session.handshaking?
            @sent_close = true
            @session.close_notify
            send_all(@session.take_output)
          end
        rescue StandardError
          nil
        end
        @io.close unless @io.closed?
        @session.close
      end
    end
    def closed? = @closed

    # Close without close_notify (error paths).
    def abort
      @lock.synchronize do
        return if @closed
        @closed = true
        @io.close unless @io.closed?
        @session.close
      end
    end

    private

    def take_rbuf(n) = @rbuf.slice!(0, n)

    def readpartial_or_nil(maxlen)
      loop do
        return take_rbuf(maxlen) unless @rbuf.empty?
        return nil if fill.nil?
      end
    end

    # Pulls decrypted bytes into @rbuf, reading the network when needed. Returns nil at close_notify, true otherwise.
    def fill
      loop do
        data, st = @lock.synchronize do
          r = @session.read
          send_all(@session.take_output)
          r
        end
        unless data.empty?
          @rbuf << data
          return true
        end
        return nil if st == CLEAN_EOF
        receive
      end
    end

    def wait(mode)
      r = mode == :r ? IO.select([@io], nil, nil, @timeout) : IO.select(nil, [@io], nil, @timeout)
      raise TimeoutError, "timed out" if r.nil?
    end

    def receive
      if @eof_fed
        @lock.synchronize { @session.advance; send_all(@session.take_output) }
        return
      end
      wait(:r)
      chunk = begin
        @io.read_nonblock(16_384 + 64)
      rescue IO::WaitReadable
        return
      rescue EOFError, Errno::ECONNRESET
        nil
      end
      @lock.synchronize do
        if chunk.nil?
          @eof_fed = true
          @session.feed_eof
        else
          @session.feed(chunk)
        end
        @session.advance
        send_all(@session.take_output)
      end
    end

    def flush_output = @lock.synchronize { send_all(@session.take_output) }

    def send_all(bytes)
      off = 0
      while off < bytes.bytesize
        begin
          off += @io.write_nonblock(bytes.byteslice(off, bytes.bytesize - off))
        rescue IO::WaitWritable
          wait(:w)
        end
      end
    end
  end

  # A listening socket whose #accept returns TLSSockets; the handshake runs on first use (a slow client stalls only its own thread).
  class TLSServer
    def initialize(host, port, config, timeout: nil)
      @config = config
      @timeout = timeout
      @server = TCPServer.new(host, port)
    end
    def port = @server.addr[1]
    def accept = TLSSocket.new(@server.accept, Session.server(@config), timeout: @timeout)
    def close = @server.close
    def closed? = @server.closed?
    def to_io = @server
  end

  HTTPResponse = Struct.new(:status, :headers, :body) do
    def header(name) = headers[name.to_s.downcase]
  end
  HTTPRequest = Struct.new(:method, :path, :headers, :body)

  def self.read_headers(sock)
    h = {}
    200.times do
      l = sock.gets("\n", 65_536) or raise IOError, "connection ended inside the headers"
      l = l.strip
      return h if l.empty?
      k, v = l.split(":", 2)
      raise IOError, "bad header line" unless v
      h[k.downcase] ||= v.strip
    end
    raise IOError, "too many headers"
  end

  def self.read_body(sock, headers, until_close:, max: 64 << 20)
    if headers["transfer-encoding"].to_s.downcase.include?("chunked")
      out = "".b
      loop do
        n = sock.gets("\n", 1024).to_s.strip.split(";").first.to_s.to_i(16)
        break if n.zero?
        raise IOError, "body too large" if out.bytesize + n > max
        chunk = sock.read(n) or raise IOError, "body shorter than announced"
        out << chunk
        sock.gets("\n", 16)
      end
      loop { l = sock.gets("\n", 65_536); break if l.nil? || l.strip.empty? }
      out
    elsif (cl = headers["content-length"])
      n = Integer(cl)
      raise IOError, "body too large" if n > max
      n.zero? ? "".b : (sock.read(n) or raise IOError, "body shorter than announced")
    elsif until_close
      sock.read
    else
      "".b
    end
  end

  # One HTTP/1.1 request over TLS ("Connection: close"). url = https://host[:port]/path
  def self.https_request(config, method, url, headers: {}, body: nil, server_name: nil, timeout: 30)
    u = URI.parse(url)
    raise ArgumentError, "the URL must start with https://" unless u.scheme == "https"
    path = (u.path.empty? ? "/" : u.path) + (u.query ? "?#{u.query}" : "")
    sock = TLSSocket.connect(u.host, u.port || 443, config, server_name: server_name, timeout: timeout)
    begin
      body = body.to_s.b
      req = +"#{method} #{path} HTTP/1.1\r\nHost: #{u.host}#{u.port == 443 ? "" : ":#{u.port}"}\r\nUser-Agent: ferrotls-ruby\r\nAccept: */*\r\nConnection: close\r\n"
      headers.each { |k, v| req << "#{k}: #{v}\r\n" }
      req << "Content-Length: #{body.bytesize}\r\n" if !body.empty? || %w[POST PUT].include?(method)
      req << "\r\n"
      sock.write(req, body)
      status = sock.gets("\n", 65_536) or raise IOError, "no response"
      raise IOError, "not an HTTP response" unless status.start_with?("HTTP/")
      h = read_headers(sock)
      HTTPResponse.new(status.split(" ", 3)[1].to_i, h, read_body(sock, h, until_close: true))
    ensure
      sock.close
    end
  end

  def self.https_get(config, url, **opts) = https_request(config, "GET", url, **opts)

  # A small HTTPS/1.1 server: a thread per connection, keep-alive until the client closes or asks "Connection: close".
  #   srv = FerroTLS::HTTPSServer.new("127.0.0.1", 0, server_config) { |req| [200, { "Content-Type" => "text/plain" }, "hi"] }
  class HTTPSServer
    def initialize(host, port, config, &handler)
      @server = TLSServer.new(host, port, config, timeout: 30)
      @handler = handler
      @threads = []
      @acceptor = Thread.new do
        loop do
          s = begin
            @server.accept
          rescue IOError, SystemCallError
            break
          end
          @threads << Thread.new(s) { |c| serve(c) }
        end
      end
    end

    def port = @server.port

    def close
      @server.close
      @acceptor.join(2)
      @threads.each { |t| t.join(2) }
    end

    private

    def serve(sock)
      loop do
        line = sock.gets("\n", 65_536) or break
        meth, path, = line.strip.split(" ")
        break unless path
        h = FerroTLS.read_headers(sock)
        body = FerroTLS.read_body(sock, h, until_close: false, max: 16 << 20)
        begin
          status, rh, rb = @handler.call(HTTPRequest.new(meth, path, h, body))
        rescue StandardError
          status, rh, rb = 500, {}, "internal error"
        end
        rb = rb.to_s.b
        close = h["connection"].to_s.casecmp?("close")
        out = +"HTTP/1.1 #{status} #{status == 200 ? "OK" : "Status"}\r\n"
        (rh || {}).each { |k, v| out << "#{k}: #{v}\r\n" }
        out << "Content-Length: #{rb.bytesize}\r\nConnection: #{close ? "close" : "keep-alive"}\r\n\r\n"
        sock.write(out, rb)
        if close
          sock.close_write
          break
        end
      end
    rescue StandardError
      nil
    ensure
      sock.close
    end
  end
end
