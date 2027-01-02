<?php
// Socket-style layer over the sans-IO FerroTLS\Session: TlsStream over a PHP stream socket, TlsServer, an HTTPS client and a sequential HTTPS server.
// Blocking I/O with stream_select timeouts. A TlsStream is used by one reader/writer at a time (PHP has no threads in the CLI).
// read() returns null only after the peer's close_notify; a connection that ends without it throws FerroTLS\Error (truncation attack).
// Not here: non-blocking/event-loop integration, HTTP/2, redirects, concurrent serving (fork or run several processes).
declare(strict_types=1);

namespace FerroTLS;

require_once __DIR__ . '/FerroTLS.php';

/** A wait for the network exceeded the timeout. */
final class TimeoutError extends \RuntimeException {}

final class TlsStream
{
    private string $rbuf = '';
    private bool $eofFed = false;
    private bool $sentClose = false;
    private bool $closed = false;

    /** @param resource $sock a connected stream socket */
    public function __construct(private $sock, private Session $session, private ?float $timeout = null)
    {
        stream_set_blocking($this->sock, true);
    }

    public function session(): Session { return $this->session; }
    public function setTimeout(?float $seconds): void { $this->timeout = $seconds; }
    public function protocol(): ?string { return $this->session->protocol(); }
    public function resumed(): bool { return $this->session->resumed(); }
    public function alpn(): ?string { $a = $this->session->alpn(); return $a === null || $a === '' ? null : $a; }
    public function serverName(): ?string { return $this->session->serverName(); }

    /** Runs the handshake (read and write do it on demand). */
    public function handshake(): void
    {
        $this->flush();
        while ($this->session->handshaking()) {
            $this->receive();
        }
        $this->flush();
    }

    /** Up to $max bytes (at least one; waits). null after the peer's close_notify. */
    public function read(int $max = 16384): ?string
    {
        $this->handshake();
        while ($this->rbuf === '') {
            if (!$this->fill()) {
                return null;
            }
        }
        $out = substr($this->rbuf, 0, $max);
        $this->rbuf = (string) substr($this->rbuf, strlen($out));
        return $out;
    }

    /** Exactly $n bytes, or fewer if the peer closed cleanly first. */
    public function readExactly(int $n): string
    {
        $out = '';
        while (strlen($out) < $n && ($c = $this->read($n - strlen($out))) !== null) {
            $out .= $c;
        }
        return $out;
    }

    /** Everything until close_notify (at most $limit bytes). */
    public function readAll(int $limit = 67108864): string
    {
        $out = '';
        while (($c = $this->read()) !== null) {
            if (strlen($out) + strlen($c) > $limit) {
                throw new \LengthException('readAll: limit exceeded');
            }
            $out .= $c;
        }
        return $out;
    }

    /** One line including "\n" ('' after close_notify with nothing read). */
    public function readLine(int $limit = 65536): string
    {
        $this->handshake();
        while (($i = strpos($this->rbuf, "\n")) === false && strlen($this->rbuf) < $limit) {
            if (!$this->fill()) {
                break;
            }
        }
        $n = $i === false ? min(strlen($this->rbuf), $limit) : $i + 1;
        $line = substr($this->rbuf, 0, $n);
        $this->rbuf = (string) substr($this->rbuf, $n);
        return $line;
    }

    public function write(string $data): void
    {
        $this->handshake();
        for ($off = 0, $len = strlen($data); $off < $len; $off += 16384) {
            $this->session->write(substr($data, $off, 16384));
            $this->send($this->session->takeOutput());
        }
    }

    /** Sends close_notify and half-closes the TCP connection; reading remains possible until the peer closes. */
    public function shutdownOutput(): void
    {
        if ($this->sentClose) {
            return;
        }
        $this->sentClose = true;
        $this->session->closeNotify();
        $this->send($this->session->takeOutput());
        stream_socket_shutdown($this->sock, STREAM_SHUT_WR);
    }

    /** close_notify (best effort), then close the socket. */
    public function close(): void
    {
        if ($this->closed) {
            return;
        }
        $this->closed = true;
        try {
            if (!$this->sentClose && !$this->session->handshaking()) {
                $this->sentClose = true;
                $this->session->closeNotify();
                $this->send($this->session->takeOutput());
            }
        } catch (\Throwable) {
        }
        fclose($this->sock);
    }

    /** Closes without close_notify (error paths, tests). */
    public function abort(): void
    {
        if (!$this->closed) {
            $this->closed = true;
            fclose($this->sock);
        }
    }

    public function __destruct() { $this->abort(); }

    /** @return bool false at close_notify, true when decrypted bytes were added */
    private function fill(): bool
    {
        while (true) {
            [$data, $st] = $this->session->read();
            $this->send($this->session->takeOutput());
            if ($data !== '') {
                $this->rbuf .= $data;
                return true;
            }
            if ($st === CLEAN_EOF) {
                return false;
            }
            $this->receive();
        }
    }

    private function receive(): void
    {
        if ($this->eofFed) {
            $this->session->advance();
            $this->send($this->session->takeOutput());
            return;
        }
        $r = [$this->sock];
        $w = $e = null;
        $sec = $this->timeout === null ? null : (int) floor($this->timeout);
        $usec = $this->timeout === null ? 0 : (int) (($this->timeout - floor($this->timeout)) * 1e6);
        $n = @stream_select($r, $w, $e, $sec, $usec);
        if ($n === 0) {
            throw new TimeoutError('timed out');
        }
        if ($n === false) {
            throw new \RuntimeException('stream_select failed');
        }
        $chunk = fread($this->sock, 16384 + 64);
        if ($chunk === false || $chunk === '') {
            $this->eofFed = true;
            $this->session->feedEof();
        } else {
            $this->session->feed($chunk);
        }
        $this->session->advance();
        $this->send($this->session->takeOutput());
    }

    private function flush(): void { $this->send($this->session->takeOutput()); }

    private function send(string $bytes): void
    {
        for ($off = 0, $len = strlen($bytes); $off < $len;) {
            $k = @fwrite($this->sock, substr($bytes, $off));
            if ($k === false || $k === 0) {
                throw new \RuntimeException('send failed');
            }
            $off += $k;
        }
    }
}

final class TlsServer
{
    /** @var resource */
    private $server;

    public function __construct(string $host, int $port, private ServerConfig $config, private ?float $timeout = null)
    {
        $s = @stream_socket_server("tcp://$host:$port", $errno, $errstr);
        if ($s === false) {
            throw new \RuntimeException("listen $host:$port: $errstr");
        }
        $this->server = $s;
    }

    public function port(): int { return (int) substr(strrchr((string) stream_socket_get_name($this->server, false), ':'), 1); }

    /** Waits for a connection; the handshake runs on first use. */
    public function accept(): TlsStream
    {
        $c = @stream_socket_accept($this->server, -1);
        if ($c === false) {
            throw new \RuntimeException('accept failed');
        }
        return new TlsStream($c, Session::server($this->config), $this->timeout);
    }

    public function close(): void { fclose($this->server); }
}

final class Net
{
    /** Connects and runs the handshake. $serverName is checked against the certificate and sent as SNI (default: host). */
    public static function connect(string $host, int $port, ClientConfig $cfg, ?string $serverName = null, ?float $timeout = null): TlsStream
    {
        $sock = @stream_socket_client("tcp://$host:$port", $errno, $errstr, $timeout ?? 30.0);
        if ($sock === false) {
            throw new \RuntimeException("connect $host:$port: $errstr");
        }
        $t = new TlsStream($sock, Session::client($cfg, $serverName ?? $host), $timeout);
        try {
            $t->handshake();
        } catch (\Throwable $e) {
            $t->abort();
            throw $e;
        }
        return $t;
    }

    /** One HTTP/1.1 request over TLS ("Connection: close"). Returns ['status' => int, 'headers' => array (lower-case names), 'body' => string]. */
    public static function httpsRequest(ClientConfig $cfg, string $method, string $url, array $headers = [], string $body = '', ?string $serverName = null, ?float $timeout = 30.0): array
    {
        $u = parse_url($url);
        if (($u['scheme'] ?? '') !== 'https' || !isset($u['host'])) {
            throw new \InvalidArgumentException('the URL must start with https://');
        }
        $port = $u['port'] ?? 443;
        $path = ($u['path'] ?? '/') . (isset($u['query']) ? '?' . $u['query'] : '');
        $s = self::connect($u['host'], $port, $cfg, $serverName, $timeout);
        try {
            $req = "$method $path HTTP/1.1\r\nHost: {$u['host']}" . (isset($u['port']) ? ":$port" : '') . "\r\nUser-Agent: ferrotls-php\r\nAccept: */*\r\nConnection: close\r\n";
            foreach ($headers as $k => $v) {
                $req .= "$k: $v\r\n";
            }
            if ($body !== '' || in_array($method, ['POST', 'PUT'], true)) {
                $req .= 'Content-Length: ' . strlen($body) . "\r\n";
            }
            $s->write($req . "\r\n" . $body);
            $status = $s->readLine();
            if (!str_starts_with($status, 'HTTP/')) {
                throw new \RuntimeException('not an HTTP response');
            }
            $h = self::readHeaders($s);
            return ['status' => (int) (explode(' ', $status, 3)[1] ?? 0), 'headers' => $h, 'body' => self::readBody($s, $h, true)];
        } finally {
            $s->close();
        }
    }

    public static function httpsGet(ClientConfig $cfg, string $url, ?string $serverName = null, ?float $timeout = 30.0): array
    {
        return self::httpsRequest($cfg, 'GET', $url, [], '', $serverName, $timeout);
    }

    public static function readHeaders(TlsStream $s): array
    {
        $h = [];
        for ($i = 0; $i < 200; $i++) {
            $l = $s->readLine();
            if ($l === '') {
                throw new \RuntimeException('connection ended inside the headers');
            }
            $l = trim($l);
            if ($l === '') {
                return $h;
            }
            $p = strpos($l, ':');
            if ($p === false) {
                throw new \RuntimeException('bad header line');
            }
            $h[strtolower(substr($l, 0, $p))] ??= trim(substr($l, $p + 1));
        }
        throw new \RuntimeException('too many headers');
    }

    public static function readBody(TlsStream $s, array $h, bool $untilClose, int $max = 67108864): string
    {
        if (str_contains(strtolower($h['transfer-encoding'] ?? ''), 'chunked')) {
            $out = '';
            while (true) {
                $n = (int) hexdec(trim(explode(';', $s->readLine(1024))[0]));
                if ($n === 0) {
                    break;
                }
                if (strlen($out) + $n > $max) {
                    throw new \LengthException('body too large');
                }
                $c = $s->readExactly($n);
                if (strlen($c) !== $n) {
                    throw new \RuntimeException('body shorter than announced');
                }
                $out .= $c;
                $s->readLine(16);
            }
            while (trim($s->readLine()) !== '') {
            }
            return $out;
        }
        if (isset($h['content-length'])) {
            $n = (int) $h['content-length'];
            if ($n > $max) {
                throw new \LengthException('body too large');
            }
            $c = $s->readExactly($n);
            if (strlen($c) !== $n) {
                throw new \RuntimeException('body shorter than announced');
            }
            return $c;
        }
        return $untilClose ? $s->readAll($max) : '';
    }
}

/** A sequential HTTPS/1.1 server: serve() handles one connection at a time (keep-alive until the client closes or asks "Connection: close"). */
final class HttpsServer
{
    private TlsServer $server;

    /** @param callable(array): array $handler gets ['method','path','headers','body'] and returns [status, headers array, body string] */
    public function __construct(string $host, int $port, ServerConfig $cfg, private $handler)
    {
        $this->server = new TlsServer($host, $port, $cfg, 30.0);
    }

    public function port(): int { return $this->server->port(); }

    /** Serves $connections connections (default: until the process ends), one after the other. */
    public function serve(int $connections = PHP_INT_MAX): void
    {
        for ($n = 0; $n < $connections; $n++) {
            $c = $this->server->accept();
            try {
                $this->connection($c);
            } catch (\Throwable) {
            } finally {
                $c->close();
            }
        }
    }

    private function connection(TlsStream $c): void
    {
        while (true) {
            $line = $c->readLine();
            if ($line === '') {
                return;
            }
            $p = explode(' ', trim($line));
            if (count($p) < 3) {
                return;
            }
            $h = Net::readHeaders($c);
            $body = Net::readBody($c, $h, false, 16777216);
            try {
                [$status, $rh, $rb] = ($this->handler)(['method' => $p[0], 'path' => $p[1], 'headers' => $h, 'body' => $body]);
            } catch (\Throwable) {
                [$status, $rh, $rb] = [500, [], 'internal error'];
            }
            $close = strtolower($h['connection'] ?? '') === 'close';
            $out = "HTTP/1.1 $status " . ($status === 200 ? 'OK' : 'Status') . "\r\n";
            foreach ($rh as $k => $v) {
                $out .= "$k: $v\r\n";
            }
            $c->write($out . 'Content-Length: ' . strlen($rb) . "\r\nConnection: " . ($close ? 'close' : 'keep-alive') . "\r\n\r\n" . $rb);
            if ($close) {
                $c->shutdownOutput();
                return;
            }
        }
    }
}
