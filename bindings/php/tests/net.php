<?php
// Socket layer (src/Net.php) over loopback TCP; servers run in forked children. Needs FERROTLS_TEST_PKI and FERROTLS_LIB; run with -d ffi.enable=1.
declare(strict_types=1);
require __DIR__ . '/../src/Net.php';

use FerroTLS\{Roots, ClientConfig, ServerConfig, Net, TlsServer, HttpsServer, TimeoutError, Error};

$fail = 0;
function check(bool $ok, string $what): void { global $fail; echo ($ok ? 'ok   ' : 'FAIL ') . $what . "\n"; if (!$ok) { $fail++; } }
$pki = getenv('FERROTLS_TEST_PKI');
$rd = fn(string $f): string => file_get_contents("$pki/$f");

$roots = new Roots();
$roots->addPem($rd('ca.pem'));
$cc = new ClientConfig($roots);
$cc->setAlpn('http/1.1');
$sc = new ServerConfig($rd('cert.pem'), $rd('key.pem'));
$sc->setAlpn('http/1.1');
$sc->enableSessionTickets();

/** Runs $child(TlsServer) in a forked process; returns [pid, port]. */
function server(ServerConfig $sc, callable $child): array
{
    $srv = new TlsServer('127.0.0.1', 0, $sc, 5.0);
    $port = $srv->port();
    $pid = pcntl_fork();
    if ($pid === 0) {
        try { $child($srv); } catch (\Throwable $e) { fwrite(STDERR, 'child: ' . $e->getMessage() . "\n"); }
        exit(0);
    }
    $srv->close();   // the parent does not accept; the child owns the listener
    return [$pid, $port];
}

// echo, two connections (the second resumes), 300 KB, close_notify both ways
[$pid, $port] = server($sc, function (TlsServer $srv) {
    for ($i = 0; $i < 2; $i++) {
        $s = $srv->accept();
        while (($b = $s->read(7000)) !== null) { $s->write($b); }
        $s->shutdownOutput();
        $s->close();
    }
});
$big = '';
for ($i = 0; $i < 300000; $i++) { $big .= chr(($i * 31 + intdiv($i, 251)) & 255); }
for ($round = 0; $round < 2; $round++) {
    $c = Net::connect('127.0.0.1', $port, $cc, 'ferro.test', 5.0);
    check($c->protocol() === 'TLS 1.3' && $c->alpn() === 'http/1.1', "round $round: TLS 1.3, ALPN http/1.1");
    // send in pieces and read the echo as it comes back (the socket buffers are smaller than 300 KB x 2)
    $got = '';
    for ($off = 0; $off < strlen($big); $off += 20000) {
        $c->write(substr($big, $off, 20000));
        $want = min(20000, strlen($big) - $off);
        $got .= $c->readExactly($want);
    }
    $c->shutdownOutput();
    check($got === $big && $c->read() === null, "round $round: 300 KB echoed intact, then close_notify");
    if ($round === 1) { check($c->resumed(), 'second connection resumed'); }
    $c->close();
}
pcntl_waitpid($pid, $st);

// lines
[$pid, $port] = server($sc, function (TlsServer $srv) {
    $s = $srv->accept();
    while (($l = $s->readLine()) !== '') { $s->write('echo:' . $l); }
    $s->close();
});
$c = Net::connect('127.0.0.1', $port, $cc, 'ferro.test', 5.0);
$c->write("one\ntwo\n");
check($c->readLine() === "echo:one\n" && $c->readLine() === "echo:two\n", 'line I/O');
$c->shutdownOutput();
check($c->readLine() === '' && $c->read() === null, 'end of stream after close_notify');
$c->close();
pcntl_waitpid($pid, $st);

// truncation without close_notify
[$pid, $port] = server($sc, function (TlsServer $srv) {
    $s = $srv->accept();
    $s->write('partial');
    $s->abort();
});
$c = Net::connect('127.0.0.1', $port, $cc, 'ferro.test', 5.0);
$first = $c->read(100);
$threw = false;
try { $c->read(100); } catch (Error $e) { $threw = true; }
check($first === 'partial' && $threw, 'connection cut without close_notify: exception, not end of stream');
$c->abort();
pcntl_waitpid($pid, $st);

// timeout, wrong name, refused port
[$pid, $port] = server($sc, function (TlsServer $srv) { $s = $srv->accept(); usleep(800000); $s->abort(); });
$t0 = microtime(true);
$to = false;
try { Net::connect('127.0.0.1', $port, $cc, 'ferro.test', 0.2); } catch (TimeoutError) { $to = true; }
check($to && microtime(true) - $t0 < 0.7, 'silent server: TimeoutError');
pcntl_waitpid($pid, $st);
[$pid, $port] = server($sc, function (TlsServer $srv) { $s = $srv->accept(); try { $s->handshake(); } catch (\Throwable) {} $s->abort(); });
$bad = false;
try { Net::connect('127.0.0.1', $port, $cc, 'wrong.test', 3.0); } catch (Error) { $bad = true; }
check($bad, 'certificate for another name refused');
pcntl_waitpid($pid, $st);
$refused = false;
try { Net::connect('127.0.0.1', 1, $cc, 'ferro.test', 1.0); } catch (\RuntimeException) { $refused = true; }
check($refused, 'closed port: exception');

// HTTPS server and client
$http = new HttpsServer('127.0.0.1', 0, $sc, function (array $r): array {
    return match (explode('?', $r['path'])[0]) {
        '/hello' => [200, ['Content-Type' => 'text/plain'], 'hello'],
        '/up' => [200, [], 'got ' . strlen($r['body']) . ' bytes'],
        default => [404, ['X-Test' => 'yes'], 'nope'],
    };
});
$port = $http->port();
$pid = pcntl_fork();
if ($pid === 0) { $http->serve(4); exit(0); }
$base = "https://127.0.0.1:$port";
$r = Net::httpsGet($cc, "$base/hello?x=1", 'ferro.test', 5.0);
check($r['status'] === 200 && $r['body'] === 'hello' && $r['headers']['content-type'] === 'text/plain', 'https GET');
$r = Net::httpsRequest($cc, 'POST', "$base/up", [], str_repeat('x', 50000), 'ferro.test', 5.0);
check($r['body'] === 'got 50000 bytes', 'https POST 50 KB');
$r = Net::httpsGet($cc, "$base/missing", 'ferro.test', 5.0);
check($r['status'] === 404 && $r['headers']['x-test'] === 'yes', '404 with header');
$c = Net::connect('127.0.0.1', $port, $cc, 'ferro.test', 5.0);
$ok = 0;
for ($i = 0; $i < 2; $i++) {
    $c->write("GET /hello HTTP/1.1\r\nHost: x\r\n\r\n");
    $st = $c->readLine();
    $h = Net::readHeaders($c);
    if (str_contains($st, '200') && $c->readExactly((int) $h['content-length']) === 'hello') { $ok++; }
}
check($ok === 2, 'keep-alive: two requests on one TLS connection');
$c->close();
pcntl_waitpid($pid, $st);

echo $fail === 0 ? "ALL PASS\n" : "$fail FAILED\n";
exit($fail === 0 ? 0 : 1);
