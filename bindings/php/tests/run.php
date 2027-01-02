<?php
// Plain PHP test runner (no framework). Needs FERROTLS_TEST_PKI and FERROTLS_LIB; run with -d ffi.enable=1.
declare(strict_types=1);
require __DIR__ . '/../src/FerroTLS.php';

use FerroTLS\{Roots, ClientConfig, ServerConfig, Session, Identity, Error};

$pki = getenv('FERROTLS_TEST_PKI') ?: die("FERROTLS_TEST_PKI not set\n");
$rd = fn(string $n) => file_get_contents("$pki/$n");
$fail = 0;
function check(bool $ok, string $what): void { global $fail; echo ($ok ? 'ok   ' : 'FAIL ') . $what . "\n"; if (!$ok) { $fail++; } }

function pump(Session $a, Session $b): void
{
    for ($i = 0; $i < 16; $i++) {
        $moved = false;
        foreach ([[$a, $b], [$b, $a]] as [$src, $dst]) {
            $o = $src->takeOutput();
            if ($o !== '') { $dst->feed($o); $dst->advance(); $moved = true; }
        }
        if (!$moved) { break; }
    }
}

$pair = function (string $name) use ($rd): array {
    $roots = new Roots();
    $roots->addPem($rd('ca.pem'));
    $cc = new ClientConfig($roots);
    $cc->setAlpn('h2', 'http/1.1');
    $sc = new ServerConfig($rd('cert.pem'), $rd('key.pem'));
    $sc->setAlpn('http/1.1');
    $c = Session::client($cc, $name);
    $s = Session::server($sc);
    $c->advance();
    return [$c, $s];
};

check(FerroTLS\Lib::ffi()->ferrotls_abi_version() === 1, 'abi version');
[$c, $s] = $pair('ferro.test');
pump($c, $s);
check(!$c->handshaking() && !$s->handshaking(), 'handshake completes');
check($c->protocol() === 'TLS 1.3', 'TLS 1.3');
check($c->alpn() === 'http/1.1', 'ALPN http/1.1');
$c->write('hello from php');
pump($c, $s);
[$d, $st] = $s->read();
check($d === 'hello from php' && $st === FerroTLS\OK, 'data client->server');
$c->closeNotify();
pump($c, $s);
check($s->read()[1] === FerroTLS\CLEAN_EOF, 'clean EOF after close_notify');

[$c2, $s2] = $pair('other.example');
try { pump($c2, $s2); check(false, 'wrong server name is refused'); }
catch (Error $e) { check($e->status < 0, 'wrong server name is refused'); }

try { new ServerConfig('not pem', 'not pem'); check(false, 'bad PEM rejected'); }
catch (Error $e) { check($e->getMessage() !== '', 'bad PEM rejected with text'); }

// ---- client certificate resolver, add_identity, session cache
$mtls = function (?callable $resolver, bool $addId = false) use ($rd): array {
    $roots = new Roots();
    $roots->addPem($rd('ca.pem'));
    $cc = new ClientConfig($roots);
    if ($resolver !== null) { $cc->setCertResolver($resolver); }
    if ($addId) { $cc->addIdentity($rd('cert.pem'), $rd('key.pem')); }
    $sc = new ServerConfig($rd('cert.pem'), $rd('key.pem'));
    $sc->setClientAuth($roots, false);
    $c = Session::client($cc, 'ferro.test');
    $s = Session::server($sc);
    $c->advance();
    try { pump($c, $s); $ok = !$s->handshaking(); } catch (Error $e) { $ok = false; }
    return [$cc, $s, $ok, $c, $sc];
};
$ident = new Identity($rd('cert.pem'), $rd('key.pem'));
$seen = [];
[$cc, $s, $ok] = $mtls(function (array $sigs, array $auths) use ($ident, &$seen) { $seen[] = [count($sigs), count($auths)]; return $ident; });
check($ok && count($seen) === 1 && $seen[0][0] > 0 && $s->peerCertificateCount() >= 1 && $cc->resolverError === null, 'resolver returns an identity: server sees the client certificate');
[, , $ok] = $mtls(fn($a, $b) => null);
check(!$ok, 'resolver returning null: a required client certificate is not sent, handshake fails');
[$cc, , $ok] = $mtls(function ($a, $b) { throw new RuntimeException('resolver bug'); });
check(!$ok && $cc->resolverError instanceof RuntimeException, 'resolver exception: no certificate sent, error kept');
[, , $ok] = $mtls(null, true);
check($ok, 'addIdentity is presented to a server that requires one');
try { new Identity($rd('cert.pem'), 'not a key'); check(false, 'bad identity refused'); } catch (Error $e) { check($e->status < 0, 'bad identity refused'); }
{
    $roots = new Roots(); $roots->addPem($rd('ca.pem'));
    $cc = new ClientConfig($roots);
    $sc = new ServerConfig($rd('cert.pem'), $rd('key.pem'));
    $sc->enableSessionCache(16, true, 600);
    $res = [];
    foreach ([false, true] as $want) {
        $c = Session::client($cc, 'ferro.test'); $s = Session::server($sc);
        $c->advance(); pump($c, $s); $c->write('x'); pump($c, $s); $s->write('y'); pump($s, $c); $c->read();
        $res[] = $c->resumed() === $want;
    }
    check($res === [true, true], 'session cache resumes the second connection');
    try { (new ServerConfig($rd('cert.pem'), $rd('key.pem')))->enableSessionCache(0); check(false, 'capacity 0 refused'); } catch (Error $e) { check(true, 'capacity 0 refused'); }
}
{
    // post-handshake client authentication over TCP
    $roots = new Roots(); $roots->addPem($rd('ca.pem'));
    $sc = new ServerConfig($rd('cert.pem'), $rd('key.pem'));
    $sc->setClientAuthPostHandshake($roots);
    $cc = new ClientConfig($roots);
    $cc->addIdentity($rd('cert.pem'), $rd('key.pem'));
    $c = Session::client($cc, 'ferro.test'); $s = Session::server($sc);
    $c->advance(); pump($c, $s);
    check($s->postAuthState() === 'none' && $c->postAuthState() === null && $s->peerCertificateCount() === 0, 'post-auth: nothing asked in the handshake');
    try { $c->requestClientAuth(); check(false, 'a client cannot ask'); } catch (Error $e) { check($e->status === -1, 'a client cannot ask'); }
    $s->requestClientAuth();
    check($s->postAuthState() === 'requested', 'post-auth: requested');
    pump($c, $s);
    check($s->postAuthState() === 'authenticated' && $s->peerCertificateCount() >= 1, 'post-auth: client authenticated after the handshake');
    $c2 = Session::client(new ClientConfig($roots), 'ferro.test'); $s2 = Session::server($sc);
    $c2->advance(); pump($c2, $s2);
    try { $s2->requestClientAuth(); check(false, 'no extension offered'); } catch (Error $e) { check($e->status === -6, 'no extension offered: PEER_INCOMPATIBLE'); }
}
{
    // single-use tickets and HelloRetryRequest cookies
    try { (new ServerConfig($rd('cert.pem'), $rd('key.pem')))->enableTicketReplayProtection(0); check(false, 'replay capacity 0 refused'); } catch (Error $e) { check(true, 'replay capacity 0 refused'); }
    $roots = new Roots(); $roots->addPem($rd('ca.pem'));
    $sc = new ServerConfig($rd('cert.pem'), $rd('key.pem'));
    $sc->enableSessionTickets(); $sc->enableTicketReplayProtection(64);
    $cc = new ClientConfig($roots);
    $res = [];
    foreach ([false, true] as $want) {
        $c = Session::client($cc, 'ferro.test'); $s = Session::server($sc);
        $c->advance(); pump($c, $s); pump($s, $c);
        $res[] = $c->resumed() === $want;
    }
    check($res === [true, true], 'replay protection on: the first ticket still resumes once');
    foreach ([['short', 60], [str_repeat('k', 32), 0]] as [$secret, $life]) {
        try { (new ServerConfig($rd('cert.pem'), $rd('key.pem')))->enableRetryCookies($secret, $life); check(false, 'bad cookie settings refused'); } catch (Error $e) { check(true, 'bad cookie settings refused'); }
    }
    $ck = new ServerConfig($rd('cert.pem'), $rd('key.pem'));
    $ck->enableRetryCookies(str_repeat('k', 32), 60, true);
    $c = Session::client(new ClientConfig($roots), 'ferro.test');
    $c->advance();
    $hrr = $ck->statelessHelloRetry($c->takeOutput());
    check($hrr !== null, 'stateless front-end answers with a HelloRetryRequest');
    $c->feed($hrr); $c->advance();
    $s = Session::server($ck);
    $s->feed($c->takeOutput()); $s->advance();
    pump($c, $s);
    check(!$c->handshaking() && !$s->handshaking(), 'handshake completes on a NEW session after the stateless retry');
    $plain = new ServerConfig($rd('cert.pem'), $rd('key.pem'));
    $c3 = Session::client(new ClientConfig($roots), 'ferro.test'); $c3->advance();
    check($plain->statelessHelloRetry($c3->takeOutput()) === null, 'no cookies configured: the front-end never retries');
}
exit($fail === 0 ? 0 : 1);
