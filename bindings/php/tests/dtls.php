<?php
// DTLS part of the PHP binding tests. Needs FERROTLS_TEST_PKI and FERROTLS_LIB; run with -d ffi.enable=1.
declare(strict_types=1);
require __DIR__ . '/../src/FerroTLS.php';

use FerroTLS\{Roots, ClientConfig, ServerConfig, DtlsSession, DtlsListener, DtlsOptions, Error};

$pki = getenv('FERROTLS_TEST_PKI') ?: die("FERROTLS_TEST_PKI not set\n");
$rd = fn(string $n) => file_get_contents("$pki/$n");
$fail = 0;
function check(bool $ok, string $what): void { global $fail; echo ($ok ? 'ok   ' : 'FAIL ') . $what . "\n"; if (!$ok) { $fail++; } }
function throws(callable $f, ?int $status = null): bool { try { $f(); } catch (Error $e) { return $status === null || $e->status === $status; } return false; }

$clientCfg = function () use ($rd): ClientConfig { $r = new Roots(); $r->addPem($rd('ca.pem')); return new ClientConfig($r); };

/** Moves datagrams between a client session and a listener/session, with a manual clock. */
final class Net
{
    public DtlsSession $client;
    public ?DtlsSession $server = null;
    private DtlsListener $listener;
    private int $now = 1000;
    public function __construct(int $version, ?DtlsOptions $copts, ?DtlsOptions $sopts, ClientConfig $ccfg, ServerConfig $scfg, ?string $early = null)
    {
        $this->listener = new DtlsListener($scfg, $sopts, $this->now);
        $this->client = $early !== null ? DtlsSession::clientEarly($ccfg, 'ferro.test', $early, $copts, $this->now) : DtlsSession::client($ccfg, 'ferro.test', $version, $copts, $this->now);
        $this->pump();
    }
    public function pump(): void
    {
        for ($i = 0; $i < 60; $i++) {
            $moved = false;
            foreach ($this->client->transmitAll() as $d) {
                $moved = true;
                if ($this->server === null) {
                    [$kind, $v] = $this->listener->accept('peer-1', $d, $this->now);
                    if ($kind === 'reply') { $this->client->handleDatagram($v, $this->now); }
                    elseif ($kind === 'session') { $this->server = $v; }
                } else {
                    $this->server->handleDatagram($d, $this->now);
                }
            }
            if ($this->server !== null) {
                foreach ($this->server->transmitAll() as $d) { $moved = true; $this->client->handleDatagram($d, $this->now); }
            }
            if (!$moved) { return; }
        }
        throw new \RuntimeException('did not settle');
    }
}
$net = fn(int $v, ?DtlsOptions $co = null, ?DtlsOptions $so = null, ?ClientConfig $cc = null, ?ServerConfig $sc = null) =>
    new Net($v, $co, $so, $cc ?? $clientCfg(), $sc ?? new ServerConfig($rd('cert.pem'), $rd('key.pem')));

foreach ([[13, 'DTLS 1.3'], [12, 'DTLS 1.2']] as [$v, $text]) {
    $n = $net($v);
    check(!$n->client->handshaking() && !$n->server->handshaking(), "v$v handshake done");
    check($n->client->protocol() === $text && $n->server->protocol() === $text, "v$v protocol $text");
    check(strlen($n->client->peerCertificates()[0]) > 100, "v$v peer certificate");
    $n->client->write('ping'); $n->pump();
    check($n->server->read() === ['ping', FerroTLS\OK], "v$v datagram to the server");
    $n->server->write('pong'); $n->pump();
    check($n->client->read() === ['pong', FerroTLS\OK], "v$v datagram to the client");
    check($n->client->read() === ['', FerroTLS\WANT_INPUT], "v$v nothing waiting");
    check($n->client->exportKeyingMaterial('EXPERIMENTAL-php', 32) === $n->server->exportKeyingMaterial('EXPERIMENTAL-php', 32), "v$v exporter agrees");
    $n->client->closeNotify(); $n->pump();
    check($n->server->read() === ['', FerroTLS\CLEAN_EOF], "v$v close_notify");
}

$n = $net(13);
$n->client->keyUpdate(true); $n->pump(); $n->client->write('after'); $n->pump();
check($n->server->read()[0] === 'after', 'KeyUpdate then data');
check(throws(fn() => $net(12)->client->keyUpdate(), -6), 'KeyUpdate refused on DTLS 1.2');

$psk = implode('', array_map('chr', range(0, 31)));
foreach (['dhe', 'ke_only'] as $mode) {
    $sc = ServerConfig::pskOnly(); $sc->addExternalPsk('dev-1', $psk, false, $mode);
    $cc = ClientConfig::pskOnly(); $cc->setExternalPsk('dev-1', $psk, false, $mode);
    $n = new Net(13, null, null, $cc, $sc);
    check($n->client->usedExternalPsk() && $n->client->pskKe() === ($mode === 'ke_only') && $n->server->pskKe() === ($mode === 'ke_only') && $n->server->pskIdentity() === 'dev-1' && $n->client->pskIdentity() === null, "external PSK ($mode) between certificate-less endpoints");
    $n->client->write('hi'); $n->pump();
    check($n->server->read()[0] === 'hi', "data over the PSK session ($mode)");
}
check(throws(fn() => $clientCfg()->setExternalPsk('id', 'short'), null), 'a short PSK secret is refused');
$badMode = false;
try { $clientCfg()->setExternalPsk('id', $psk, false, 'bogus'); } catch (\InvalidArgumentException $e) { $badMode = true; }
check($badMode, 'an unknown PSK mode name is refused');

$pha = function (int $v, bool $identity) use ($rd): Net {
    $r = new Roots(); $r->addPem($rd('ca.pem'));
    $cc = new ClientConfig($r);
    if ($identity) { $cc->addIdentity($rd('cert.pem'), $rd('key.pem')); }
    $sc = new ServerConfig($rd('cert.pem'), $rd('key.pem'));
    $sc->setClientAuthPostHandshake($r);
    return new Net($v, null, null, $cc, $sc);
};
$n = $pha(13, true);
check($n->server->postAuthState() === 'none' && $n->client->postAuthState() === null && $n->server->peerCertificates() === [], 'post-handshake auth: nothing asked in the handshake');
$n->server->requestClientAuth();
check($n->server->postAuthState() === 'requested', 'post-handshake auth: requested');
$n->pump();
check($n->server->postAuthState() === 'authenticated' && count($n->server->peerCertificates()) === 1, 'post-handshake auth: client proved its certificate');
check(throws(fn() => $pha(13, false)->server->requestClientAuth(), -6), 'post-handshake auth: refused when the client did not offer it');

$o = new DtlsOptions([7, 1], true);
$n = $net(13, $o, $o);
check($n->client->srtpProfile() === 7 && $n->server->srtpProfile() === 7, 'SRTP profile agreed');
$a = $n->client->srtpKeys(); $b = $n->server->srtpKeys();
check(strlen($a->clientWriteKey) === 16 && strlen($a->clientWriteSalt) === 12, 'SRTP key and salt lengths');
check([$a->clientWriteKey, $a->serverWriteKey, $a->clientWriteSalt, $a->serverWriteSalt] === [$b->clientWriteKey, $b->serverWriteKey, $b->clientWriteSalt, $b->serverWriteSalt], 'SRTP keys equal on both sides');
check(strpos(print_r($a, true), bin2hex($a->clientWriteKey)) === false, 'SRTP keys are not dumped');
check($net(12)->client->srtpKeys() === null, 'no SRTP keys without a profile');

$c = DtlsSession::client($clientCfg(), 'ferro.test', 13, null, 5000);
check(count($c->transmitAll()) === 1 && $c->pollTransmit() === null, 'one first flight');
$dl = $c->pollTimeout(5000);
check($dl >= 5001 && $dl <= 6000, 'timer deadline');
$status = null;
try { $now = 5000; for ($i = 0; $i < 30; $i++) { $now = $c->pollTimeout($now); $c->handleTimeout($now); $c->transmitAll(); } } catch (Error $e) { $status = $e->status; }
check($status === FerroTLS\ERR_TIMEOUT, 'retransmission ends in a timeout');

check(throws(fn() => DtlsSession::client($clientCfg(), 'ferro.test', 11), -1), 'bad version refused');
$l = new DtlsListener(new ServerConfig($rd('cert.pem'), $rd('key.pem')));
check($l->accept('x', str_repeat("\0", 80)) === ['drop', null], 'garbage is dropped');
check(throws(fn() => $net(13)->client->write(str_repeat('x', 4000)), -14), 'oversized datagram refused');

$pem = $rd('cert.pem');
preg_match('/-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----/s', $pem, $m);
$der = base64_decode(preg_replace('/\s+/', '', $m[1]));
$fp = 'sha-256 ' . implode(':', str_split(strtoupper(hash('sha256', $der)), 2));
$n = $net(13, new DtlsOptions([], false, $fp), null, ClientConfig::forPinnedPeers());
check(!$n->client->handshaking(), 'pinned fingerprint without trust roots');
$bad = 'sha-256 ' . implode(':', array_fill(0, 32, '00'));
check(throws(fn() => $net(13, new DtlsOptions([], false, $bad), null, ClientConfig::forPinnedPeers())), 'wrong pin refused');

$cc = $clientCfg(); $sc = new ServerConfig($rd('cert.pem'), $rd('key.pem')); $sc->enableSessionTickets();
$first = $net(13, null, null, $cc, $sc); $second = $net(13, null, null, $cc, $sc); $old = $net(12, null, null, $cc, $sc);
check([$first->client->resumed(), $first->server->resumed()] === [false, false], 'first connection is a full handshake');
check([$second->client->resumed(), $second->server->resumed()] === [true, true], 'DTLS 1.3 resumes from the ticket');
check([$old->client->resumed(), $old->server->resumed()] === [false, false], 'DTLS 1.2 never resumes');

$sc2 = new ServerConfig($rd('cert.pem'), $rd('key.pem')); $sc2->enableSessionTickets(); $sc2->enableEarlyData(4096);
$f1 = new Net(13, null, null, $cc, $sc2, 'GET /once');
check(!$f1->client->earlyDataOffered() && $f1->server->readEarly() === null, '0-RTT: nothing goes early without a ticket');
$f1->server->write('hi'); $f1->pump();
$f2 = new Net(13, null, null, $cc, $sc2, 'GET /once');
check($f2->client->earlyDataOffered() && $f2->client->resumed(), '0-RTT: second connection offers early data');
check($f2->client->earlyDataAccepted() === true && $f2->server->earlyDataAccepted() === true, '0-RTT accepted on both sides');
check($f2->server->readEarly() === 'GET /once' && $f2->server->readEarly() === null, '0-RTT data read once');
$o2 = $net(12, null, null, $cc, $sc2);
check(!$o2->client->earlyDataOffered() && $o2->client->earlyDataAccepted() === null && $o2->server->readEarly() === null, 'DTLS 1.2 has no early data');

$padLen = function (int $v, bool $cid, int $block, int $n) use ($net): int {
    $o = new DtlsOptions([], false, null, $cid ? 4 : null, $block);
    $p = $net($v, $o, $o);
    $p->client->write(str_repeat('x', $n));
    $d = $p->client->pollTransmit();
    $p->server->handleDatagram($d);
    check($p->server->read() === [str_repeat('x', $n), FerroTLS\OK], 'padded data arrives unchanged');
    return strlen($d);
};
foreach ([[13, false], [13, true], [12, true]] as [$v, $cid]) {
    $a = $padLen($v, $cid, 0, 10);
    check($padLen($v, $cid, 64, 10) === $a + 64 - 11 && $padLen($v, $cid, 64, 100) === $a + 64 - 11 + 64, "record padding rounds to 64-byte blocks (v$v cid=" . (int)$cid . ")");
}
check($padLen(12, false, 64, 10) === $padLen(12, false, 0, 10), 'plain DTLS 1.2 is not padded');

$ro = new DtlsOptions([], false, null, null, 0, 30);
$rn = $net(13, $ro, $ro);
$seen = [];
for ($i = 0; $i < 60; $i++) {
    $rn->client->write(str_repeat('x', 20));
    $d = $rn->client->pollTransmit();
    $rn->server->handleDatagram($d);
    check($rn->server->read() === [str_repeat('x', 20), FerroTLS\OK], 'randomly padded data arrives unchanged');
    $seen[strlen($d)] = true;
}
check(count($seen) >= 8 && max(array_keys($seen)) - min(array_keys($seen)) <= 30, 'random padding varies the length within its bound');

$n = $net(13, new DtlsOptions([], false, null, 4), new DtlsOptions([], false, null, 8));
$cIn = $n->client->connectionId(); $sIn = $n->server->connectionId();
check(strlen($cIn) === 4 && strlen($sIn) === 8, 'connection IDs negotiated with the lengths asked for');
check($n->client->peerConnectionId() === $sIn && $n->server->peerConnectionId() === $cIn, 'each side sends the other side\'s ID');
$n->client->write('via id'); $d = $n->client->pollTransmit();
check(\FerroTLS\Lib::datagramConnectionId($d, 8) === $sIn && \FerroTLS\Lib::datagramConnectionId($d, 0) === null, 'a datagram names the server\'s ID');
$n->server->handleDatagram($d);
check($n->server->read()[0] === 'via id', 'data flows through the IDs');
check($net(13)->client->connectionId() === null, 'no IDs unless asked');
$old = $net(12, new DtlsOptions([], false, null, 4), new DtlsOptions([], false, null, 8));
check(strlen($old->client->connectionId()) === 4 && strlen($old->server->connectionId()) === 8, 'DTLS 1.2 has connection IDs too (tls12_cid)');
check(throws(fn() => $net(13, new DtlsOptions([], false, null, 33))), 'a 33-byte ID is refused');
$n = $net(13, new DtlsOptions([], false, null, 4), new DtlsOptions([], false, null, 8));
$n->client->provideConnectionIds(2, false); $n->pump();
check($n->server->spareConnectionIds() === 2 && $n->client->retiredConnectionIds() === 0, 'two spare IDs arrive, none retired');
$ids = $n->client->connectionIds();
check(count($ids) === 3 && $ids[0] === $n->client->connectionId(), 'every issued ID is accepted');
check($n->server->useNextConnectionId() && $n->server->spareConnectionIds() === 1, 'switching uses one spare');
$n->server->write('on the new id'); $d = $n->server->pollTransmit();
check(\FerroTLS\Lib::datagramConnectionId($d, 4) === $ids[1], 'the datagram names the second ID');
$n->client->handleDatagram($d);
check($n->client->read()[0] === 'on the new id', 'data flows on the new ID');
$n->server->requestConnectionIds(2); $n->pump();
check($n->server->spareConnectionIds() === 3, 'a request is answered with spares');
$old = $net(12, new DtlsOptions([], false, null, 4), new DtlsOptions([], false, null, 8));
check(throws(fn() => $old->client->provideConnectionIds(1, true)) && !$old->client->useNextConnectionId(), 'DTLS 1.2 has no updates');
exit($fail === 0 ? 0 : 1);
