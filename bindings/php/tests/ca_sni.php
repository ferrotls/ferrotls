<?php
// Certificate authority, server certificate callback (SNI) and delegated-credential entry points. Needs only FERROTLS_LIB; run with -d ffi.enable=1.
declare(strict_types=1);
require __DIR__ . '/../src/FerroTLS.php';

use FerroTLS\{Roots, ClientConfig, ServerConfig, Session, ServerIdentity, CertificateAuthority, Error};

$fail = 0;
function check(bool $ok, string $what): void { global $fail; echo ($ok ? 'ok   ' : 'FAIL ') . $what . "\n"; if (!$ok) { $fail++; } }
function throws(callable $f): bool { try { $f(); } catch (Error $e) { return true; } return false; }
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

$ca = new CertificateAuthority('php binding CA', 30, ['example.test', '10.0.0.0/8']);
$roots = new Roots();
check($roots->addPem($ca->certPem()) === 1, 'authority certificate is a trust root');
$again = CertificateAuthority::fromPem($ca->certPem(), $ca->keyPem());
[$c, $k] = $again->issueLeaf(['www.example.test', '10.1.2.3'], 2);
check(str_starts_with($c, '-----BEGIN CERTIFICATE-----') && str_starts_with($k, '-----BEGIN PRIVATE KEY-----'), 'reloaded authority issues PEM');
check(throws(fn() => $ca->issueLeaf('bad name')), 'bad name refused');
check(throws(fn() => new CertificateAuthority('x', 1, ['10.0.0.0/99'])), 'bad constraint refused');
check(throws(fn() => CertificateAuthority::fromPem($c, $k)), 'a leaf is not an authority');
$allFit = true;
for ($i = 0; $i < 100; $i++) { try { $ca->issueLeaf('www.example.test'); } catch (Error $e) { $allFit = false; } }
check($allFit, 'retry size always fits (100 issues)');

$ids = [];
foreach (['a.example.test', 'b.example.test'] as $n) { [$c, $k] = $ca->issueLeaf($n); $ids[$n] = new ServerIdentity($c, $k); }
$seen = [];
[$fc, $fk] = $ca->issueLeaf('fallback.example.test');
$sc = new ServerConfig($fc, $fk);
$sc->setAlpn('http/1.1');
$sc->setCertResolver(function (?string $name, array $alpn) use ($ids, &$seen) { $seen[] = [$name, $alpn]; return $ids[$name] ?? null; });
$connect = function (ServerConfig $sc, string $name, Roots $roots) {
    $cc = new ClientConfig($roots);
    $cc->setAlpn('h2', 'http/1.1');
    $cl = Session::client($cc, $name);
    $sv = Session::server($sc);
    $cl->advance();
    pump($cl, $sv);
    return [$cl, $sv];
};
foreach (['a.example.test', 'b.example.test'] as $n) {
    [$cl, $sv] = $connect($sc, $n, $roots);
    check(!$cl->handshaking() && $sv->serverName() === $n, "SNI picks the identity for $n");
}
check($seen[0] === ['a.example.test', ['h2', 'http/1.1']], 'resolver sees name and offered ALPN');
check(throws(fn() => $connect($sc, 'c.example.test', $roots)), 'no opinion: fallback certificate for another name is refused');

$sc2 = new ServerConfig($fc, $fk);
$sc2->setCertResolver(function ($n, $a) { throw new \RuntimeException('boom'); });
check(throws(fn() => $connect($sc2, 'x.example.test', $roots)) && $sc2->resolverError?->getMessage() === 'boom', 'exception in resolver contained');

$other = new CertificateAuthority('other', 30);
$oroots = new Roots();
$oroots->addPem($other->certPem());
check(throws(fn() => $connect($sc, 'a.example.test', $oroots)), 'client trusting another authority refuses');

$cc = new ClientConfig($roots);
$cc->offerDelegatedCredentials();
[$c, $k] = $ca->issueLeaf('a.example.test');
check(throws(fn() => FerroTLS\issueDelegatedCredential($c, $k, 3600)), 'ordinary certificate has no DelegationUsage');
check(throws(fn() => (new ServerConfig($c, $k))->setDelegatedCredential('junk', $k)), 'junk credential refused');
check(!Session::client($cc, 'a.example.test')->delegatedCredential(), 'no delegated credential before a handshake');

echo $fail === 0 ? "ALL PASS\n" : "FAILED $fail\n";
exit($fail === 0 ? 0 : 1);
