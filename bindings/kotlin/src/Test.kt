// Plain test runner. Needs FERROTLS_TEST_PKI and FERROTLS_LIB. STATUS: untested.
import dev.ferrotls.kt.*
import java.io.File
import kotlin.system.exitProcess

var failures = 0

// Older Kotlin (1.3) has no decodeToString and no AutoCloseable.use in the stdlib: small local helpers.
fun str(b: ByteArray): String = String(b, Charsets.UTF_8)
inline fun <T : AutoCloseable, R> T.using(block: (T) -> R): R { try { return block(this) } finally { close() } }

fun check(ok: Boolean, what: String) { println((if (ok) "ok   " else "FAIL ") + what); if (!ok) failures++ }

val pki = System.getenv("FERROTLS_TEST_PKI") ?: error("FERROTLS_TEST_PKI not set")
fun rd(n: String) = File(pki, n).readBytes()

fun pump(a: Session, b: Session) {
    repeat(16) {
        var moved = false
        for ((src, dst) in listOf(a to b, b to a)) {
            val o = src.takeOutput()
            if (o.isNotEmpty()) { dst.feed(o); dst.advance(); moved = true }
        }
        if (!moved) return
    }
}

fun pair(name: String): Pair<Session, Session> {
    val roots = Roots().also { it.addPem(rd("ca.pem")) }
    val cc = ClientConfig(roots).also { it.setAlpn("h2", "http/1.1") }
    val sc = ServerConfig(rd("cert.pem"), rd("key.pem")).also { it.setAlpn("http/1.1") }
    val c = Session.client(cc, name)
    val s = Session.server(sc)
    c.advance()
    return c to s
}

fun dtlsRoundtrip(version: Int) {
    val want = if (version == 13) "DTLS 1.3" else "DTLS 1.2"
    val roots = Roots().also { it.addPem(rd("ca.pem")) }
    val cc = ClientConfig(roots)
    val sc = ServerConfig(rd("cert.pem"), rd("key.pem"))
    val peer = "10.0.0.1:5000".toByteArray()
    var now = 0L
    DtlsListener(sc, now).using { l ->
        DtlsSession.client(cc, "ferro.test", version, now).using { c ->
            var s: DtlsSession? = null
            repeat(40) {
                now += 5
                for (d in c.transmitAll()) {
                    val cur = s
                    if (cur != null) cur.handleDatagram(d, now)
                    else when (val a = l.accept(peer, d, now)) {
                        is DtlsListener.Accepted.Reply -> c.handleDatagram(a.data, now)
                        is DtlsListener.Accepted.Session -> s = a.session
                        DtlsListener.Accepted.Drop -> {}
                    }
                }
                s?.let { for (d in it.transmitAll()) c.handleDatagram(d, now) }
            }
            val srv = s ?: error("no server session")
            check(!c.handshaking && !srv.handshaking && c.protocol == want, "$want handshake completes")
            c.write("ping".toByteArray())
            for (d in c.transmitAll()) srv.handleDatagram(d, now)
            val r = srv.read()
            check(str(r.data) == "ping" && r.status == ReadStatus.OK, "$want data client->server")
            c.closeNotify()
            for (d in c.transmitAll()) srv.handleDatagram(d, now)
            check(srv.read().status == ReadStatus.CLEAN_EOF, "$want clean EOF")
            srv.close()
        }
    }
}

fun main() {
    dtlsRoundtrip(13)
    dtlsRoundtrip(12)
    check(Library.abiVersion == 1 && Library.version.isNotEmpty(), "version")
    val (c, s) = pair("ferro.test")
    pump(c, s)
    check(!c.handshaking && !s.handshaking, "handshake completes")
    check(c.protocol == "TLS 1.3", "TLS 1.3")
    check(c.alpn?.let { str(it) } == "http/1.1", "ALPN http/1.1")
    c.write("hello from kotlin".toByteArray()); pump(c, s)
    val r = s.read()
    check(str(r.data) == "hello from kotlin" && r.status == ReadStatus.OK, "data client->server")
    c.closeNotify(); pump(c, s)
    check(s.read().status == ReadStatus.CLEAN_EOF, "clean EOF after close_notify")
    val (c2, s2) = pair("other.example")
    val refused = try { pump(c2, s2); false } catch (e: FerroException) { e.status < 0 }
    check(refused, "wrong server name is refused")
    exitProcess(if (failures == 0) 0 else 1)
}
