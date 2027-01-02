// FerroTLS Kotlin binding: an idiomatic layer over the Java binding (dev.ferrotls.FerroTls, Panama FFI), so it has the
// same constraints (JDK 21 + --enable-preview, or JDK 22+). Sans-IO. STATUS: written, UNTESTED (no Kotlin compiler here;
// the Java layer underneath is tested). Certificate verification cannot be disabled through this API.
package dev.ferrotls.kt

import dev.ferrotls.FerroTls as J

typealias FerroException = J.FerroException

enum class ReadStatus(val code: Int) { OK(0), WANT_INPUT(1), CLEAN_EOF(2) }

data class Read(val data: ByteArray, val status: ReadStatus)

object Library {
    val abiVersion: Int get() = J.abiVersion()
    val version: String get() = J.version()
}

class Roots : AutoCloseable {
    internal val j = J.Roots()
    fun addPem(pem: ByteArray): Int = j.addPem(pem)
    override fun close() = j.close()
}

class ClientConfig(roots: Roots) : AutoCloseable {
    internal val j = J.ClientConfig(roots.j)
    fun setAlpn(vararg protos: String) = j.setAlpn(*protos)
    fun tls13Only() = j.tls13Only()
    override fun close() = j.close()
}

class ServerConfig(certPem: ByteArray, keyPem: ByteArray) : AutoCloseable {
    internal val j = J.ServerConfig(certPem, keyPem)
    fun setAlpn(vararg protos: String) = j.setAlpn(*protos)
    fun tls13Only() = j.tls13Only()
    fun enableSessionTickets(lifetimeSecs: Int = 0) = j.enableSessionTickets(lifetimeSecs)
    override fun close() = j.close()
}

class Session private constructor(private val j: J.Session) : AutoCloseable {
    companion object {
        fun client(cfg: ClientConfig, serverName: String) = Session(J.Session.client(cfg.j, serverName))
        fun server(cfg: ServerConfig) = Session(J.Session.server(cfg.j))
    }
    fun feed(d: ByteArray) = j.feed(d)
    fun feedEof() = j.feedEof()
    fun advance(): Int = j.advance()
    fun takeOutput(): ByteArray = j.takeOutput()
    fun write(d: ByteArray) = j.write(d)
    fun read(cap: Int = 16384): Read {
        val r = j.read(cap)
        return Read(r.data(), ReadStatus.values().first { it.code == r.status() })
    }
    fun closeNotify() = j.closeNotify()
    val handshaking: Boolean get() = j.handshaking()
    val resumed: Boolean get() = j.resumed()
    val protocol: String? get() = j.protocol()
    val alpn: ByteArray? get() = j.alpn()
    override fun close() = j.close()
}

/** DTLS (RFC 6347 / 9147), sans-IO and clockless: every call that can start or run a timer takes `nowMs`, a monotonic millisecond counter you choose.
 *  Options (SRTP, connection IDs, pinning, padding) are not exposed here: use the Java layer's `DtlsOptions` through `dev.ferrotls.FerroTls` for those. */
class DtlsSession internal constructor(internal val j: J.DtlsSession) : AutoCloseable {
    companion object {
        /** `version` 13, 12, or 0 (offer both in one ClientHello). */
        fun client(cfg: ClientConfig, serverName: String, version: Int, nowMs: Long) =
            DtlsSession(J.DtlsSession.client(cfg.j, serverName, version, null, nowMs))
    }
    fun handleDatagram(d: ByteArray, nowMs: Long) = j.handleDatagram(d, nowMs)
    fun handleTimeout(nowMs: Long) = j.handleTimeout(nowMs)
    /** Every datagram waiting to be sent. */
    fun transmitAll(): List<ByteArray> = j.transmitAll()
    /** The deadline for [handleTimeout], or -1 when no timer runs. */
    fun pollTimeout(nowMs: Long): Long = j.pollTimeout(nowMs)
    fun write(d: ByteArray) = j.write(d)
    fun read(): Read {
        val r = j.read()
        return Read(r.data(), ReadStatus.values().first { it.code == r.status() })
    }
    fun closeNotify() = j.closeNotify()
    val handshaking: Boolean get() = j.handshaking()
    val protocol: String? get() = j.protocol()
    override fun close() = j.close()
}

/** A DTLS server: answers each peer's first hello statelessly (cookie), and creates a session only for a hello with a valid cookie. */
class DtlsListener(cfg: ServerConfig, nowMs: Long) : AutoCloseable {
    private val j = J.DtlsListener(cfg.j, null, nowMs)
    sealed class Accepted {
        /** send [data] back to the peer; no session yet */
        class Reply(val data: ByteArray) : Accepted()
        /** a session that consumed the datagram: route this peer to it */
        class Session(val session: DtlsSession) : Accepted()
        /** not a usable hello: drop it */
        object Drop : Accepted()
    }
    fun accept(peer: ByteArray, datagram: ByteArray, nowMs: Long): Accepted {
        val a = j.accept(peer, datagram, nowMs)
        return when (a.kind()) {
            4 -> Accepted.Reply(a.reply())
            0 -> Accepted.Session(DtlsSession(a.session()))
            else -> Accepted.Drop
        }
    }
    override fun close() = j.close()
}

