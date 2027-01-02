# Needs FERROTLS_TEST_PKI (ca.pem cert.pem key.pem for ferro.test) and FERROTLS_LIB. STATUS: untested.
using Test, FerroTLS

pki = ENV["FERROTLS_TEST_PKI"]
rd(n) = read(joinpath(pki, n))

function pump(a, b)
    for _ in 1:16
        moved = false
        for (src, dst) in ((a, b), (b, a))
            o = take_output!(src)
            if !isempty(o)
                feed!(dst, o); advance!(dst); moved = true
            end
        end
        moved || break
    end
end

function pair(name)
    roots = Roots(); add_pem!(roots, rd("ca.pem"))
    cc = ClientConfig(roots); set_alpn!(cc, "h2", "http/1.1")
    sc = ServerConfig(rd("cert.pem"), rd("key.pem")); set_alpn!(sc, "http/1.1")
    c = Session(cc, name); s = Session(sc)
    advance!(c)
    return c, s
end

@testset "FerroTLS" begin
    @test abi_version() == 1
    @test !isempty(version())

    c, s = pair("ferro.test")
    pump(c, s)
    @test !handshaking(c) && !handshaking(s)
    @test protocol(c) == "TLS 1.3"
    @test String(alpn(c)) == "http/1.1"
    write!(c, Vector{UInt8}("hello from julia")); pump(c, s)
    d, st = read!(s)
    @test String(d) == "hello from julia" && st == OK
    close_notify!(c); pump(c, s)
    @test read!(s)[2] == CLEAN_EOF

    c2, s2 = pair("other.example")
    @test_throws FerroError pump(c2, s2)

    for (v, want) in ((13, "DTLS 1.3"), (12, "DTLS 1.2"))
        roots = Roots(); add_pem!(roots, rd("ca.pem"))
        cc = ClientConfig(roots)
        sc = ServerConfig(rd("cert.pem"), rd("key.pem"))
        now = 0; peer = Vector{UInt8}("10.0.0.1:5000")
        l = DtlsListener(sc, now)
        c = DtlsSession(cc, "ferro.test", v, now)
        s = nothing
        for _ in 1:40
            now += 5
            for d in transmit_all!(c)
                if s !== nothing
                    handle_datagram!(s, d, now)
                else
                    kind, x = accept!(l, peer, d, now)
                    kind == :reply && handle_datagram!(c, x, now)
                    kind == :session && (s = x)
                end
            end
            s !== nothing && foreach(d -> handle_datagram!(c, d, now), transmit_all!(s))
        end
        @test s !== nothing
        @test !handshaking(c) && !handshaking(s) && protocol(c) == want
        write!(c, Vector{UInt8}("ping"))
        foreach(d -> handle_datagram!(s, d, now), transmit_all!(c))
        d, st = read!(s)
        @test String(d) == "ping" && st == OK
        close_notify!(c)
        foreach(d -> handle_datagram!(s, d, now), transmit_all!(c))
        @test read!(s)[2] == CLEAN_EOF
    end
end
