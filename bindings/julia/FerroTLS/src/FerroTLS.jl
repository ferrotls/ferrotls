# FerroTLS Julia binding (ccall over include/ferrotls.h). Sans-IO.
# STATUS: written, UNTESTED (no Julia toolchain where it was written). See docs/bindings.md.
# Certificate verification cannot be disabled through this API. One object, one thread at a time.
module FerroTLS

# `read!` is exported and also lives in Base: extend Base's function instead of defining a second one (Julia 1.13 calls the clash ambiguous).
import Base: read!

using Libdl

export FerroError, Roots, ClientConfig, ServerConfig, Session, add_pem!, set_alpn!, enable_session_tickets!, tls13_only!,
       feed!, advance!, take_output!, write!, read!, close_notify!, handshaking, protocol, alpn, abi_version, version,
       OK, WANT_INPUT, CLEAN_EOF, NONE, REPLY,
       DtlsSession, DtlsListener, handle_datagram!, handle_timeout!, transmit_all!, poll_timeout, accept!

const OK = 0
const WANT_INPUT = 1
const CLEAN_EOF = 2
const NONE = 3
const REPLY = 4
const ERR_BUFFER_TOO_SMALL = -9

const LIB = Ref{Ptr{Cvoid}}(C_NULL)
function lib()
    if LIB[] == C_NULL
        path = get(ENV, "FERROTLS_LIB", Sys.iswindows() ? "ferrotls.dll" : Sys.isapple() ? "libferrotls.dylib" : "libferrotls.so")
        LIB[] = Libdl.dlopen(path)
    end
    return LIB[]
end
sym(name::Symbol) = Libdl.dlsym(lib(), name)

struct FerroError <: Exception
    status::Int
    message::String
end
Base.showerror(io::IO, e::FerroError) = print(io, "ferrotls: ", e.message, " (status ", e.status, ")")

function last_message()
    need = Ref{Csize_t}(0)
    ccall(sym(:ferrotls_last_error_message), Cint, (Ptr{UInt8}, Csize_t, Ref{Csize_t}), C_NULL, 0, need)
    need[] == 0 && return ""
    buf = Vector{UInt8}(undef, need[])
    ccall(sym(:ferrotls_last_error_message), Cint, (Ptr{UInt8}, Csize_t, Ref{Csize_t}), buf, need[], need)
    return String(buf[1:need[]])
end

function check(st)
    st < 0 && throw(FerroError(Int(st), last_message()))
    return Int(st)
end

abi_version() = Int(ccall(sym(:ferrotls_abi_version), UInt32, ()))
version() = unsafe_string(ccall(sym(:ferrotls_version), Cstring, ()))

mutable struct Roots
    h::Ptr{Cvoid}
    function Roots()
        r = Ref{Ptr{Cvoid}}(C_NULL)
        check(ccall(sym(:ferrotls_roots_new), Cint, (Ref{Ptr{Cvoid}},), r))
        o = new(r[])
        finalizer(x -> (x.h != C_NULL && ccall(sym(:ferrotls_roots_free), Cvoid, (Ptr{Cvoid},), x.h); x.h = C_NULL), o)
        return o
    end
end

function add_pem!(r::Roots, pem::Vector{UInt8})
    added = Ref{Csize_t}(0); skipped = Ref{Csize_t}(0)
    GC.@preserve pem check(ccall(sym(:ferrotls_roots_add_pem), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Csize_t, Ref{Csize_t}, Ref{Csize_t}),
                                 r.h, pem, length(pem), added, skipped))
    return Int(added[])
end

function alpn_call(fname::Symbol, h, protos)
    bytes = [Vector{UInt8}(codeunits(p)) for p in protos]
    ptrs = Ptr{UInt8}[pointer(b) for b in bytes]
    lens = Csize_t[length(b) for b in bytes]
    GC.@preserve bytes ptrs lens check(ccall(sym(fname), Cint, (Ptr{Cvoid}, Ptr{Ptr{UInt8}}, Ptr{Csize_t}, Csize_t),
                                             h, ptrs, lens, length(bytes)))
end

mutable struct ClientConfig
    h::Ptr{Cvoid}
    roots::Roots
    function ClientConfig(roots::Roots)
        r = Ref{Ptr{Cvoid}}(C_NULL)
        check(ccall(sym(:ferrotls_client_config_new), Cint, (Ptr{Cvoid}, Ref{Ptr{Cvoid}}), roots.h, r))
        o = new(r[], roots)
        finalizer(x -> (x.h != C_NULL && ccall(sym(:ferrotls_client_config_free), Cvoid, (Ptr{Cvoid},), x.h); x.h = C_NULL), o)
        return o
    end
end
set_alpn!(c::ClientConfig, protos...) = alpn_call(:ferrotls_client_config_set_alpn, c.h, protos)
tls13_only!(c::ClientConfig) = check(ccall(sym(:ferrotls_client_config_set_tls13_only), Cint, (Ptr{Cvoid},), c.h))

mutable struct ServerConfig
    h::Ptr{Cvoid}
    function ServerConfig(cert::Vector{UInt8}, key::Vector{UInt8})
        r = Ref{Ptr{Cvoid}}(C_NULL)
        GC.@preserve cert key check(ccall(sym(:ferrotls_server_config_new), Cint,
            (Ptr{UInt8}, Csize_t, Ptr{UInt8}, Csize_t, Ref{Ptr{Cvoid}}), cert, length(cert), key, length(key), r))
        o = new(r[])
        finalizer(x -> (x.h != C_NULL && ccall(sym(:ferrotls_server_config_free), Cvoid, (Ptr{Cvoid},), x.h); x.h = C_NULL), o)
        return o
    end
end
set_alpn!(c::ServerConfig, protos...) = alpn_call(:ferrotls_server_config_set_alpn, c.h, protos)
tls13_only!(c::ServerConfig) = check(ccall(sym(:ferrotls_server_config_set_tls13_only), Cint, (Ptr{Cvoid},), c.h))
enable_session_tickets!(c::ServerConfig, lifetime::Integer=0) =
    check(ccall(sym(:ferrotls_server_config_enable_session_tickets), Cint, (Ptr{Cvoid}, UInt32), c.h, lifetime))

mutable struct Session
    h::Ptr{Cvoid}
    cfg::Any  # keeps the configuration alive
    function Session(h, cfg)
        o = new(h, cfg)
        finalizer(x -> (x.h != C_NULL && ccall(sym(:ferrotls_session_free), Cvoid, (Ptr{Cvoid},), x.h); x.h = C_NULL), o)
        return o
    end
end

function Session(cfg::ClientConfig, server_name::AbstractString)
    r = Ref{Ptr{Cvoid}}(C_NULL)
    check(ccall(sym(:ferrotls_client_session_new), Cint, (Ptr{Cvoid}, Cstring, Ref{Ptr{Cvoid}}), cfg.h, server_name, r))
    return Session(r[], cfg)
end
function Session(cfg::ServerConfig)
    r = Ref{Ptr{Cvoid}}(C_NULL)
    check(ccall(sym(:ferrotls_server_session_new), Cint, (Ptr{Cvoid}, Ref{Ptr{Cvoid}}), cfg.h, r))
    return Session(r[], cfg)
end

feed!(s::Session, d::Vector{UInt8}) = GC.@preserve d check(ccall(sym(:ferrotls_session_feed), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Csize_t), s.h, d, length(d)))
advance!(s::Session) = check(ccall(sym(:ferrotls_session_advance), Cint, (Ptr{Cvoid},), s.h))
write!(s::Session, d::Vector{UInt8}) = GC.@preserve d check(ccall(sym(:ferrotls_session_write), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Csize_t), s.h, d, length(d)))
close_notify!(s::Session) = check(ccall(sym(:ferrotls_session_close), Cint, (Ptr{Cvoid},), s.h))
handshaking(s::Session) = ccall(sym(:ferrotls_session_is_handshaking), Cint, (Ptr{Cvoid},), s.h) != 0

function take_output!(s::Session)
    n = ccall(sym(:ferrotls_session_output_len), Csize_t, (Ptr{Cvoid},), s.h)
    n == 0 && return UInt8[]
    buf = Vector{UInt8}(undef, n)
    w = Ref{Csize_t}(0)
    check(ccall(sym(:ferrotls_session_take_output), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Csize_t, Ref{Csize_t}), s.h, buf, n, w))
    return buf[1:w[]]
end

"Returns (data, status) with status OK, WANT_INPUT or CLEAN_EOF."
function read!(s::Session, cap::Integer=16384)
    buf = Vector{UInt8}(undef, cap)
    n = Ref{Csize_t}(0)
    st = check(ccall(sym(:ferrotls_session_read), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Csize_t, Ref{Csize_t}), s.h, buf, cap, n))
    return buf[1:n[]], st
end

function protocol(s::Session)
    p = ccall(sym(:ferrotls_session_protocol), Cstring, (Ptr{Cvoid},), s.h)
    return p == C_NULL ? nothing : unsafe_string(p)
end

function alpn(s::Session)
    need = Ref{Csize_t}(0)
    st = ccall(sym(:ferrotls_session_alpn), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Csize_t, Ref{Csize_t}), s.h, C_NULL, 0, need)
    (st != 0 && st != -9) && check(st)
    need[] == 0 && return nothing
    buf = Vector{UInt8}(undef, need[])
    check(ccall(sym(:ferrotls_session_alpn), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Csize_t, Ref{Csize_t}), s.h, buf, need[], need))
    return buf[1:need[]]
end


# ---------------------------------------------------------------------------------------------------------------------------------
# DTLS (RFC 6347 / 9147): datagrams, not a byte stream, and no clock inside: every call that can start or run a timer takes now_ms, a monotonic
# millisecond counter you choose. Options (SRTP, connection IDs, pinning, padding) are not exposed here (the C functions take them).
mutable struct DtlsSession
    h::Ptr{Cvoid}
    cfg::Any
    function DtlsSession(h, cfg)
        o = new(h, cfg)
        finalizer(x -> (x.h != C_NULL && ccall(sym(:ferrotls_dtls_free), Cvoid, (Ptr{Cvoid},), x.h); x.h = C_NULL), o)
        return o
    end
end

"`version`: 13, 12, or 0 (offer both in one ClientHello)."
function DtlsSession(cfg::ClientConfig, server_name::AbstractString, version::Integer, now_ms::Integer)
    r = Ref{Ptr{Cvoid}}(C_NULL)
    check(ccall(sym(:ferrotls_dtls_client_new), Cint, (Ptr{Cvoid}, Cstring, Cint, Ptr{Cvoid}, UInt64, Ref{Ptr{Cvoid}}),
                cfg.h, server_name, version, C_NULL, now_ms, r))
    return DtlsSession(r[], cfg)
end

handle_datagram!(s::DtlsSession, d::Vector{UInt8}, now_ms::Integer) =
    GC.@preserve d check(ccall(sym(:ferrotls_dtls_handle_datagram), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Csize_t, UInt64), s.h, d, length(d), now_ms))
"Call when `poll_timeout`'s deadline has passed: retransmits, or throws status -13 (timeout) after the last retry."
handle_timeout!(s::DtlsSession, now_ms::Integer) = check(ccall(sym(:ferrotls_dtls_handle_timeout), Cint, (Ptr{Cvoid}, UInt64), s.h, now_ms))
write!(s::DtlsSession, d::Vector{UInt8}) =
    GC.@preserve d check(ccall(sym(:ferrotls_dtls_write), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Csize_t), s.h, d, length(d)))
close_notify!(s::DtlsSession) = check(ccall(sym(:ferrotls_dtls_close), Cint, (Ptr{Cvoid},), s.h))
handshaking(s::DtlsSession) = ccall(sym(:ferrotls_dtls_is_handshaking), Cint, (Ptr{Cvoid},), s.h) != 0
function protocol(s::DtlsSession)
    p = ccall(sym(:ferrotls_dtls_protocol), Cstring, (Ptr{Cvoid},), s.h)
    return p == C_NULL ? nothing : unsafe_string(p)
end

"The next datagram to send, or `nothing` when none is pending."
function poll_transmit!(s::DtlsSession)
    cap = 2048
    while true
        buf = Vector{UInt8}(undef, cap); w = Ref{Csize_t}(0)
        st = ccall(sym(:ferrotls_dtls_poll_transmit), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Csize_t, Ref{Csize_t}), s.h, buf, cap, w)
        st == NONE && return nothing
        if st == ERR_BUFFER_TOO_SMALL
            cap = Int(w[])
        else
            check(st)
            return buf[1:w[]]
        end
    end
end
function transmit_all!(s::DtlsSession)
    out = Vector{UInt8}[]
    while (d = poll_transmit!(s)) !== nothing
        push!(out, d)
    end
    return out
end
"The deadline for `handle_timeout!` (same unit as `now_ms`), or `nothing` when no timer runs."
function poll_timeout(s::DtlsSession, now_ms::Integer)
    dl = Ref{UInt64}(0)
    st = check(ccall(sym(:ferrotls_dtls_poll_timeout), Cint, (Ptr{Cvoid}, UInt64, Ref{UInt64}), s.h, now_ms, dl))
    return st == NONE ? nothing : Int(dl[])
end
"The next received datagram and a status (`OK`, `WANT_INPUT` or `CLEAN_EOF`)."
function read!(s::DtlsSession)
    cap = 2048
    while true
        buf = Vector{UInt8}(undef, cap); n = Ref{Csize_t}(0)
        st = ccall(sym(:ferrotls_dtls_read), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Csize_t, Ref{Csize_t}), s.h, buf, cap, n)
        if st == ERR_BUFFER_TOO_SMALL
            cap = Int(n[])
        else
            check(st)
            return buf[1:n[]], Int(st)
        end
    end
end

"A DTLS server: answers each peer's first hello statelessly (cookie) and creates a session only for a hello with a valid cookie."
mutable struct DtlsListener
    h::Ptr{Cvoid}
    cfg::ServerConfig
    function DtlsListener(cfg::ServerConfig, now_ms::Integer)
        r = Ref{Ptr{Cvoid}}(C_NULL)
        check(ccall(sym(:ferrotls_dtls_listener_new), Cint, (Ptr{Cvoid}, Ptr{Cvoid}, UInt64, Ref{Ptr{Cvoid}}), cfg.h, C_NULL, now_ms, r))
        o = new(r[], cfg)
        finalizer(x -> (x.h != C_NULL && ccall(sym(:ferrotls_dtls_listener_free), Cvoid, (Ptr{Cvoid},), x.h); x.h = C_NULL), o)
        return o
    end
end

"""For a datagram from a peer without a session (`peer` is an opaque sender id, e.g. the address bytes; the cookie is bound to it).
Returns `(:session, DtlsSession)` (it consumed the datagram: route this peer to it), `(:reply, bytes)` (send these back; no session yet)
or `(:drop, nothing)` (not a usable hello)."""
function accept!(l::DtlsListener, peer::Vector{UInt8}, datagram::Vector{UInt8}, now_ms::Integer)
    cap = 2048
    while true
        reply = Vector{UInt8}(undef, cap); rl = Ref{Csize_t}(0); out = Ref{Ptr{Cvoid}}(C_NULL)
        st = GC.@preserve peer datagram ccall(sym(:ferrotls_dtls_listener_accept), Cint,
            (Ptr{Cvoid}, Ptr{UInt8}, Csize_t, Ptr{UInt8}, Csize_t, UInt64, Ptr{UInt8}, Csize_t, Ref{Csize_t}, Ref{Ptr{Cvoid}}),
            l.h, peer, length(peer), datagram, length(datagram), now_ms, reply, cap, rl, out)
        if st == ERR_BUFFER_TOO_SMALL
            cap = Int(rl[])
        else
            check(st)
            st == REPLY && return (:reply, reply[1:rl[]])
            st == NONE && return (:drop, nothing)
            return (:session, DtlsSession(out[], l.cfg))
        end
    end
end

end
