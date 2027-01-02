//! # FerroTLS
//!
//! A TLS 1.3 / TLS 1.2 library (plus DTLS 1.2 and 1.3, and a TLS hook for QUIC) written in Rust. No third-party
//! dependencies except the author's own FerroCrypto. **Status: experimental.** It has tests, interop runs against other
//! TLS stacks and fuzzing, listed in `docs/STATUS.md`; it has had no independent security review and is not production-ready.
//!
//! ## Where to start
//!
//! | You want to ... | Start with |
//! |---|---|
//! | Write a TLS client or server in Rust over a normal socket | [`api`]: [`api::ClientConfig`], [`api::ServerConfig`], [`api::ClientSession`], [`api::ServerSession`], [`api::BorrowedStream`] |
//! | Use your own event loop or transport (no sockets inside the library) | the *sans-IO* calls on the sessions in [`api`]: `recv_from`, `advance`, `send_to` |
//! | Use an async runtime | [`aio`] |
//! | Upgrade a plain connection (SMTP, IMAP, POP3, FTP, XMPP, ...) | [`starttls`] |
//! | Datagrams (UDP, WebRTC data channels, DTLS-SRTP) | [`dtls`] |
//! | Provide the TLS handshake to a QUIC implementation | [`quic`] |
//! | Call it from C, C++, Python, Go, Java, ... | [`ffi`] (the C ABI, header `include/ferrotls.h`) and the bindings in `bindings/` (status per language in `docs/bindings.md`; some are not tested) |
//!
//! Everything reachable from `tls` and `crypto` is internal machinery and not a supported interface (hidden from this documentation).
//!
//! ## Reading this documentation if you do not know Rust
//!
//! * A *configuration* object (`ClientConfig`, `ServerConfig`) holds policy and is shared between connections; a *session* object
//!   (`ClientSession`, `ServerSession`) is one connection. Most OpenSSL-style code has the same two roles (a context and a connection),
//!   but the names and the defaults here are FerroTLS' own.
//! * `Result<T, E>` is a return value that is either a success `T` or an error `E`; `Option<T>` is "a `T` or nothing" (like a
//!   nullable pointer, but the compiler makes the caller check it). `?` after a call means "return the error to my caller".
//! * `Arc<T>` is a shared, reference-counted pointer: configurations are wrapped in one so that many sessions can use them. `&T`
//!   and `&mut T` are borrowed references; `&mut` means the call may change the object. A `Vec<u8>` is an owned byte buffer, `&[u8]` a
//!   borrowed read-only byte range (pointer plus length).
//! * Builder methods named `with_...` consume the configuration and return the changed one; chain them.
//! * The C ABI in [`ffi`] needs none of this: it uses opaque pointers, integer status codes and caller-provided buffers, described
//!   function by function.
//!
//! ## Rules that hold everywhere
//!
//! * Certificate verification of the server by a client cannot be turned off through the public API.
//! * TLS 1.3 is used whenever both sides speak it; TLS 1.2 only in a small AEAD-only subset; no TLS 1.0/1.1/SSL.
//! * Errors are final for a session, and a stream that ends without `close_notify` is reported as an error, never as a clean end.
//! * Sessions are not shared between threads without outside locking; different sessions can run on different threads.
//!
//! The behaviour that is fixed on purpose, and what the project does *not* promise, are in `docs/api.md` and `docs/STATUS.md`.

#![warn(missing_docs)]

/// Protocol internals (record layer, handshake state machines, X.509, key schedule). Public so that the tests, the examples and
/// adapters can reach them, but **not** a supported API and not documented item by item; use [`api`].
#[doc(hidden)]
pub mod crypto;
#[doc(hidden)]
pub mod tls;
pub mod api;
pub mod aio;
pub mod starttls;
pub mod quic;
pub mod dtls;
pub mod dns;
pub mod ffi;
