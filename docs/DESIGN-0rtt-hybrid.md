# Design note: a 0-RTT hello with the hybrid share (not implemented)

Status: written in Step 88, BUILT in Step 89 (see CHANGELOG). Items 1 to 5 below were implemented as described; the measured answer is 1,718 bytes to a 1,587-byte hello. Early records that overtake the last hello piece are kept (bounded); those before any piece are dropped.

## Goal
Let a connection with early data use X25519MLKEM768 as well, so its key exchange is post-quantum too.

## Why it does not work today
* The hybrid client share is about 1.2 kB, so the ClientHello is about 1.4 kB: it needs two datagrams (MTU 1200).
* The server's 0-RTT shortcut (`Listener13::accept_complete`, `single == true`) hands the whole datagram to a new session. It only exists for a hello in ONE datagram.
* Early records (epoch 1) are sent after the hello pieces. A listener has no keys for them until the hello is complete and a session exists.

## What would have to change
1. **Client** (`Dtls13Client::build`): with a ticket that allows early data and a hybrid group preferred, send hybrid share (and keep a plain X25519 share too, so a server without hybrid still answers without an HRR; that makes the hello about 1.45 kB). Fragment the hello (code exists for the second hello), then the early records.
2. **Listener**: keep the raw datagrams of a pending hello (the pool today keeps only the reassembled bytes), and when the hello completes with a valid ticket, binder and fresh binder (the replay guard), create the session and feed it every stored datagram in order. A pool slot then holds up to a few kB; with 64 slots that is a few hundred kB at worst (bounded, 10 s lifetime as today).
3. **Early records that arrive before the hello is complete** (reordering) cannot be opened: either queue them (bounded, per pending hello) or drop them. Dropping is consistent with DTLS semantics (see below) but makes 0-RTT less reliable than with one datagram.
4. **Amplification**: the answer to a resumed hybrid hello is ServerHello with a 1,088-byte ML-KEM ciphertext plus the small resumption flight, about 1.3 kB, against a request of at least 1.4 kB. No amplification, but this must be checked against the real sizes, not assumed.
5. **Spoofing**: a pending hello is held per source address before any proof of the address; a spoofer can fill the 64 slots (already true for first hellos in pieces). Taking a ticket hello without a cookie only after the binder is valid keeps the state bounded by single-use binders.

## What 0-RTT delivery means (found while writing this note)
"Accepted" means the server took the early-data keys. It is not a delivery receipt: early records are ordinary DTLS datagrams and are never retransmitted. If the first datagram is lost, the retransmitted ClientHello (same bytes, no early record) is accepted with early data and the early datagram is gone; the client still sees `early_data_accepted() == Some(true)`. This is pinned by `tests/dtls13.rs::accepted_early_data_is_not_a_delivery_receipt`. Applications must treat early data like any other unreliable datagram. A fragmented hello makes this more visible (more datagrams that can be lost separately).

## Effort and risk
Client, listener pool, session feeding, ordering/loss tests, fuzz seeds, interop (no independent DTLS 1.3 0-RTT peer exists here, so only self-tested). Medium-large; the risk is in the listener state, not in the cryptography. Recommended only if a user needs post-quantum protection for 0-RTT connections; the alternative is to send no early data on connections that need the hybrid group.
