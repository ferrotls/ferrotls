-- FerroTLS Lua binding (LuaJIT ffi over include/ferrotls.h). Sans-IO.
-- STATUS: written, UNTESTED (no LuaJIT where it was written). Needs LuaJIT (or any Lua with a compatible `ffi` module).
-- Certificate verification cannot be disabled through this API. One object, one thread at a time.
local ffi = require("ffi")

ffi.cdef[[
uint32_t ferrotls_abi_version(void);
const char *ferrotls_version(void);
int ferrotls_last_error_message(uint8_t *buf, size_t cap, size_t *needed);
int ferrotls_roots_new(void **out);
int ferrotls_roots_add_pem(void *r, const uint8_t *pem, size_t len, size_t *added, size_t *skipped);
int ferrotls_roots_from_system(void **out);
void ferrotls_roots_free(void *r);
int ferrotls_client_config_new(const void *roots, void **out);
int ferrotls_client_config_set_alpn(void *c, const uint8_t *const *protos, const size_t *lens, size_t n);
int ferrotls_client_config_set_tls13_only(void *c);
void ferrotls_client_config_free(void *c);
int ferrotls_server_config_new(const uint8_t *cert, size_t cl, const uint8_t *key, size_t kl, void **out);
int ferrotls_server_config_set_alpn(void *c, const uint8_t *const *protos, const size_t *lens, size_t n);
int ferrotls_server_config_set_tls13_only(void *c);
int ferrotls_server_config_enable_session_tickets(void *c, uint32_t lifetime);
void ferrotls_server_config_free(void *c);
int ferrotls_client_session_new(const void *cfg, const char *name, void **out);
int ferrotls_server_session_new(const void *cfg, void **out);
void ferrotls_session_free(void *s);
int ferrotls_session_feed(void *s, const uint8_t *d, size_t n);
int ferrotls_session_feed_eof(void *s);
int ferrotls_session_advance(void *s);
size_t ferrotls_session_output_len(const void *s);
int ferrotls_session_take_output(void *s, uint8_t *buf, size_t cap, size_t *written);
int ferrotls_session_read(void *s, uint8_t *buf, size_t cap, size_t *n);
int ferrotls_session_write(void *s, const uint8_t *d, size_t n);
int ferrotls_session_close(void *s);
int ferrotls_session_is_handshaking(const void *s);
int ferrotls_session_alpn(const void *s, uint8_t *buf, size_t cap, size_t *needed);
const char *ferrotls_session_protocol(const void *s);
int ferrotls_dtls_client_new(void *cfg, const char *name, int version, const void *options, uint64_t now_ms, void **out);
void ferrotls_dtls_free(void *s);
int ferrotls_dtls_listener_new(void *cfg, const void *options, uint64_t now_ms, void **out);
void ferrotls_dtls_listener_free(void *l);
int ferrotls_dtls_listener_accept(void *l, const uint8_t *peer, size_t peer_len, const uint8_t *datagram, size_t len, uint64_t now_ms,
                                  uint8_t *reply, size_t reply_cap, size_t *reply_len, void **out);
int ferrotls_dtls_handle_datagram(void *s, const uint8_t *data, size_t len, uint64_t now_ms);
int ferrotls_dtls_handle_timeout(void *s, uint64_t now_ms);
int ferrotls_dtls_poll_transmit(void *s, uint8_t *buf, size_t cap, size_t *written);
int ferrotls_dtls_poll_timeout(const void *s, uint64_t now_ms, uint64_t *deadline_ms);
int ferrotls_dtls_write(void *s, const uint8_t *data, size_t len);
int ferrotls_dtls_read(void *s, uint8_t *buf, size_t cap, size_t *n);
int ferrotls_dtls_close(void *s);
int ferrotls_dtls_is_handshaking(const void *s);
const char *ferrotls_dtls_protocol(const void *s);
]]

local L = ffi.load(os.getenv("FERROTLS_LIB") or "ferrotls")
local M = { OK = 0, WANT_INPUT = 1, CLEAN_EOF = 2, NONE = 3, REPLY = 4 }

local function last_message()
  local need = ffi.new("size_t[1]")
  L.ferrotls_last_error_message(nil, 0, need)
  if need[0] == 0 then return "" end
  local buf = ffi.new("uint8_t[?]", tonumber(need[0]))
  L.ferrotls_last_error_message(buf, need[0], need)
  return ffi.string(buf, need[0])
end

-- Errors are tables {status=, message=} with a __tostring.
local Err = {}
Err.__index = Err
Err.__tostring = function(e) return "ferrotls: " .. e.message .. " (status " .. e.status .. ")" end
M.Error = Err

local function check(st)
  if st < 0 then error(setmetatable({ status = st, message = last_message() }, Err), 0) end
  return st
end

function M.abi_version() return tonumber(L.ferrotls_abi_version()) end
function M.version() return ffi.string(L.ferrotls_version()) end

local function handle(ctor_fn, free_fn, ...)
  local out = ffi.new("void *[1]")
  check(ctor_fn(..., out))
  return ffi.gc(out[0], free_fn)
end

local function alpn_call(f, h, protos)
  local n = #protos
  local ptrs = ffi.new("const uint8_t *[?]", n)
  local lens = ffi.new("size_t[?]", n)
  local keep = {}
  for i, p in ipairs(protos) do
    keep[i] = ffi.new("uint8_t[?]", #p, p)
    ptrs[i - 1] = keep[i]
    lens[i - 1] = #p
  end
  check(f(h, ptrs, lens, n))
end

-- Roots
local Roots = {}; Roots.__index = Roots
function M.roots()
  return setmetatable({ h = handle(L.ferrotls_roots_new, L.ferrotls_roots_free) }, Roots)
end
function Roots:add_pem(pem)
  local added, skipped = ffi.new("size_t[1]"), ffi.new("size_t[1]")
  check(L.ferrotls_roots_add_pem(self.h, pem, #pem, added, skipped))
  return tonumber(added[0])
end

-- Client / server configuration
local CC = {}; CC.__index = CC
function M.client_config(roots)
  local out = ffi.new("void *[1]")
  check(L.ferrotls_client_config_new(roots.h, out))
  return setmetatable({ h = ffi.gc(out[0], L.ferrotls_client_config_free), roots = roots }, CC)
end
function CC:set_alpn(...) alpn_call(L.ferrotls_client_config_set_alpn, self.h, { ... }) end
function CC:tls13_only() check(L.ferrotls_client_config_set_tls13_only(self.h)) end

local SC = {}; SC.__index = SC
function M.server_config(cert_pem, key_pem)
  local out = ffi.new("void *[1]")
  check(L.ferrotls_server_config_new(cert_pem, #cert_pem, key_pem, #key_pem, out))
  return setmetatable({ h = ffi.gc(out[0], L.ferrotls_server_config_free) }, SC)
end
function SC:set_alpn(...) alpn_call(L.ferrotls_server_config_set_alpn, self.h, { ... }) end
function SC:tls13_only() check(L.ferrotls_server_config_set_tls13_only(self.h)) end
function SC:enable_session_tickets(lifetime) check(L.ferrotls_server_config_enable_session_tickets(self.h, lifetime or 0)) end

-- Session
local S = {}; S.__index = S
function M.client_session(cfg, server_name)
  local out = ffi.new("void *[1]")
  check(L.ferrotls_client_session_new(cfg.h, server_name, out))
  return setmetatable({ h = ffi.gc(out[0], L.ferrotls_session_free), cfg = cfg }, S)
end
function M.server_session(cfg)
  local out = ffi.new("void *[1]")
  check(L.ferrotls_server_session_new(cfg.h, out))
  return setmetatable({ h = ffi.gc(out[0], L.ferrotls_session_free), cfg = cfg }, S)
end
function S:feed(d) check(L.ferrotls_session_feed(self.h, d, #d)) end
function S:feed_eof() check(L.ferrotls_session_feed_eof(self.h)) end
function S:advance() return check(L.ferrotls_session_advance(self.h)) end
function S:take_output()
  local n = tonumber(L.ferrotls_session_output_len(self.h))
  if n == 0 then return "" end
  local buf, w = ffi.new("uint8_t[?]", n), ffi.new("size_t[1]")
  check(L.ferrotls_session_take_output(self.h, buf, n, w))
  return ffi.string(buf, w[0])
end
function S:write(d) check(L.ferrotls_session_write(self.h, d, #d)) end
-- returns data (string), status (M.OK / M.WANT_INPUT / M.CLEAN_EOF)
function S:read(cap)
  cap = cap or 16384
  local buf, n = ffi.new("uint8_t[?]", cap), ffi.new("size_t[1]")
  local st = check(L.ferrotls_session_read(self.h, buf, cap, n))
  return ffi.string(buf, n[0]), st
end
function S:close_notify() check(L.ferrotls_session_close(self.h)) end
function S:handshaking() return L.ferrotls_session_is_handshaking(self.h) ~= 0 end
function S:protocol()
  local p = L.ferrotls_session_protocol(self.h)
  if p == nil then return nil end
  return ffi.string(p)
end
function S:alpn()
  local need = ffi.new("size_t[1]")
  local st = L.ferrotls_session_alpn(self.h, nil, 0, need)
  if st ~= 0 and st ~= -9 then check(st) end
  if need[0] == 0 then return nil end
  local buf = ffi.new("uint8_t[?]", tonumber(need[0]))
  check(L.ferrotls_session_alpn(self.h, buf, need[0], need))
  return ffi.string(buf, need[0])
end

-- ---------------------------------------------------------------------------------------------------------------------------------
-- DTLS (RFC 6347 / 9147): datagrams, not a byte stream, and no clock inside: every call that can start or run a timer takes now_ms, a monotonic
-- millisecond counter you choose. Options (SRTP, connection IDs, pinning, padding) are not exposed here (the C functions take them).
local D = {}; D.__index = D
-- version: 13, 12, or 0 (offer both in one ClientHello)
function M.dtls_client(cfg, server_name, version, now_ms)
  local out = ffi.new("void *[1]")
  check(L.ferrotls_dtls_client_new(cfg.h, server_name, version, nil, now_ms, out))
  return setmetatable({ h = ffi.gc(out[0], L.ferrotls_dtls_free), cfg = cfg }, D)
end
function D:handle_datagram(d, now_ms) check(L.ferrotls_dtls_handle_datagram(self.h, d, #d, now_ms)) end
-- call when poll_timeout's deadline has passed: retransmits, or raises ERR_TIMEOUT (-13) after the last retry
function D:handle_timeout(now_ms) check(L.ferrotls_dtls_handle_timeout(self.h, now_ms)) end
-- the next datagram to send, or nil when none is pending
function D:poll_transmit()
  local cap = 2048
  while true do
    local buf, w = ffi.new("uint8_t[?]", cap), ffi.new("size_t[1]")
    local st = L.ferrotls_dtls_poll_transmit(self.h, buf, cap, w)
    if st == M.NONE then return nil end
    if st == -9 then cap = tonumber(w[0]) else check(st); return ffi.string(buf, w[0]) end
  end
end
-- every datagram waiting to be sent, as an array
function D:transmit_all()
  local out = {}
  while true do
    local d = self:poll_transmit()
    if not d then return out end
    out[#out + 1] = d
  end
end
-- the deadline for handle_timeout (same unit as now_ms), or nil when no timer runs
function D:poll_timeout(now_ms)
  local dl = ffi.new("uint64_t[1]")
  local st = check(L.ferrotls_dtls_poll_timeout(self.h, now_ms, dl))
  if st == M.NONE then return nil end
  return tonumber(dl[0])
end
function D:write(d) check(L.ferrotls_dtls_write(self.h, d, #d)) end
-- returns the next received datagram (string) and a status (M.OK / M.WANT_INPUT / M.CLEAN_EOF)
function D:read()
  local cap = 2048
  while true do
    local buf, n = ffi.new("uint8_t[?]", cap), ffi.new("size_t[1]")
    local st = L.ferrotls_dtls_read(self.h, buf, cap, n)
    if st == -9 then cap = tonumber(n[0]) else check(st); return ffi.string(buf, n[0]), st end
  end
end
function D:close_notify() check(L.ferrotls_dtls_close(self.h)) end
function D:handshaking() return L.ferrotls_dtls_is_handshaking(self.h) ~= 0 end
function D:protocol()
  local p = L.ferrotls_dtls_protocol(self.h)
  if p == nil then return nil end
  return ffi.string(p)
end

-- A DTLS server: answers each peer's first hello statelessly (cookie) and creates a session only for a hello with a valid cookie.
local DL = {}; DL.__index = DL
function M.dtls_listener(cfg, now_ms)
  local out = ffi.new("void *[1]")
  check(L.ferrotls_dtls_listener_new(cfg.h, nil, now_ms, out))
  return setmetatable({ h = ffi.gc(out[0], L.ferrotls_dtls_listener_free), cfg = cfg }, DL)
end
-- For a datagram from a peer without a session; `peer` is an opaque sender id (e.g. the address bytes) the cookie is bound to.
-- Returns "session", session  (it consumed the datagram: route this peer to it)
--      or "reply", bytes      (send these back to the peer; no session yet)
--      or "drop"              (not a usable hello)
function DL:accept(peer, datagram, now_ms)
  local cap = 2048
  while true do
    local reply, rl, out = ffi.new("uint8_t[?]", cap), ffi.new("size_t[1]"), ffi.new("void *[1]")
    local st = L.ferrotls_dtls_listener_accept(self.h, peer, #peer, datagram, #datagram, now_ms, reply, cap, rl, out)
    if st == -9 then cap = tonumber(rl[0])
    else
      check(st)
      if st == M.REPLY then return "reply", ffi.string(reply, rl[0]) end
      if st == M.NONE then return "drop" end
      return "session", setmetatable({ h = ffi.gc(out[0], L.ferrotls_dtls_free), cfg = self.cfg }, D)
    end
  end
end

return M
