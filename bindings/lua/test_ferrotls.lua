-- Run: scripts/test_lua_binding.sh (LuaJIT). Needs FERROTLS_TEST_PKI and FERROTLS_LIB. STATUS: untested.
package.path = arg[0]:gsub("[^/]*$", "") .. "?.lua;" .. package.path
local ft = require("ferrotls")
local pki = assert(os.getenv("FERROTLS_TEST_PKI"), "FERROTLS_TEST_PKI not set")
local function rd(n) local f = assert(io.open(pki .. "/" .. n, "rb")); local s = f:read("*a"); f:close(); return s end

local failures = 0
local function check(ok, what) print((ok and "ok   " or "FAIL ") .. what); if not ok then failures = failures + 1 end end

local function pump(a, b)
  for _ = 1, 16 do
    local moved = false
    for _, pair in ipairs({ { a, b }, { b, a } }) do
      local o = pair[1]:take_output()
      if #o > 0 then pair[2]:feed(o); pair[2]:advance(); moved = true end
    end
    if not moved then break end
  end
end

local function make(name)
  local roots = ft.roots(); roots:add_pem(rd("ca.pem"))
  local cc = ft.client_config(roots); cc:set_alpn("h2", "http/1.1")
  local sc = ft.server_config(rd("cert.pem"), rd("key.pem")); sc:set_alpn("http/1.1")
  local c, s = ft.client_session(cc, name), ft.server_session(sc)
  c:advance()
  return c, s
end

check(ft.abi_version() == 1 and #ft.version() > 0, "version")
do
  local c, s = make("ferro.test")
  pump(c, s)
  check(not c:handshaking() and not s:handshaking(), "handshake completes")
  check(c:protocol() == "TLS 1.3", "TLS 1.3")
  check(c:alpn() == "http/1.1", "ALPN http/1.1")
  c:write("hello from lua"); pump(c, s)
  local d, st = s:read()
  check(d == "hello from lua" and st == ft.OK, "data client->server")
  c:close_notify(); pump(c, s)
  local _, st2 = s:read()
  check(st2 == ft.CLEAN_EOF, "clean EOF after close_notify")
end
do
  local c, s = make("other.example")
  local ok, err = pcall(pump, c, s)
  check(not ok and type(err) == "table" and err.status < 0, "wrong server name is refused")
end

-- DTLS: both versions, through the stateless listener, over in-memory "datagrams"
for _, v in ipairs({ 13, 12 }) do
  local want = v == 13 and "DTLS 1.3" or "DTLS 1.2"
  local roots = ft.roots(); roots:add_pem(rd("ca.pem"))
  local cc = ft.client_config(roots)
  local sc = ft.server_config(rd("cert.pem"), rd("key.pem"))
  local now, peer = 0, "10.0.0.1:5000"
  local l = ft.dtls_listener(sc, now)
  local c = ft.dtls_client(cc, "ferro.test", v, now)
  local s
  for _ = 1, 40 do
    now = now + 5
    for _, d in ipairs(c:transmit_all()) do
      if s then s:handle_datagram(d, now)
      else
        local kind, x = l:accept(peer, d, now)
        if kind == "reply" then c:handle_datagram(x, now) elseif kind == "session" then s = x end
      end
    end
    if s then for _, d in ipairs(s:transmit_all()) do c:handle_datagram(d, now) end end
  end
  check(s ~= nil and not c:handshaking() and not s:handshaking() and c:protocol() == want, want .. " handshake completes")
  c:write("ping")
  for _, d in ipairs(c:transmit_all()) do s:handle_datagram(d, now) end
  local d, st = s:read()
  check(d == "ping" and st == ft.OK, want .. " data client->server")
  c:close_notify()
  for _, d2 in ipairs(c:transmit_all()) do s:handle_datagram(d2, now) end
  local _, st2 = s:read()
  check(st2 == ft.CLEAN_EOF, want .. " clean EOF")
end
os.exit(failures == 0 and 0 or 1)
