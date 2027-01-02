# aioquic client (an independent QUIC stack, driven through its sans-IO QuicConnection so it needs no IPv6) for
# scripts/interop_real_quic.sh. Certificate checking is off on THIS side only (the aioquic client is the peer, not the code
# under test). Dev-only.
import socket, ssl, sys, time
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import HandshakeCompleted, StreamDataReceived, ConnectionTerminated
from aioquic.quic.packet import QuicProtocolVersion

host, port, name, alpn, ver = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
cfg = QuicConfiguration(is_client=True, alpn_protocols=[alpn], verify_mode=ssl.CERT_NONE, server_name=name)
if ver == "v2":
    cfg.original_version = QuicProtocolVersion.VERSION_2
q = QuicConnection(configuration=cfg)
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(0.05)
addr = (host, port)
q.connect(addr, now=time.time())
sent = False
deadline = time.time() + 15
def flush():
    for data, a in q.datagrams_to_send(now=time.time()):
        sock.sendto(data, a)
flush()
while time.time() < deadline:
    try:
        data, a = sock.recvfrom(2048)
        q.receive_datagram(data, a, now=time.time())
    except socket.timeout:
        pass
    t = q.get_timer()
    if t is not None and t <= time.time():
        q.handle_timer(now=time.time())
    while (ev := q.next_event()) is not None:
        if isinstance(ev, HandshakeCompleted):
            print("AIOQUIC-CLIENT handshake alpn=%s" % ev.alpn_protocol, flush=True)
            sid = q.get_next_available_stream_id()
            q.send_stream_data(sid, b"hello from aioquic", end_stream=True)
        elif isinstance(ev, StreamDataReceived):
            print("AIOQUIC-CLIENT echo %r" % ev.data, flush=True)
            if ev.end_stream:
                deadline = 0
        elif isinstance(ev, ConnectionTerminated):
            print("AIOQUIC-CLIENT terminated %s %s" % (hex(ev.error_code), ev.reason_phrase), flush=True)
            deadline = 0
    flush()
