# aioquic echo server (an independent QUIC stack) for scripts/interop_real_quic.sh. Dev-only.
import asyncio, sys
from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import HandshakeCompleted, StreamDataReceived
from aioquic.quic.packet import QuicProtocolVersion

host, port, cert, key, alpn, ver = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]

class Echo(QuicConnectionProtocol):
    def quic_event_received(self, event):
        if isinstance(event, HandshakeCompleted):
            print("AIOQUIC-SERVER handshake alpn=%s" % event.alpn_protocol, flush=True)
        if isinstance(event, StreamDataReceived):
            print("AIOQUIC-SERVER stream %r" % event.data, flush=True)
            self._quic.send_stream_data(event.stream_id, event.data, end_stream=event.end_stream)
            self.transmit()

async def main():
    versions = [QuicProtocolVersion.VERSION_2, QuicProtocolVersion.VERSION_1] if ver == "v2" else [QuicProtocolVersion.VERSION_1]
    cfg = QuicConfiguration(is_client=False, alpn_protocols=[alpn], supported_versions=versions)
    cfg.load_cert_chain(cert, key)
    await serve(host, port, configuration=cfg, create_protocol=Echo)
    print("LISTENING", flush=True)
    await asyncio.sleep(25)

asyncio.run(main())
