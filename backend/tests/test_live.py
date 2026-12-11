"""Real capture on the loopback interface. Skipped automatically when the process lacks CAP_NET_RAW / root."""
import asyncio, socket, sys, threading
import pytest
from conftest import by_name

def _can_capture():
    if not sys.platform.startswith("linux"):
        return False
    try:
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)).close()
        return True
    except OSError:
        return False

pytestmark = pytest.mark.skipif(not _can_capture(), reason="needs Linux AF_PACKET (root or CAP_NET_RAW)")


async def test_live_loopback_capture_detects_real_traffic(hub):
    from app.sources.live import LiveInterfaceSource
    await hub.start()
    await hub.set_source(LiveInterfaceSource("lo"))
    await asyncio.sleep(2)
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen()
    def serve():
        c, _ = srv.accept(); c.recv(200); c.sendall(b"HTTP/1.1 200 OK\r\n\r\nhi"); c.close()
    threading.Thread(target=serve, daemon=True).start()
    cl = socket.create_connection(("127.0.0.1", srv.getsockname()[1]))
    cl.sendall(b"GET /x?id=1 UNION SELECT 1 HTTP/1.1\r\nHost: t\r\nUser-Agent: sqlmap/1\r\n\r\n"); cl.recv(100); cl.close()
    await asyncio.sleep(2)
    try:
        assert hub.source.kind == "live" and not hub.warning
        assert sum(1 for p in hub.packets if p.proto == "HTTP" and p.meta["http_method"] == "GET") == 1   # no loopback duplicates
        assert by_name(hub, "SQL injection") and by_name(hub, "scanner user-agent")
    finally:
        await hub.stop()
