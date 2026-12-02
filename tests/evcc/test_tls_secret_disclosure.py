import asyncio
import ssl
from ipaddress import IPv6Address
from pathlib import Path
from typing import List, Tuple
from unittest.mock import AsyncMock, Mock

import pytest

from iso15118.evcc.transport.tcp_client import TCPClient
from iso15118.evcc.transport.tls_secret_disclosure import TLSMasterSecretDiscloser
from iso15118.shared.network import SDP_MULTICAST_GROUP, SDP_SERVER_PORT


class DummySocket:
    def __init__(self):
        self.payloads: List[Tuple[bytes, Tuple[str, int, int, int]]] = []
        self.bindings: List[Tuple[str, int]] = []

    def setsockopt(self, *_args, **_kwargs):
        return None

    def bind(self, params):
        self.bindings.append(params)

    def sendto(self, payload: bytes, target: Tuple[str, int, int, int]):
        self.payloads.append((payload, target))

    def getsockname(self):
        return ("::", self.bindings[-1][1]) if self.bindings else ("::", 0)

    def close(self):
        """Mirror socket API expected by cleanup."""
        pass


@pytest.mark.parametrize(
    "label",
    [
        "CLIENT_RANDOM",
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
        "SERVER_HANDSHAKE_TRAFFIC_SECRET",
        "CLIENT_TRAFFIC_SECRET_0",
        "SERVER_TRAFFIC_SECRET_0",
        "EXPORTER_SECRET",
    ],
)
def test_discloser_sends_udp_datagrams(monkeypatch, label):
    dummy_socket = DummySocket()
    monkeypatch.setattr(
        "iso15118.evcc.transport.tls_secret_disclosure.socket.socket",
        lambda *args, **kwargs: dummy_socket,
    )
    monkeypatch.setattr(
        "iso15118.evcc.transport.tls_secret_disclosure.socket.if_nametoindex",
        lambda iface: 7,
    )
    monkeypatch.setattr(
        "iso15118.evcc.transport.tls_secret_disclosure.get_udp_disclosure_port",
        lambda: 55000,
    )

    discloser = TLSMasterSecretDiscloser(True, "eth0")
    keylog_path = discloser.keylog_filename
    assert keylog_path is not None

    keylog_file = Path(keylog_path)
    keylog_file.write_text(f"{label} AABBCC DDEEFF\n", encoding="utf-8")

    discloser.disclose_pending()
    assert dummy_socket.payloads == [
        (
            f"{label} AABBCC DDEEFF".encode("ascii"),
            (SDP_MULTICAST_GROUP, SDP_SERVER_PORT, 0, 7),
        )
    ]

    # No new entries -> nothing sent
    discloser.disclose_pending()
    assert len(dummy_socket.payloads) == 1

    with keylog_file.open("a", encoding="utf-8") as stream:
        stream.write("CLIENT_RANDOM 112233 445566\n")

    discloser.disclose_pending()
    assert dummy_socket.payloads[-1] == (
        b"CLIENT_RANDOM 112233 445566",
        (SDP_MULTICAST_GROUP, SDP_SERVER_PORT, 0, 7),
    )

    discloser.cleanup()


@pytest.mark.asyncio
@pytest.mark.parametrize("handshake_fails", [False, True])
async def test_tcp_client_discloses_secrets_after_handshake(monkeypatch, handshake_fails):
    context = Mock()
    discloser = Mock(spec=TLSMasterSecretDiscloser)
    error = ssl.SSLError("handshake failed")
    connection = AsyncMock(
        return_value=(Mock(), Mock()),
        side_effect=error if handshake_fails else None,
    )
    monkeypatch.setattr(
        "iso15118.evcc.transport.tcp_client.get_ssl_context",
        lambda _, **kwargs: context,
    )
    monkeypatch.setattr(
        "iso15118.evcc.transport.tcp_client.asyncio.open_connection", connection
    )

    connect = TCPClient.create(
        IPv6Address("fe80::1"), 15118, asyncio.Queue(), True, "eth0", discloser
    )
    if handshake_fails:
        with pytest.raises(ssl.SSLError) as caught:
            await connect
        assert caught.value is error
    else:
        await connect

    discloser.configure_context.assert_called_once_with(context)
    discloser.disclose_pending.assert_called_once_with()


def test_discloser_disabled_skips_initialisation(monkeypatch):
    def fail_socket(*args, **kwargs):
        raise AssertionError("Socket should not be created when disabled")

    monkeypatch.setattr(
        "iso15118.evcc.transport.tls_secret_disclosure.socket.socket", fail_socket
    )
    monkeypatch.setattr(
        "iso15118.evcc.transport.tls_secret_disclosure.get_udp_disclosure_port",
        lambda: 55000,
    )

    discloser = TLSMasterSecretDiscloser(False, "eth0")
    assert discloser.keylog_filename is None
    discloser.disclose_pending()
