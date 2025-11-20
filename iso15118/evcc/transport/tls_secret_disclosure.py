import atexit
import logging
import os
import socket
import struct
import tempfile
from pathlib import Path
from ssl import SSLContext
from threading import Lock
from typing import List, Optional

from iso15118.shared.network import (
    SDP_MULTICAST_GROUP,
    SDP_SERVER_PORT,
    get_udp_disclosure_port,
)

logger = logging.getLogger(__name__)


class TLSMasterSecretDiscloser:
    """
    Provides a lightweight transport for TLS master secrets that are written by
    OpenSSL into a key log file. The file is read and each entry is forwarded as
    a UDP datagram so tools such as the dSPACE Wireshark plugin can decrypt the
    captured session.
    """

    def __init__(self, enabled: bool, iface: Optional[str]):
        self.enabled = enabled
        self._iface = iface
        self._keylog_path: Optional[Path] = None
        self._cursor = 0
        self._sock: Optional[socket.socket] = None
        self._warned = False
        self._lock = Lock()
        self._scope_id = 0
        self._source_port = 0

        if self.enabled:
            fd, path = tempfile.mkstemp(prefix="iso15118_evcc_tls_", text=True)
            os.close(fd)
            self._keylog_path = Path(path)
            self._sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            ttl = struct.pack("@i", 1)
            self._sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, ttl)
            if self._iface:
                try:
                    self._scope_id = socket.if_nametoindex(self._iface)
                    self._sock.setsockopt(
                        socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, self._scope_id
                    )
                except OSError as exc:
                    logger.warning(
                        "Unable to configure multicast interface %s (%s)",
                        self._iface,
                        exc,
                    )
            self._bind_source_port()
            atexit.register(self.cleanup)

    @property
    def keylog_filename(self) -> Optional[str]:
        if self._keylog_path:
            return str(self._keylog_path)
        return None

    def configure_context(self, context: SSLContext) -> None:
        """
        Registers the generated key log file with the SSLContext before the
        handshake starts.
        """
        if not self.enabled or not self.keylog_filename:
            return

        try:
            context.keylog_filename = self.keylog_filename
        except AttributeError:
            logger.warning(
                "Current Python runtime does not expose TLS key logging support. "
                "TLS master secret disclosure will stay disabled."
            )

    def disclose_pending(self) -> None:
        """
        Reads any new entries from the key log file and broadcasts them via UDP.
        """
        if not self.enabled or not self._keylog_path or not self._keylog_path.exists():
            return

        lines: List[str] = []
        with self._lock:
            with self._keylog_path.open("r", encoding="utf-8") as keylog:
                keylog.seek(self._cursor)
                lines = keylog.readlines()
                self._cursor = keylog.tell()

        for line in lines:
            payload = line.rstrip("\r\n")
            if payload:
                self._send(payload)

    def cleanup(self) -> None:
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

        if self._keylog_path and self._keylog_path.exists():
            try:
                self._keylog_path.unlink()
            except OSError:
                pass
            self._keylog_path = None

    def _send(self, payload: str) -> None:
        if not self._sock:
            return

        target = (SDP_MULTICAST_GROUP, SDP_SERVER_PORT, 0, self._scope_id)
        try:
            self._sock.sendto(payload.encode("ascii"), target)
        except (OSError, UnicodeEncodeError) as exc:
            if not self._warned:
                logger.warning(
                    "Unable to send TLS master secret disclosure to %s (%s)",
                    target,
                    exc,
                )
                self._warned = True

    def _bind_source_port(self) -> None:
        if not self._sock:
            return

        for _ in range(5):
            candidate = get_udp_disclosure_port()
            try:
                self._sock.bind(("::", candidate))
                self._source_port = candidate
                logger.debug(
                    "TLS master secret disclosure socket bound to UDP port %s",
                    candidate,
                )
                return
            except OSError:
                continue

        try:
            self._sock.bind(("::", 0))
            self._source_port = self._sock.getsockname()[1]
            logger.warning(
                "Falling back to OS-assigned UDP port %s for TLS disclosure",
                self._source_port,
            )
        except OSError as exc:
            logger.warning(
                "Unable to bind TLS disclosure socket to ephemeral port (%s)", exc
            )
