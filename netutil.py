"""
netutil.py
==========
Length-delimited JSON framing over TCP, shared by the server and the client.

Each message is sent as:
    [ 4-byte big-endian unsigned length ][ UTF-8 JSON payload ]

This avoids the "where does one message end" problem on a TCP stream. Both the
server and the client MUST use these helpers so their framing matches.
"""

import json
import struct

_HEADER = struct.Struct(">I")      # 4-byte unsigned big-endian length prefix
MAX_MESSAGE = 1 << 20              # 1 MiB cap, guards against bad/huge frames


def _recv_exactly(sock, n: int) -> bytes:
    """Read exactly n bytes from sock, or raise ConnectionError if it closes."""
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("connection closed while reading")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def send_json(sock, obj: dict) -> None:
    """Serialize obj to JSON and send it as one length-delimited frame."""
    payload = json.dumps(obj).encode("utf-8")
    if len(payload) > MAX_MESSAGE:
        raise ValueError("message too large to send")
    sock.sendall(_HEADER.pack(len(payload)) + payload)


def recv_json(sock) -> dict:
    """Read one length-delimited frame and parse it as JSON."""
    (length,) = _HEADER.unpack(_recv_exactly(sock, _HEADER.size))
    if length > MAX_MESSAGE:
        raise ValueError("declared message length exceeds limit")
    payload = _recv_exactly(sock, length)
    return json.loads(payload.decode("utf-8"))
