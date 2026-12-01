"""
client.py
=========
Client for the signed DNS simulation.

The client sends a DNS_QUERY with a fresh transaction id and nonce, then only
accepts the answer if dns_crypto.validate_response approves it against a
trusted public-key fingerprint (the trust anchor). The address is never shown
unless every check passes.

Usage:
    python client.py --name www.example.com
    python client.py --name www.example.com --anchor <64-hex-fingerprint>
    python client.py --name www.example.com --public-key server_public.pem

Exit code is 0 for a validated answer and 1 for any error or rejection.
"""

import argparse
import os
import re
import secrets
import socket
import sys

import dns_crypto as dc
from netutil import recv_json, send_json


def load_trust_anchor(fingerprint=None, public_key_path="server_public.pem"):
    """Return the trusted SHA-256 key fingerprint as 64 lower-case hex chars.

    An explicit fingerprint wins; otherwise the fingerprint is computed from a
    trusted public-key PEM file. Raises ValueError if neither is usable.
    """
    if fingerprint is not None:
        anchor = fingerprint.strip().lower()
    else:
        if not os.path.isfile(public_key_path):
            raise ValueError(
                "No trust anchor. Start the server first, or use "
                "--anchor FINGERPRINT or --public-key PATH."
            )
        try:
            public_key = dc.load_public_key(public_key_path)
            anchor = dc.public_key_fingerprint(public_key)
        except (OSError, ValueError, TypeError) as exc:
            raise ValueError(f"Cannot load trusted public key: {exc}") from exc

    if not re.fullmatch(r"[0-9a-f]{64}", anchor):
        raise ValueError("The trust anchor must be a 64-character SHA-256 fingerprint")
    return anchor


def query(host, port, name, record_type, anchor):
    """Send one query and validate the reply. Returns True only if it is valid."""
    # Random per-query values; the server echoes them back so the client can
    # reject misrouted or replayed responses.
    txid = secrets.token_hex(8)
    nonce = secrets.token_hex(16)

    request = {
        "type": "DNS_QUERY",
        "transaction_id": txid,
        "name": name,
        "record_type": record_type,
        "nonce": nonce,
    }

    try:
        with socket.create_connection((host, port), timeout=5) as sock:
            sock.settimeout(5)
            send_json(sock, request)
            response = recv_json(sock)
    except (OSError, ValueError) as exc:
        print(f"[ERROR] Could not complete query: {exc}", file=sys.stderr)
        return False

    # Basic shape checks before the response reaches the cryptographic validator.
    if not isinstance(response, dict):
        print("[REJECTED] Response is not a JSON object", file=sys.stderr)
        return False

    if response.get("type") != "DNS_RESPONSE":
        print("[REJECTED] Unexpected response message type", file=sys.stderr)
        return False

    # Full validation: txid/nonce, question, trust anchor, validity window and
    # signature. Wrong-typed fields in a hostile response may raise, so treat
    # those as a rejection too.
    try:
        ok, reason = dc.validate_response(
            response, anchor, name, record_type, txid, nonce
        )
    except (AttributeError, TypeError, ValueError):
        print("[REJECTED] Malformed response", file=sys.stderr)
        return False

    if not ok:
        # Show the server's own error text (e.g. unknown name) when it sent one.
        if response.get("status") == "ERROR" and isinstance(response.get("error"), str):
            reason = f"server error: {response['error']}"
        print(f"[REJECTED] {name} {record_type}: {reason}", file=sys.stderr)
        return False

    # Display the address only after validation succeeds.
    print(f"[VALID] {name} {record_type} -> {response['address']}")
    return True


def main():
    """Parse arguments, resolve the trust anchor, run the query, return exit code."""
    parser = argparse.ArgumentParser(description="Signed DNS simulation client")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5353)
    parser.add_argument("--name", required=True)
    parser.add_argument("--type", default="A", dest="record_type")

    # At most one trust source; with neither, fall back to server_public.pem.
    trust = parser.add_mutually_exclusive_group()
    trust.add_argument("--anchor", help="Trusted public-key fingerprint")
    trust.add_argument("--public-key", help="Path to a trusted public-key PEM")
    args = parser.parse_args()

    try:
        anchor = load_trust_anchor(
            args.anchor, args.public_key or "server_public.pem"
        )
    except ValueError as exc:
        parser.error(str(exc))

    return 0 if query(
        args.host, args.port, args.name, args.record_type, anchor
    ) else 1


if __name__ == "__main__":
    raise SystemExit(main())