"""
server.py
=========
Authoritative DNS server for the DNS Security Simulation.

Responsibilities (per the project "Server tasks"):
  * generate / load / save the RSA signing key pair, export the public key,
    and compute the key fingerprint (trust-anchor value)
  * load the local DNS records
  * on each query: identify the name + record type, build a canonical record,
    sign it, and return a signed DNS_RESPONSE
  * return clear documented errors for unknown names / unsupported types
  * log queries and responses WITHOUT ever exposing the private key

Message framing: length-delimited JSON (see netutil.py).

Usage:
    python server.py                 # listen on 127.0.0.1:5353
    python server.py --host 0.0.0.0 --port 5353
    python server.py --records records.json

The server password for the encrypted private key is read from the environment
variable DNS_SERVER_PASSWORD, or defaults to a demo value (see README).

Built-in test fixture: querying "stale.example.com" returns a signature whose
validity window is already in the past, so the client can demonstrate stale
detection without any replay tooling.
"""

import os
import sys
import json
import time
import socket
import argparse
import threading

import dns_crypto as dc
from netutil import send_json, recv_json

SUPPORTED_TYPES = {"A"}
KEY_PREFIX = "server"
DEFAULT_PASSWORD = b"demo-server-password"   # overridden by DNS_SERVER_PASSWORD


def log(msg: str) -> None:
    """Timestamped stdout log. Never called with key material."""
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def load_or_create_keys(password: bytes):
    """Load the server key pair if present, otherwise generate and save it."""
    priv_path = f"{KEY_PREFIX}_private.pem"
    pub_path = f"{KEY_PREFIX}_public.pem"
    if os.path.exists(priv_path) and os.path.exists(pub_path):
        private_key = dc.load_private_key(priv_path, password)
        public_key = dc.load_public_key(pub_path)
        log(f"Loaded existing key pair from {priv_path} / {pub_path}")
    else:
        private_key, public_key = dc.generate_keypair(KEY_PREFIX, password)
        log(f"Generated new key pair -> {priv_path} / {pub_path}")
    return private_key, public_key


def load_records(path: str) -> dict:
    """Load the zone file (JSON). Names are normalized to lower-case."""
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    return {name.strip().lower(): types for name, types in raw.items()}


def build_response(query: dict, records: dict, private_key, public_key) -> dict:
    """Turn a validated query into a signed response or a documented error."""
    txid = query.get("transaction_id")
    nonce = query.get("nonce")
    name = (query.get("name") or "").strip().lower()
    rtype = (query.get("record_type") or "").strip().upper()

    base = {
        "type": "DNS_RESPONSE",
        "transaction_id": txid,   # echoed for matching (NOT signed)
        "nonce": nonce,           # echoed for anti-replay (NOT signed)
        "name": query.get("name"),
        "record_type": query.get("record_type"),
    }

    # Unsupported record type
    if rtype not in SUPPORTED_TYPES:
        return {**base, "status": "ERROR",
                "error": f"unsupported record type: {rtype!r}"}

    # Unknown name
    if name not in records or rtype not in records[name]:
        return {**base, "status": "ERROR",
                "error": f"no {rtype} record for {name!r}"}

    rdata = records[name][rtype]

    # Built-in stale fixture: sign with a validity window already in the past.
    if name == "stale.example.com":
        inception = int(time.time()) - 3600     # started an hour ago
        answer = dc.build_signed_answer(
            private_key, public_key, query.get("name"), rtype, rdata,
            ttl=300, valid_seconds=1800, inception=inception,   # expired 30m ago
        )
    else:
        answer = dc.build_signed_answer(
            private_key, public_key, query.get("name"), rtype, rdata,
            ttl=300, valid_seconds=300,
        )

    return {**base, **answer, "status": "SUCCESS"}


def handle_client(conn: socket.socket, addr, records, private_key, public_key):
    """Serve one client connection (one query/response)."""
    with conn:
        try:
            query = recv_json(conn)
        except (ConnectionError, ValueError) as exc:
            log(f"{addr} - bad/short request: {exc}")
            return

        if query.get("type") != "DNS_QUERY":
            log(f"{addr} - ignoring non-query message type={query.get('type')!r}")
            send_json(conn, {"type": "DNS_RESPONSE", "status": "ERROR",
                             "error": "expected a DNS_QUERY message"})
            return

        log(f"QUERY  from {addr} txid={query.get('transaction_id')} "
            f"name={query.get('name')!r} type={query.get('record_type')!r}")

        response = build_response(query, records, private_key, public_key)
        send_json(conn, response)

        log(f"RESPONSE to {addr} txid={response.get('transaction_id')} "
            f"status={response.get('status')}")


def main():
    """Load keys and records, then serve each client connection on its own thread."""
    parser = argparse.ArgumentParser(description="Authoritative signed-DNS server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5353)
    parser.add_argument("--records", default="records.json")
    args = parser.parse_args()

    password = os.environ.get("DNS_SERVER_PASSWORD", "").encode() or DEFAULT_PASSWORD

    private_key, public_key = load_or_create_keys(password)
    fingerprint = dc.public_key_fingerprint(public_key)
    records = load_records(args.records)

    log(f"Loaded {len(records)} record name(s) from {args.records}")
    log("Trust anchor (configure the client with this fingerprint):")
    log(f"    {fingerprint}")
    log(f"Public key available at {KEY_PREFIX}_public.pem")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        # Allow quick restarts without waiting for the port to leave TIME_WAIT.
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((args.host, args.port))
        srv.listen(16)
        log(f"Listening on {args.host}:{args.port}  (Ctrl+C to stop)")
        try:
            while True:
                conn, addr = srv.accept()
                # Daemon threads so a stuck client cannot block Ctrl+C shutdown.
                t = threading.Thread(
                    target=handle_client,
                    args=(conn, addr, records, private_key, public_key),
                    daemon=True,
                )
                t.start()
        except KeyboardInterrupt:
            log("Shutting down.")


if __name__ == "__main__":
    sys.exit(main())
