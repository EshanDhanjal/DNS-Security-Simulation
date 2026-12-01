"""
test_offline.py
===============
Offline validation tests (no networking), required by the project:

    "Before networking is added, students must test valid signatures,
     modified records, modified IP addresses, incorrect keys, and
     corrupted signatures."

Each test builds a full DNS_RESPONSE in memory, optionally tampers with it,
then runs the real client validator dns_crypto.validate_response and checks
that it ACCEPTS the honest response and REJECTS every attack.

Run:
    python test_offline.py
Exit code is 0 only if every test behaves as expected.
"""

import time
import base64

import dns_crypto as dc


def make_response(private_key, public_key, name, rtype, rdata,
                  txid, nonce, valid_seconds=300, inception=None):
    """Assemble a complete DNS_RESPONSE dict the way the server would."""
    answer = dc.build_signed_answer(
        private_key, public_key, name, rtype, rdata,
        ttl=300, valid_seconds=valid_seconds, inception=inception,
    )
    return {
        "type": "DNS_RESPONSE",
        "transaction_id": txid,
        "nonce": nonce,
        "status": "SUCCESS",
        **answer,
    }


def main():
    # Legitimate server key pair and an unrelated "attacker" key pair.
    server_priv, server_pub = dc.generate_keypair("test_server", b"pw-server")
    attacker_priv, attacker_pub = dc.generate_keypair("test_attacker", b"pw-attacker")

    anchor = dc.public_key_fingerprint(server_pub)   # client's trust anchor
    txid, nonce = "tx-0001", "nonce-abcdef"
    name, rtype, rdata = "www.example.com", "A", "192.168.1.10"

    results = []

    def check(label, response, expect_ok, *, anchor=anchor,
              exp_name=name, exp_type=rtype, txid=txid, nonce=nonce):
        ok, reason = dc.validate_response(
            response, anchor, exp_name, exp_type, txid, nonce)
        passed = (ok == expect_ok)
        results.append((label, passed, ok, reason))

    # 1. Honest response -> must be ACCEPTED
    good = make_response(server_priv, server_pub, name, rtype, rdata, txid, nonce)
    check("valid signature accepted", good, True)

    # 2. Modified record name -> REJECTED
    bad = dict(make_response(server_priv, server_pub, name, rtype, rdata, txid, nonce))
    bad["name"] = "evil.example.com"
    check("modified record name rejected", bad, False)

    # 3. Modified IP address -> REJECTED
    bad = dict(make_response(server_priv, server_pub, name, rtype, rdata, txid, nonce))
    bad["address"] = "6.6.6.6"
    check("modified IP address rejected", bad, False)

    # 4. Corrupted signature (flip one byte) -> REJECTED
    bad = dict(make_response(server_priv, server_pub, name, rtype, rdata, txid, nonce))
    raw = bytearray(base64.b64decode(bad["signature"]))
    raw[0] ^= 0x01
    bad["signature"] = base64.b64encode(bytes(raw)).decode()
    check("corrupted signature rejected", bad, False)

    # 5. Key substitution: attacker re-signs with their own key and ships their
    #    own public key. Fingerprint will not match the trust anchor -> REJECTED
    bad = make_response(attacker_priv, attacker_pub, name, rtype, rdata, txid, nonce)
    check("key substitution rejected", bad, False)

    # 6. Wrong trust anchor on the client side (incorrect key) -> REJECTED
    good2 = make_response(server_priv, server_pub, name, rtype, rdata, txid, nonce)
    check("incorrect client trust anchor rejected", good2, False,
          anchor=dc.public_key_fingerprint(attacker_pub))

    # 7. Stale / expired validity window -> REJECTED
    stale = make_response(server_priv, server_pub, name, rtype, rdata, txid, nonce,
                          valid_seconds=1800, inception=int(time.time()) - 3600)
    check("stale (expired) response rejected", stale, False)

    # 8. Replay with a mismatched transaction id / nonce -> REJECTED
    replay = make_response(server_priv, server_pub, name, rtype, rdata,
                           "tx-OTHER", "nonce-OTHER")
    check("txid/nonce mismatch rejected", replay, False)

    # ---- report ----
    print("\nOffline validation tests")
    print("-" * 60)
    all_passed = True
    for label, passed, ok, reason in results:
        status = "PASS" if passed else "FAIL"
        verdict = "accepted" if ok else f"rejected ({reason})"
        print(f"  [{status}] {label:<38} -> {verdict}")
        all_passed = all_passed and passed
    print("-" * 60)
    print("ALL TESTS PASSED" if all_passed else "SOME TESTS FAILED")
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
