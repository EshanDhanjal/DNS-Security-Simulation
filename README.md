# DNS Security Simulation

CSC154 — Computer System Attacks and Countermeasures

**Team:** Elijah Andrew Shaw and Eshanyadeep Singh Dhanjal

This project simulates an authoritative DNS server that returns digitally signed A records. The client checks the server's public key and verifies each signed answer before displaying an IP address.

This is a **DNSSEC-style teaching simulation**, not a complete implementation of DNSSEC. Signing provides authenticity and integrity; it does not encrypt the DNS record.

## Files

| File | Purpose |
| --- | --- |
| `server.py` | Loads DNS records, signs answers, and serves client queries over TCP. |
| `client.py` | Sends queries and validates answers before displaying an address. |
| `dns_crypto.py` | Creates and loads keys, signs records, and validates responses. |
| `netutil.py` | Sends and receives length-prefixed JSON messages over TCP. |
| `records.json` | DNS records used by the server. |
| `test_offline.py` | Eight offline validation tests. |
| `requirements.txt` | Python dependency. |
| `.gitignore` | Prevents generated key files and local Python files from being committed. |

**Before running:** Rename `client_STARTER.py` to `client.py` and replace its contents with the completed client code.

## How it works

### Keys and trust anchor

The server uses an RSA-2048 private key to sign records. It saves the encrypted private key as `server_private.pem` and the public key as `server_public.pem`.

The client's **trust anchor** is the SHA-256 fingerprint of the server's public key. The client checks that the public key included in a response has this trusted fingerprint. A response signed with an attacker's substituted key fails that check.

For the local demonstration, the client reads `server_public.pem` from the project directory. If the client runs on another computer, provide a public key or fingerprint that you verified through a trusted channel. Do not automatically trust a key just because it arrived in a DNS response.

### Canonical record and signature

The server and client build the same canonical string:

```text
v1|<name>|<record_type>|<rdata>|<key_id>|<inception>|<expiration>
```

The name is lowercased, the record type is uppercased, and surrounding whitespace is removed. `key_id` is the public key's SHA-256 fingerprint. `inception` and `expiration` define the signed answer's validity window.

The server hashes this string with SHA-256 and signs the digest using RSA-PSS. The client reconstructs the string from the response and verifies the signature. Changing the signed address, name, type, key ID, or validity timestamps causes verification to fail.

### Client validation

Before displaying an address, the client checks:

1. The response is a JSON object with the expected message type and a successful status.
2. The response's transaction ID and nonce match the query.
3. The returned name and record type match the query.
4. The returned public key's fingerprint matches the trusted fingerprint.
5. `key_id` matches that public key's fingerprint.
6. The current time is within the signed validity window.
7. The signature verifies over the reconstructed canonical record.

If a check fails, the client prints a rejection or error **without displaying the address**.

### Message framing

The server and client exchange JSON over TCP. Each message starts with a four-byte length followed by the JSON bytes. `netutil.py` implements this framing for both sides.

## Run the project

Run all commands from the extracted `dns-security-simulation` folder. On Windows, use `py` as shown below. If `py` is unavailable, use `python`; on macOS or Linux, you may need `python3`.

### 1. Install the dependency

```powershell
py -m pip install -r requirements.txt
```

### 2. Run the offline tests

```powershell
py test_offline.py
```

The original `test_offline.py` checks eight cases, including a valid signature, a changed record name, a changed IP address, a corrupted signature, an incorrect key, an expired answer, and a mismatched transaction. It should finish with:

```text
ALL TESTS PASSED
```

### 3. Start the server

In one PowerShell window:

```powershell
py server.py
```

On its first run, the server creates `server_private.pem` and `server_public.pem`. It prints the public key's trust-anchor fingerprint and listens on `127.0.0.1:5353`. Leave this window open.

The private key is encrypted on disk. For this local demonstration, the server uses a default password. To choose your own password before starting it, run:

```powershell
$env:DNS_SERVER_PASSWORD = "your-password"
py server.py
```

Use the same password when restarting the server with the existing private key.

### 4. Run the client

Open a **second** PowerShell window in the same project folder:

```powershell
py client.py --name www.example.com
```

The expected result is:

```text
[VALID] www.example.com A -> 192.168.1.10
```

Try an expired answer:

```powershell
py client.py --name stale.example.com
```

It should print `[REJECTED]` with an expiration reason and **no IP address**. You can also try an unknown name:

```powershell
py client.py --name missing.example.com
```

For a client on another machine, specify the server location and an independently verified trust-anchor fingerprint:

```powershell
py client.py --host SERVER_IP --name www.example.com --anchor VERIFIED_FINGERPRINT
```

Alternatively, use `--public-key PATH` with a trusted copy of the server's public key.

## Built-in records

| Name | Address | Behavior |
| --- | --- | --- |
| `www.example.com` | `192.168.1.10` | Valid signed answer. |
| `mail.example.com` | `192.168.1.20` | Valid signed answer. |
| `stale.example.com` | `192.168.1.99` | Deliberately expired signed answer for the rejection demo. |

The server supports A records. Unknown names and unsupported record types receive an error response.

## Security limits

- The transaction ID and nonce are **not signed**. Matching them rejects an unchanged response captured from a different query, but an active attacker can replace those two fields on an **unexpired** signed answer and replay its original address. Normal answers expire after 300 seconds. Do not describe this as complete replay prevention.
- The response's `ttl` is not signed and is not used by the client to make a security decision.
- The client must obtain its trusted public key or fingerprint through a trusted channel.
- This simulation does not implement the complete DNSSEC wire format or delegation chain, and it does not provide confidentiality or encryption.
- Never commit or include `*.pem` key files or passwords in a submission ZIP. `.gitignore` excludes PEM files from Git, but you must also exclude them when making a ZIP manually.