# 🛡️ CryptoMessenger — Comprehensive Technical Documentation

> A hybrid-encrypted, peer-to-peer terminal messenger built entirely on OpenSSL subprocess calls and Python sockets.

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [File Structure](#2-file-structure)
3. [Theoretical Foundations](#3-theoretical-foundations)
   - 3.1 [SHA-256 Hash Function](#31-sha-256-hash-function)
   - 3.2 [AES-128-CBC Symmetric Encryption](#32-aes-128-cbc-symmetric-encryption)
   - 3.3 [Diffie-Hellman Key Exchange](#33-diffie-hellman-key-exchange)
   - 3.4 [Hash-Based ElGamal Public-Key Encryption](#34-hash-based-elgamal-public-key-encryption)
   - 3.5 [RSA Hash-Then-Sign Digital Signatures](#35-rsa-hash-then-sign-digital-signatures)
   - 3.6 [Hybrid Cryptography](#36-hybrid-cryptography)
4. [Code Deep-Dive: `openssl_crypto.py`](#4-code-deep-dive-openssl_cryptopy)
   - 4.1 [AES-128-CBC Encrypt](#41-aes-128-cbc-encrypt)
   - 4.2 [AES-128-CBC Decrypt](#42-aes-128-cbc-decrypt)
   - 4.3 [ElGamal Encrypt](#43-elgamal-encrypt)
   - 4.4 [ElGamal Decrypt](#44-elgamal-decrypt)
   - 4.5 [RSA Sign](#45-rsa-sign)
   - 4.6 [RSA Verify](#46-rsa-verify)
   - 4.7 [Top-Level `encrypt_message`](#47-top-level-encrypt_message)
   - 4.8 [Top-Level `decrypt_message`](#48-top-level-decrypt_message)
5. [Code Deep-Dive: `setup_keys.py`](#5-code-deep-dive-setup_keyspy)
6. [Code Deep-Dive: `Server/peer.py` & `Client/peer.py`](#6-code-deep-dive-serverpeery--clientpeery)
   - 6.1 [Length-Prefixed Framing](#61-length-prefixed-framing)
   - 6.2 [The Peer Class](#62-the-peer-class)
   - 6.3 [Send Loop](#63-send-loop)
   - 6.4 [Receive Loop](#64-receive-loop)
7. [The Message Packet Format](#7-the-message-packet-format)
8. [Full Lifecycle of a Message](#8-full-lifecycle-of-a-message)
9. [Key Management Strategy](#9-key-management-strategy)
10. [Code Correctness Analysis](#10-code-correctness-analysis)
    - 10.1 [Verified Correct](#101-verified-correct)
    - 10.2 [Bugs & Issues Found](#102-bugs--issues-found)
    - 10.3 [Security Observations](#103-security-observations)
11. [Setup & Execution Guide](#11-setup--execution-guide)
12. [Summary Table of Cryptographic Primitives](#12-summary-table-of-cryptographic-primitives)

---

## 1. Project Overview

CryptoMessenger is a **two-party, terminal-based encrypted messaging system**. Every message is protected by a four-layer cryptographic suite before it leaves the sender's machine:

| Layer | Primitive | Role |
|---|---|---|
| (a) | Hash-based ElGamal over DH | Asymmetric encryption of the session AES key |
| (b) | AES-128-CBC | Symmetric encryption of the message body |
| (c) | RSA SHA-256 hash-then-sign | Authenticity and integrity of the whole packet |
| (d) | SHA-256 | Hash function used internally by (a) and (c) |

All cryptographic operations are delegated to the system's **OpenSSL binary** via `subprocess`, meaning no pure-Python crypto library is used. This makes the implementation auditable against a well-known, battle-tested reference.

---

## 2. File Structure

```
CryptoMessenger/
│
├── openssl_crypto.py          ← Core cryptographic engine
├── setup_keys.py              ← One-time key generation utility
│
├── Server/
│   ├── peer.py                ← Server-side Peer class (networking + crypto glue)
│   └── alt_run_server.py      ← Entry point for the server
│
└── Client/
    ├── peer.py                ← Client-side Peer class (networking + crypto glue)
    └── alt_run_client.py      ← Entry point for the client
```

**Keys directory** (created by `setup_keys.py`, then copied into both `Server/` and `Client/`):

```
Keys/
├── dhparam.pem              ← Shared DH parameters (2048-bit safe prime)
├── server_dh_private.pem    ← Server's DH private key (secret)
├── server_dh_public.pem     ← Server's DH public key (shared)
├── client_dh_private.pem    ← Client's DH private key (secret)
├── client_dh_public.pem     ← Client's DH public key (shared)
├── server_rsa_private.pem   ← Server's RSA private key (secret)
├── server_rsa_public.pem    ← Server's RSA public key (shared)
├── client_rsa_private.pem   ← Client's RSA private key (secret)
└── client_rsa_public.pem    ← Client's RSA public key (shared)
```

---

## 3. Theoretical Foundations

### 3.1 SHA-256 Hash Function

SHA-256 is a cryptographic hash function from the SHA-2 family. It takes an input of arbitrary length and produces a fixed 256-bit (32-byte) output called the **digest** or **hash**.

Key properties:
- **Deterministic**: Same input always gives the same output.
- **Pre-image resistance**: Given a hash `H`, it is computationally infeasible to find an input `m` such that `SHA256(m) = H`.
- **Collision resistance**: It is infeasible to find two distinct inputs `m1 ≠ m2` where `SHA256(m1) = SHA256(m2)`.
- **Avalanche effect**: A single-bit change in input completely changes the output.

In this project SHA-256 is used in **two places**: (1) inside ElGamal to derive a key-masking value from the DH shared secret, and (2) inside RSA signing to hash the payload before applying the RSA private key.

### 3.2 AES-128-CBC Symmetric Encryption

**AES (Advanced Encryption Standard)** is the symmetric block cipher approved by NIST. It operates on 128-bit (16-byte) blocks.

**CBC (Cipher Block Chaining)** mode chains blocks together:

```
Ciphertext_i = AES_Encrypt(Plaintext_i XOR Ciphertext_{i-1})
```

- The first block is XORed with a random **Initialization Vector (IV)** instead of a previous ciphertext block.
- This means **identical plaintext blocks produce different ciphertext blocks**, defeating pattern analysis.
- The IV is not secret — it is transmitted alongside the ciphertext — but it must be **unpredictable (random)** to maintain semantic security.

The `-nosalt` flag used in this project is **correct**: salting is a technique to protect *password-derived* keys from dictionary attacks. Here the AES key is a freshly generated 128-bit random value, so adding a salt would be pointless and would complicate decryption.

**PKCS#7 padding** is applied automatically by OpenSSL to make plaintext fit into whole 16-byte blocks.

### 3.3 Diffie-Hellman Key Exchange

The DH group is defined by two public parameters: a large prime `p` and a generator `g`. The discrete logarithm problem — finding `x` given `g^x mod p` — is computationally hard for large primes, which is the security foundation.

- **Party A** (private: `a`) publishes `A = g^a mod p`
- **Party B** (private: `b`) publishes `B = g^b mod p`
- **Shared secret**: `S = A^b mod p = B^a mod p = g^(ab) mod p`

Both parties compute the same secret without ever transmitting it. An eavesdropper who sees `A` and `B` cannot compute `S` without solving the discrete log problem.

OpenSSL's `dhparam -out dhparam.pem 2048` generates a 2048-bit **safe prime** `p` (where `(p-1)/2` is also prime), which resists various sub-group attacks.

### 3.4 Hash-Based ElGamal Public-Key Encryption

Classic ElGamal encryption works directly in the group (XOR with `g^(ab) mod p` interpreted as an integer). Hash-based ElGamal instead passes the shared secret through a hash function first, producing a uniform, fixed-length key-masking value. This is more robust and avoids subtle algebraic weaknesses.

**Key generation** (done once, in `setup_keys.py`):
- Choose private key `b` (random integer).
- Publish `B = g^b mod p`.

**Encryption** (per-message ephemeral):
```
r         ← random (ephemeral private key)
c1        = g^r mod p          (ephemeral public key, sent to receiver)
S         = B^r mod p          (shared secret)
mask      = SHA256(S)[0:16]    (first 16 bytes of hash)
c2        = mask XOR aes_key   (masked AES key, sent to receiver)
```

**Decryption**:
```
S         = c1^b mod p         (same shared secret: (g^r)^b = (g^b)^r)
mask      = SHA256(S)[0:16]
aes_key   = mask XOR c2
```

The security relies on:
1. The Computational DH assumption (finding `S` from `c1` and `B` is hard).
2. The random oracle behaviour of SHA-256 (the mask looks like random bytes).

Since a fresh `r` is generated **per message**, even if one session key is compromised, past sessions remain secure. This is **Perfect Forward Secrecy** for the key encapsulation component.

### 3.5 RSA Hash-Then-Sign Digital Signatures

RSA signing uses a key pair: a private key for signing and a public key for verification.

**Hash-then-sign** is the standard secure RSA signing workflow:
```
hash = SHA256(data)
sig  = RSA_private_key_operation(hash)
```

**Verification**:
```
hash_claimed = RSA_public_key_operation(sig)
hash_actual  = SHA256(data)
valid        = (hash_claimed == hash_actual)
```

This provides two security guarantees:
- **Authenticity**: Only the holder of the RSA private key could have produced the signature.
- **Integrity**: If even one bit of the signed data changes, `SHA256(data)` changes completely, and verification fails.

In this project the **signed payload** is the concatenation `c1 || c2 || iv || ct`, which covers every encrypted component. This means tampering with any part of the ciphertext will be detected.

OpenSSL's `dgst -sha256 -sign` uses RSASSA-PKCS1-v1_5 padding internally, which is a well-standardised scheme.

### 3.6 Hybrid Cryptography

Neither pure asymmetric encryption nor pure symmetric encryption alone is ideal for messaging:

| Approach | Speed | Key exchange | Data size limit |
|---|---|---|---|
| Pure symmetric (AES) | Very fast | Requires pre-shared secret | None |
| Pure asymmetric (RSA/ElGamal) | Slow | No pre-sharing needed | Strictly limited |

**Hybrid encryption** combines both:
1. Generate a random symmetric key (AES key) for each message.
2. Encrypt the **message** with the fast symmetric cipher (AES).
3. Encrypt the **AES key** with the slow asymmetric cipher (ElGamal).
4. Send both encrypted AES key and encrypted message together.

The receiver reverses the process: recover the AES key with ElGamal, then decrypt the message with AES.

This pattern is used by TLS, PGP, Signal, and virtually every real-world secure messaging system.

---

## 4. Code Deep-Dive: `openssl_crypto.py`

This file is the heart of the project. All six functions wrap `openssl` CLI commands using Python's `subprocess` module, passing binary data through temporary files.

### 4.1 AES-128-CBC Encrypt

```python
def aes_128_cbc_encrypt(key_bytes: bytes, plaintext: bytes) -> tuple:
```

**What it does:**
1. Generates a cryptographically random 16-byte IV using `os.urandom(16)`.
2. Writes `plaintext` to a temp file.
3. Calls:
   ```
   openssl enc -aes-128-cbc -in <pt> -out <ct> -K <hex_key> -iv <hex_iv> -nosalt
   ```
4. Reads and returns `(iv_bytes, ciphertext_bytes)`.
5. Deletes both temp files in a `finally` block (guaranteed cleanup).

**Correctness:** ✅ Correct. The IV is random per call. The `-nosalt` flag is appropriate since the key is random (not password-derived). The `try/finally` guarantees temp file cleanup even on exceptions.

**Key design choices:**
- `-K` and `-iv` accept hexadecimal strings — the `.hex()` conversion handles this correctly.
- `os.urandom` uses the OS's CSPRNG (cryptographically secure pseudo-random number generator), which is appropriate for IV generation.

### 4.2 AES-128-CBC Decrypt

```python
def aes_128_cbc_decrypt(key_bytes: bytes, iv_bytes: bytes, ciphertext: bytes) -> bytes:
```

**What it does:** Mirrors encryption, calling `openssl enc -d -aes-128-cbc ...` with the same key and IV.

**Correctness:** ✅ Correct. The `-d` flag enables decryption mode. PKCS#7 padding is stripped automatically by OpenSSL.

### 4.3 ElGamal Encrypt

```python
def elgamal_encrypt(receiver_dh_pub_path: str, dh_param_path: str) -> tuple:
```

**What it does:**
1. Creates a temporary directory.
2. Generates an ephemeral DH keypair `(r, g^r mod p)`:
   ```
   openssl genpkey -paramfile dhparam.pem -out ephem_priv.pem
   openssl pkey -in ephem_priv.pem -pubout -out ephem_pub.pem
   ```
3. Derives the shared secret `S = B^r mod p`:
   ```
   openssl pkeyutl -derive -inkey ephem_priv.pem -peerkey receiver_pub.pem -out shared.bin
   ```
4. Computes `mask = SHA256(S)[0:16]`.
5. Generates a random `aes_key = os.urandom(16)`.
6. Computes `c2 = mask XOR aes_key`.
7. Returns `(c1_bytes, c2_bytes, aes_key)`.

The entire temp directory (including the sensitive ephemeral private key) is deleted when the `with tempfile.TemporaryDirectory()` context exits.

**Correctness:** ✅ Correct. The `pkeyutl -derive` command computes the DH shared secret between the ephemeral private key `r` and the receiver's public key `B`, yielding `B^r mod p` as required.

### 4.4 ElGamal Decrypt

```python
def elgamal_decrypt(c1_bytes: bytes, c2_bytes: bytes, receiver_dh_priv_path: str) -> bytes:
```

**What it does:**
1. Writes `c1_bytes` (the sender's ephemeral public key PEM) to a temp file.
2. Derives the shared secret `S = c1^b mod p`:
   ```
   openssl pkeyutl -derive -inkey receiver_priv.pem -peerkey c1_pub.pem -out shared.bin
   ```
3. Computes `mask = SHA256(S)[0:16]`.
4. Returns `aes_key = mask XOR c2`.

**Correctness:** ✅ Correct. The DH shared secret property `(g^r)^b = (g^b)^r` means both `elgamal_encrypt` and `elgamal_decrypt` compute the same `S`, so the same mask is produced and the XOR yields back the original AES key.

### 4.5 RSA Sign

```python
def rsa_sign(private_key_path: str, data: bytes) -> bytes:
```

**What it does:**
1. Writes `data` to a temp file.
2. Calls:
   ```
   openssl dgst -sha256 -sign private_key.pem -out sig.bin data.bin
   ```
3. Returns the signature bytes.

**Correctness:** ✅ Correct. `openssl dgst -sha256 -sign` computes `SHA256(data)` and signs it with RSASSA-PKCS1-v1_5 padding in one command.

### 4.6 RSA Verify

```python
def rsa_verify(public_key_path: str, data: bytes, signature: bytes) -> bool:
```

**What it does:**
1. Writes `data` and `signature` to temp files.
2. Calls:
   ```
   openssl dgst -sha256 -verify public_key.pem -signature sig.bin data.bin
   ```
3. Returns `True` if the exit code is `0`, `False` otherwise.

Note: unlike most other functions, this does **not** use `check=True` — it captures the return code instead, since a failed verification is a normal (non-exceptional) outcome.

**Correctness:** ✅ Correct. OpenSSL exits with code `0` on successful verification and non-zero on failure.

### 4.7 Top-Level `encrypt_message`

```python
def encrypt_message(plaintext, receiver_dh_pub_path, dh_param_path, sender_rsa_priv_path) -> bytes:
```

**Pipeline:**
```
plaintext (str)
    │
    ├─[1]─ elgamal_encrypt(receiver DH pub, dhparam)
    │         → c1 (ephemeral pub key PEM bytes)
    │         → c2 (masked AES key, 16 bytes)
    │         → aes_key (16 random bytes)
    │
    ├─[2]─ aes_128_cbc_encrypt(aes_key, plaintext.encode('utf-8'))
    │         → iv (16 random bytes)
    │         → ct (ciphertext bytes)
    │
    ├─[3]─ rsa_sign(sender RSA priv, c1 + c2 + iv + ct)
    │         → sig (RSA signature bytes)
    │
    └─[4]─ JSON packet:
              { c1: b64, c2: b64, iv: b64, ct: b64, sig: b64 }
```

Returns the JSON packet encoded as `bytes` (safe to send over a socket).

**Correctness:** ✅ Correct. The ordering (ElGamal → AES → sign) is textbook Encrypt-then-MAC (EtM), which is the most secure construction — the signature covers the ciphertext, not the plaintext, so authenticity can be verified before any decryption is attempted.

### 4.8 Top-Level `decrypt_message`

```python
def decrypt_message(packet_bytes, receiver_dh_priv_path, sender_rsa_pub_path) -> str:
```

**Pipeline:**
```
packet_bytes (JSON)
    │
    ├─ parse JSON → decode base64 fields: c1, c2, iv, ct, sig
    │
    ├─[1]─ rsa_verify(sender RSA pub, c1+c2+iv+ct, sig)
    │         → raises ValueError on failure ← REJECT IMMEDIATELY
    │
    ├─[2]─ elgamal_decrypt(c1, c2, receiver DH priv)
    │         → aes_key
    │
    ├─[3]─ aes_128_cbc_decrypt(aes_key, iv, ct)
    │         → plaintext bytes
    │
    └─ return plaintext.decode('utf-8')
```

**Correctness:** ✅ Correct. Crucially, **signature verification happens before decryption** — this is the safe order. Decrypting a tampered ciphertext can sometimes leak information about the key (padding oracle attacks); verifying first avoids this entirely.

---

## 5. Code Deep-Dive: `setup_keys.py`

```python
def run(cmd):
    print(f"  $ {' '.join(cmd)}")
    subprocess.run(cmd, check=True)
```

A minimal helper that prints and executes each OpenSSL command.

**Steps executed:**

| Step | Command | Output |
|---|---|---|
| 1 | `openssl dhparam -out Keys/dhparam.pem 2048` | 2048-bit safe prime DH parameters |
| 2 | `openssl genpkey -paramfile dhparam.pem -out server_dh_private.pem` | Server DH private key |
| 2 | `openssl pkey -in server_dh_private.pem -pubout -out server_dh_public.pem` | Server DH public key |
| 3 | (same pattern for client DH keypair) | Client DH keys |
| 4 | `openssl genrsa -out server_rsa_private.pem 2048` | Server RSA private key (2048-bit) |
| 4 | `openssl rsa -pubout -in server_rsa_private.pem -out server_rsa_public.pem` | Server RSA public key |
| 5 | (same pattern for client RSA keypair) | Client RSA keys |

**Correctness:** ✅ Correct. Generating DH parameters before DH keypairs is required (the keys must share the same `p` and `g`). Using a 2048-bit safe prime meets current security recommendations.

---

## 6. Code Deep-Dive: `Server/peer.py` & `Client/peer.py`

Both files are nearly identical in structure, differing only in which key files are loaded and the role (`is_server=True/False`). The analysis below covers both.

### 6.1 Length-Prefixed Framing

TCP is a **stream protocol** — it has no built-in concept of message boundaries. A 5000-byte JSON packet sent in one `sendall` call may arrive in multiple TCP segments, or two packets may arrive concatenated. The framing layer solves this.

**Send:**
```python
def send_packet(conn, data: bytes):
    conn.sendall(struct.pack('>I', len(data)) + data)
```

`struct.pack('>I', n)` encodes `n` as a 4-byte unsigned big-endian integer. This is prepended to the data before sending.

**Receive:**
```python
def recv_packet(conn) -> bytes:
    header = b''
    while len(header) < 4:           # read exactly 4 bytes for the length
        chunk = conn.recv(4 - len(header))
        if not chunk:
            return b''
        header += chunk

    length = struct.unpack('>I', header)[0]

    payload = b''
    while len(payload) < length:     # read exactly `length` bytes
        chunk = conn.recv(length - len(payload))
        if not chunk:
            return b''
        payload += chunk

    return payload
```

The loop pattern `conn.recv(N - len(buffer))` is the canonical safe approach: it passes the *remaining* byte count to `recv`, so even if the OS delivers data in small fragments, the full message is always assembled correctly.

**Correctness:** ✅ Correct. This is a robust implementation of length-delimited framing.

### 6.2 The Peer Class

```python
class Peer:
    def __init__(self, is_server, host='127.0.0.1', port=5001):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.is_server = is_server
        self.host = host
        self.port = port
        self.conn = None
```

`AF_INET` = IPv4, `SOCK_STREAM` = TCP. The `conn` attribute will hold the connected socket (separate from the listening socket on the server side).

**`start()` method:**
- **Server mode** (`is_server=True`): binds to `host:port`, listens for exactly 1 connection (`listen(1)`), accepts it, and stores the new connection in `self.conn`.
- **Client mode** (`is_server=False`): connects to `host:port` and stores `self.sock` as `self.conn`.

After connection, `_start_threads()` is called.

### 6.3 Send Loop

```python
def _send_loop(self):
    while True:
        msg = input("You: ").strip()
        if msg.lower() == 'exit':
            send_packet(self.conn, b'exit')
            break
        packet = encrypt_message(msg, PEER_DH_PUBLIC, DH_PARAM, MY_RSA_PRIVATE)
        send_packet(self.conn, packet)
    self.conn.close()
    self.sock.close()
```

Runs in the **main thread**. Reads user input, encrypts each message with the full hybrid pipeline, and sends it with the length prefix.

### 6.4 Receive Loop

```python
def _receive_loop(self):
    while True:
        packet = recv_packet(self.conn)
        if not packet:
            print("\n[Peer disconnected]")
            break
        if packet.strip().lower() == b'exit':
            print("\n[Peer exited]")
            break
        plaintext = decrypt_message(packet, MY_DH_PRIVATE, PEER_RSA_PUBLIC)
        print(f"\n[Peer]: {plaintext}")
```

Runs in a **daemon thread** (started with `daemon=True`, so it automatically dies when the main thread exits). Receives length-prefixed packets, handles the `exit` signal, then decrypts and displays each message.

---

## 7. The Message Packet Format

Each encrypted message is serialised as a **JSON object** with five base64-encoded fields:

```json
{
  "c1":  "<base64>",
  "c2":  "<base64>",
  "iv":  "<base64>",
  "ct":  "<base64>",
  "sig": "<base64>"
}
```

| Field | Content | Size |
|---|---|---|
| `c1` | Ephemeral DH public key PEM (ElGamal) | ~800 bytes |
| `c2` | Masked AES key = SHA256(DH shared secret)[0:16] XOR aes_key | 16 bytes |
| `iv` | AES-CBC initialisation vector | 16 bytes |
| `ct` | AES-CBC ciphertext of the message | ≥ 16 bytes (padded) |
| `sig` | RSA-SHA256 signature of (c1 ‖ c2 ‖ iv ‖ ct) | 256 bytes (2048-bit RSA) |

Binary fields are Base64-encoded so the packet can be safely serialised to JSON (JSON cannot contain raw bytes). The entire JSON object is then UTF-8 encoded and prefixed with a 4-byte length header for transport.

---

## 8. Full Lifecycle of a Message

```
SENDER                                          RECEIVER
──────                                          ────────

[User types: "Hello"]
       │
       ▼
[1] elgamal_encrypt(server_dh_pub, dhparam)
    ├── Generate ephemeral DH keypair (r, c1 = g^r mod p)
    ├── Derive S = server_pub^r mod p
    ├── mask = SHA256(S)[0:16]
    ├── aes_key = os.urandom(16)
    └── c2 = mask XOR aes_key
       │
       ▼
[2] aes_128_cbc_encrypt(aes_key, b"Hello")
    ├── iv = os.urandom(16)
    └── ct = AES_CBC(key=aes_key, iv=iv, plaintext=b"Hello")
       │
       ▼
[3] rsa_sign(client_rsa_priv, c1 + c2 + iv + ct)
    ├── hash = SHA256(c1 || c2 || iv || ct)
    └── sig = RSA_sign(hash, client_rsa_priv)
       │
       ▼
[4] JSON packet → Base64 encode → UTF-8 bytes
       │
       ▼
[5] send_packet: prepend 4-byte length → TCP socket ──────────────────►

                                                [6] recv_packet:
                                                    read 4 bytes → length N
                                                    read N bytes → JSON payload

                                                [7] rsa_verify(client_rsa_pub, c1+c2+iv+ct, sig)
                                                    SHA256(c1||c2||iv||ct) == RSA_verify(sig)?
                                                    ✗ → raise ValueError "[!] Signature FAILED"
                                                    ✓ → continue

                                                [8] elgamal_decrypt(c1, c2, server_dh_priv)
                                                    S = c1^server_priv mod p
                                                    mask = SHA256(S)[0:16]
                                                    aes_key = mask XOR c2

                                                [9] aes_128_cbc_decrypt(aes_key, iv, ct)
                                                    plaintext = AES_CBC_decrypt(aes_key, iv, ct)

                                                [10] print("[Peer]: Hello")
```

---

## 9. Key Management Strategy

The system uses **four separate key pairs** — two DH pairs and two RSA pairs, one of each per party:

```
Client encrypts outgoing messages  →  uses Server's DH public key   (server_dh_public.pem)
Client decrypts incoming messages  →  uses Client's DH private key  (client_dh_private.pem)
Client signs outgoing messages     →  uses Client's RSA private key (client_rsa_private.pem)
Client verifies incoming messages  →  uses Server's RSA public key  (server_rsa_public.pem)

(Server uses the exact mirror set)
```

This separation is important:
- DH keys provide **confidentiality**: only the intended receiver can derive the AES key.
- RSA keys provide **authenticity**: only the legitimate sender can produce a valid signature.
- Because both parties sign outgoing messages, **mutual authentication** is achieved: each side can verify the other is genuine.

The pre-shared key model (copying `Keys/` to both peers before running) means the system does **not** perform an authenticated key exchange over the wire. The security depends on the `Keys/` directory being distributed securely out-of-band.

---

## 10. Code Correctness Analysis

### 10.1 Verified Correct

- ✅ All six cryptographic functions in `openssl_crypto.py` produce and consume data correctly.
- ✅ The ElGamal shared-secret computation is mathematically correct on both sides.
- ✅ The sign/verify ordering in `decrypt_message` follows the secure **verify-before-decrypt** pattern, which prevents padding oracle and related attacks.
- ✅ `recv_packet` correctly handles TCP fragmentation with its loop structure.
- ✅ Temp files are always cleaned up via `finally` blocks, even when exceptions are raised.
- ✅ Base64 encoding/decoding is used consistently for all binary fields in the JSON packet.
- ✅ The signed payload `c1 + c2 + iv + ct` covers all encrypted components — tampering with any field invalidates the signature.
- ✅ The daemon receive thread correctly terminates when the main send thread exits.

### 10.2 Bugs & Issues Found

**Bug 1 — Missing `SO_REUSEADDR` on server socket** ⚠️

```python
# In Server/peer.py — start() method:
self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
# Missing: self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
self.sock.bind((self.host, self.port))
```

When the server is stopped and restarted quickly, the OS keeps the port in `TIME_WAIT` state for ~60 seconds. Without `SO_REUSEADDR`, a restart within this window fails with `OSError: [Errno 98] Address already in use`.

**Fix:**
```python
self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # ADD THIS
self.sock.bind((self.host, self.port))
```

---

**Bug 2 — Unencrypted `exit` signal leaks metadata** ⚠️

```python
if msg.lower() == 'exit':
    send_packet(self.conn, b'exit')   # sent as raw plaintext!
    break
```

The session-termination signal is sent without encryption or signing. A network observer can detect when the conversation ends, even though they cannot read the content. This is a metadata leak.

Additionally, a malicious middlebox could forge an `exit` packet to forcibly terminate the session.

**Fix:** Encrypt and sign the `exit` signal like any other message (using a reserved plaintext such as `"__EXIT__"`), or use a separate TCP-level signal (closing the connection).

---

**Bug 3 — `zip()` truncation in ElGamal XOR is not defensively checked** ⚠️

```python
c2_bytes = bytes(a ^ b for a, b in zip(mask, aes_key))
```

Python's `zip()` silently stops at the shortest iterable. `mask` is always 16 bytes (SHA256 digest sliced to `[:16]`) and `aes_key` is always 16 bytes (`os.urandom(16)`), so this is correct in practice. However if either were accidentally shorter, the XOR result would be silently truncated, producing a shorter (and weaker) key without any error.

**Fix (defensive):**
```python
assert len(mask) == 16 and len(aes_key) == 16, "Key/mask length mismatch"
c2_bytes = bytes(a ^ b for a, b in zip(mask, aes_key))
```

---

**Bug 4 — `recv_packet` returns `b''` on partial disconnect** ℹ️

If the peer disconnects mid-transmission (after the length header but before all payload bytes are received), `recv()` returns `b''` and the function returns an empty `b''` — not a partial payload, but no error is raised. The caller in `_receive_loop` then tries to pass `b''` to `decrypt_message`, which raises a `json.JSONDecodeError`. This is caught by the generic `except Exception` and the loop breaks.

This is functionally acceptable behaviour (the connection dies either way), but the error message logged is `[Receive error]: ...` rather than the more informative `[Peer disconnected]`.

---

### 10.3 Security Observations

| Observation | Severity | Notes |
|---|---|---|
| AES-128 instead of AES-256 | Low | AES-128 provides 128-bit security — computationally unbreakable today. AES-256 gives more margin against future quantum computers (Grover's algorithm halves symmetric key security). |
| RSA 2048-bit keys | Low | NIST recommends 2048-bit as the minimum through 2030. For long-term security beyond 2030, 3072-bit keys are recommended. |
| DH 2048-bit parameters | Low | Same guidance as RSA above. |
| No PKI / certificate authority | Medium | Trust in public keys relies entirely on the secure out-of-band distribution of the `Keys/` folder. A compromised key distribution channel breaks all security. |
| Temp files on shared systems | Low | Temp files are created with `delete=False` and cleaned up explicitly. On a shared multi-user system there is a brief window where another process could read them. `tempfile.mkstemp()` with mode `0o600` would mitigate this. |
| No replay attack protection | Medium | A recorded encrypted packet could be replayed to the receiver. Adding a timestamp or nonce to the signed payload would prevent this. |
| RSA private key not password-protected | Medium | The RSA private key PEMs are stored unencrypted on disk. If the machine is compromised, the keys are immediately readable. Adding a passphrase (`openssl genrsa -aes256 ...`) would add a layer of protection. |

---

## 11. Setup & Execution Guide

**Prerequisites:** Python 3.x, OpenSSL installed and on `PATH`.

**Step 1: Generate all keys (run once from the project root)**
```bash
cd CryptoMessenger/
python3 setup_keys.py
```
This creates the `Keys/` directory with 9 key files.

**Step 2: Deploy keys to both sides**
```bash
cp -r Keys/ Server/Keys/
cp -r Keys/ Client/Keys/
```

**Step 3: Start the server** (in one terminal)
```bash
cd Server/
python3 alt_run_server.py
```
Output: `[*] Waiting for connection...`

**Step 4: Start the client** (in another terminal)
```bash
cd Client/
python3 alt_run_client.py
```
Output: `[+] Connected to server at 127.0.0.1:5001`

**Step 5: Chat!**
Both sides show a `You:` prompt. Type messages and press Enter. Type `exit` to disconnect.

**Directory structure after setup:**
```
CryptoMessenger/
├── Keys/                    ← master keys (can be deleted after copying)
├── Server/
│   ├── Keys/                ← server's copy
│   ├── peer.py
│   └── alt_run_server.py
└── Client/
    ├── Keys/                ← client's copy
    ├── peer.py
    └── alt_run_client.py
```

---

## 12. Summary Table of Cryptographic Primitives

| Component | Algorithm | Key Size | Standard | Purpose |
|---|---|---|---|---|
| Hash | SHA-256 | N/A | FIPS 180-4 | Digest generation; used in ElGamal masking and RSA signing |
| Symmetric cipher | AES-128-CBC | 128 bits | FIPS 197 | Encrypts message body; new key per message |
| IV | CSPRNG (`os.urandom`) | 128 bits | OS-provided | Ensures distinct ciphertexts for identical plaintexts |
| Key encapsulation | Hash-based ElGamal over DH | 2048-bit DH | RFC 3526 | Encrypts AES key under receiver's public key; ephemeral per message |
| DH group | 2048-bit safe prime | 2048 bits | NIST SP 800-56A | Security parameter for ElGamal |
| Digital signature | RSASSA-PKCS1-v1_5 + SHA-256 | 2048 bits | PKCS #1 v2.2 | Authenticates sender; signs entire ciphertext |
| Packet framing | 4-byte big-endian length prefix | 32-bit uint | Custom | TCP message boundary demarcation |
| Serialisation | JSON + Base64 | N/A | RFC 8259, RFC 4648 | Wire format for multi-field binary packet |

---

*Documentation generated from source analysis of CryptoMessenger v1.0 — May 2026.*
