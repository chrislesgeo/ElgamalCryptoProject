"""
openssl_crypto.py — Hybrid Cryptographic Suite (OpenSSL-based)
==============================================================
Implements the following suite using OpenSSL subprocess calls:

  (a) Public-key encryption  : Hash-based ElGamal (over DH group)
  (b) Symmetric encryption   : AES-128-CBC
  (c) Digital signature      : Hash-then-sign RSA with SHA-256
  (d) Hash function          : SHA-256

Message packet format (JSON, base64-encoded fields):
  {
    "c1"  : <base64>   # ElGamal: ephemeral DH public key  (g^r mod p)
    "c2"  : <base64>   # ElGamal: encrypted AES key  = SHA256(B^r mod p)[0:16] XOR aes_key
    "iv"  : <base64>   # AES-128-CBC initialisation vector (16 bytes, random)
    "ct"  : <base64>   # AES-128-CBC ciphertext of the plaintext message
    "sig" : <base64>   # RSA signature of SHA256(c1 || c2 || iv || ct)
  }
"""

import subprocess
import os
import hashlib
import json
import base64
import tempfile


# ─────────────────────────────────────────────────────────────
# (b)  AES-128-CBC  —  symmetric encryption / decryption
# ─────────────────────────────────────────────────────────────

def aes_128_cbc_encrypt(key_bytes: bytes, plaintext: bytes) -> tuple:
    """
    Encrypt plaintext with AES-128-CBC.

    Parameters:
        key_bytes  : 16-byte AES key
        plaintext  : raw bytes to encrypt

    Returns:
        (iv_bytes, ciphertext_bytes)
    """
    iv_bytes = os.urandom(16)           # random 128-bit IV
    key_hex  = key_bytes.hex()
    iv_hex   = iv_bytes.hex()

    with tempfile.NamedTemporaryFile(delete=False, suffix='.bin') as pt_file:
        pt_file.write(plaintext)
        pt_path = pt_file.name
    ct_path = pt_path + '.enc'

    try:
        subprocess.run([
            'openssl', 'enc', '-aes-128-cbc',
            '-in',  pt_path,
            '-out', ct_path,
            '-K',   key_hex,
            '-iv',  iv_hex,
            '-nosalt'
        ], check=True, capture_output=True)

        with open(ct_path, 'rb') as f:
            return iv_bytes, f.read()
    finally:
        os.unlink(pt_path)
        if os.path.exists(ct_path):
            os.unlink(ct_path)


def aes_128_cbc_decrypt(key_bytes: bytes, iv_bytes: bytes,
                         ciphertext: bytes) -> bytes:
    """
    Decrypt ciphertext with AES-128-CBC.

    Parameters:
        key_bytes  : 16-byte AES key
        iv_bytes   : 16-byte IV used during encryption
        ciphertext : encrypted bytes

    Returns:
        plaintext bytes
    """
    key_hex = key_bytes.hex()
    iv_hex  = iv_bytes.hex()

    with tempfile.NamedTemporaryFile(delete=False, suffix='.bin') as ct_file:
        ct_file.write(ciphertext)
        ct_path = ct_file.name
    pt_path = ct_path + '.dec'

    try:
        subprocess.run([
            'openssl', 'enc', '-d', '-aes-128-cbc',
            '-in',  ct_path,
            '-out', pt_path,
            '-K',   key_hex,
            '-iv',  iv_hex,
            '-nosalt'
        ], check=True, capture_output=True)

        with open(pt_path, 'rb') as f:
            return f.read()
    finally:
        os.unlink(ct_path)
        if os.path.exists(pt_path):
            os.unlink(pt_path)


# ─────────────────────────────────────────────────────────────
# (a)  Hash-based ElGamal  —  public-key encryption
# ─────────────────────────────────────────────────────────────
#
#  ElGamal over the DH group (p, g):
#    Key-gen  : b  ←  private;  B = g^b mod p  ← public
#    Encrypt  : r  ←  random;   c1 = g^r mod p
#                               shared = B^r mod p
#                               mask   = SHA256(shared)[0:16]
#                               c2     = mask ⊕ aes_key
#    Decrypt  : shared = c1^b mod p
#               mask   = SHA256(shared)[0:16]
#               aes_key = mask ⊕ c2
#
#  OpenSSL's DHKE (pkeyutl -derive) computes B^r mod p when given
#  ephemeral private r and peer public B — this is exactly the shared
#  secret needed by ElGamal.

def elgamal_encrypt(receiver_dh_pub_path: str,
                     dh_param_path: str) -> tuple:
    """
    Hash-based ElGamal: generate a fresh AES-128 key and encrypt it.

    Parameters:
        receiver_dh_pub_path : path to receiver's DH public key PEM
        dh_param_path        : path to shared DH parameter file (dhparam.pem)

    Returns:
        (c1_bytes, c2_bytes, aes_key_bytes)
          c1_bytes  : PEM bytes of ephemeral public key  (g^r mod p)
          c2_bytes  : 16-byte encrypted key  = SHA256(B^r mod p)[0:16] ⊕ aes_key
          aes_key   : 16-byte random AES-128 key (used for symmetric encryption)
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        ephem_priv  = os.path.join(tmpdir, 'ephem_priv.pem')
        ephem_pub   = os.path.join(tmpdir, 'ephem_pub.pem')
        shared_path = os.path.join(tmpdir, 'shared.bin')

        # Generate ephemeral DH keypair (r and g^r mod p)
        subprocess.run([
            'openssl', 'genpkey',
            '-paramfile', dh_param_path,
            '-out', ephem_priv
        ], check=True, capture_output=True)

        # Export ephemeral public key: c1 = g^r mod p
        subprocess.run([
            'openssl', 'pkey',
            '-in', ephem_priv,
            '-pubout', '-out', ephem_pub
        ], check=True, capture_output=True)

        # Derive shared secret: shared = B^r mod p
        subprocess.run([
            'openssl', 'pkeyutl', '-derive',
            '-inkey',   ephem_priv,
            '-peerkey', receiver_dh_pub_path,
            '-out',     shared_path
        ], check=True, capture_output=True)

        with open(ephem_pub, 'rb') as f:
            c1_bytes = f.read()

        with open(shared_path, 'rb') as f:
            shared = f.read()

    # mask = SHA256(shared)[0:16]  — (d) hash function applied here
    mask    = hashlib.sha256(shared).digest()[:16]
    aes_key = os.urandom(16)                        # fresh random AES-128 key
    c2_bytes = bytes(a ^ b for a, b in zip(mask, aes_key))

    return c1_bytes, c2_bytes, aes_key


def elgamal_decrypt(c1_bytes: bytes, c2_bytes: bytes,
                     receiver_dh_priv_path: str) -> bytes:
    """
    Hash-based ElGamal: recover the AES-128 key.

    Parameters:
        c1_bytes              : PEM bytes of sender's ephemeral public key
        c2_bytes              : 16-byte encrypted key ciphertext
        receiver_dh_priv_path : path to receiver's DH private key PEM

    Returns:
        16-byte AES-128 key
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        c1_path     = os.path.join(tmpdir, 'c1_pub.pem')
        shared_path = os.path.join(tmpdir, 'shared.bin')

        with open(c1_path, 'wb') as f:
            f.write(c1_bytes)

        # Derive shared = c1^b mod p = (g^r)^b = (g^b)^r = B^r mod p
        subprocess.run([
            'openssl', 'pkeyutl', '-derive',
            '-inkey',   receiver_dh_priv_path,
            '-peerkey', c1_path,
            '-out',     shared_path
        ], check=True, capture_output=True)

        with open(shared_path, 'rb') as f:
            shared = f.read()

    mask    = hashlib.sha256(shared).digest()[:16]
    aes_key = bytes(a ^ b for a, b in zip(mask, c2_bytes))
    return aes_key


# ─────────────────────────────────────────────────────────────
# (c)  Hash-then-sign RSA  —  digital signature
# ─────────────────────────────────────────────────────────────
#
#  Sign  : hash = SHA256(data);  sig = RSA_sign(hash, priv)
#  Verify: hash = SHA256(data);  RSA_verify(hash, sig, pub)
#
#  OpenSSL's `dgst -sha256 -sign` does exactly hash-then-sign.

def rsa_sign(private_key_path: str, data: bytes) -> bytes:
    """
    Hash-then-sign RSA signature using SHA-256.

    Parameters:
        private_key_path : path to RSA private key PEM
        data             : raw bytes to sign

    Returns:
        signature bytes
    """
    with tempfile.NamedTemporaryFile(delete=False, suffix='.bin') as f:
        f.write(data)
        data_path = f.name
    sig_path = data_path + '.sig'

    try:
        subprocess.run([
            'openssl', 'dgst', '-sha256',
            '-sign', private_key_path,
            '-out',  sig_path,
            data_path
        ], check=True, capture_output=True)

        with open(sig_path, 'rb') as f:
            return f.read()
    finally:
        os.unlink(data_path)
        if os.path.exists(sig_path):
            os.unlink(sig_path)


def rsa_verify(public_key_path: str, data: bytes, signature: bytes) -> bool:
    """
    Verify a hash-then-sign RSA signature using SHA-256.

    Parameters:
        public_key_path : path to RSA public key PEM
        data            : original signed bytes
        signature       : signature bytes to verify

    Returns:
        True if valid, False otherwise
    """
    with tempfile.NamedTemporaryFile(delete=False, suffix='.bin') as f:
        f.write(data)
        data_path = f.name
    sig_path = data_path + '.sig'

    try:
        with open(sig_path, 'wb') as f:
            f.write(signature)

        result = subprocess.run([
            'openssl', 'dgst', '-sha256',
            '-verify',    public_key_path,
            '-signature', sig_path,
            data_path
        ], capture_output=True)

        return result.returncode == 0
    finally:
        os.unlink(data_path)
        if os.path.exists(sig_path):
            os.unlink(sig_path)


# ─────────────────────────────────────────────────────────────
# Top-level encrypt / decrypt for the messenger
# ─────────────────────────────────────────────────────────────

def encrypt_message(plaintext: str,
                     receiver_dh_pub_path: str,
                     dh_param_path: str,
                     sender_rsa_priv_path: str) -> bytes:
    """
    Full hybrid encryption pipeline for one message:

      1. ElGamal  → generate & encrypt a fresh AES-128 key
      2. AES-128-CBC → encrypt the plaintext with that key
      3. RSA (hash-then-sign SHA-256) → sign (c1 || c2 || iv || ct)

    Parameters:
        plaintext            : the message string to protect
        receiver_dh_pub_path : receiver's DH public key (PEM) for ElGamal
        dh_param_path        : shared DH parameters (dhparam.pem)
        sender_rsa_priv_path : sender's RSA private key for signing

    Returns:
        JSON-encoded packet as bytes (safe to send over the socket)
    """
    # (a) ElGamal: get a random AES-128 key, encrypted under receiver's DH public key
    c1, c2, aes_key = elgamal_encrypt(receiver_dh_pub_path, dh_param_path)

    # (b) AES-128-CBC: encrypt the message
    iv, ciphertext = aes_128_cbc_encrypt(aes_key, plaintext.encode('utf-8'))

    # (c) RSA hash-then-sign: sign the full payload
    payload   = c1 + c2 + iv + ciphertext        # bytes to authenticate
    signature = rsa_sign(sender_rsa_priv_path, payload)

    # Pack everything into a JSON packet (base64-encoded binary fields)
    packet = {
        'c1':  base64.b64encode(c1).decode(),
        'c2':  base64.b64encode(c2).decode(),
        'iv':  base64.b64encode(iv).decode(),
        'ct':  base64.b64encode(ciphertext).decode(),
        'sig': base64.b64encode(signature).decode(),
    }
    return json.dumps(packet).encode('utf-8')


def decrypt_message(packet_bytes: bytes,
                     receiver_dh_priv_path: str,
                     sender_rsa_pub_path: str) -> str:
    """
    Full hybrid decryption pipeline for one received packet:

      1. RSA verify → authenticate the sender and detect tampering
      2. ElGamal   → recover the AES-128 key
      3. AES-128-CBC → decrypt the ciphertext

    Parameters:
        packet_bytes          : raw bytes received from the socket
        receiver_dh_priv_path : receiver's own DH private key for ElGamal
        sender_rsa_pub_path   : sender's RSA public key for signature verification

    Returns:
        Decrypted plaintext string

    Raises:
        ValueError if the RSA signature is invalid
    """
    packet    = json.loads(packet_bytes.decode('utf-8'))
    c1        = base64.b64decode(packet['c1'])
    c2        = base64.b64decode(packet['c2'])
    iv        = base64.b64decode(packet['iv'])
    ciphertext = base64.b64decode(packet['ct'])
    signature  = base64.b64decode(packet['sig'])

    # (c) RSA verify: reject tampered or forged messages immediately
    payload = c1 + c2 + iv + ciphertext
    if not rsa_verify(sender_rsa_pub_path, payload, signature):
        raise ValueError("[!] RSA signature verification FAILED — message rejected.")

    # (a) ElGamal: recover the AES-128 key
    aes_key = elgamal_decrypt(c1, c2, receiver_dh_priv_path)

    # (b) AES-128-CBC: recover the plaintext
    plaintext_bytes = aes_128_cbc_decrypt(aes_key, iv, ciphertext)
    return plaintext_bytes.decode('utf-8')
