"""
setup_keys.py — Pre-generate all cryptographic keys
====================================================
Run this ONCE before starting the messenger.

Keys generated
--------------
  Keys/dhparam.pem              — shared DH parameters (2048-bit safe prime)

  Keys/server_dh_private.pem    — server's DH private key  (kept secret on server)
  Keys/server_dh_public.pem     — server's DH public key   (shared with client)

  Keys/client_dh_private.pem    — client's DH private key  (kept secret on client)
  Keys/client_dh_public.pem     — client's DH public key   (shared with server)

  Keys/server_rsa_private.pem   — server's RSA private key (kept secret on server)
  Keys/server_rsa_public.pem    — server's RSA public key  (shared with client)

  Keys/client_rsa_private.pem   — client's RSA private key (kept secret on client)
  Keys/client_rsa_public.pem    — client's RSA public key  (shared with server)

Usage
-----
  python3 setup_keys.py

After running, copy the Keys/ folder to both the Server/ and Client/ directories:
  cp -r Keys Server/Keys
  cp -r Keys Client/Keys
"""

import subprocess
import os

KEY_DIR = "Keys"
os.makedirs(KEY_DIR, exist_ok=True)

def run(cmd):
    print(f"  $ {' '.join(cmd)}")
    subprocess.run(cmd, check=True)

print("\n[1/5] Generating DH parameters (2048-bit) — this may take a moment...")
run(["openssl", "dhparam", "-out", f"{KEY_DIR}/dhparam.pem", "2048"])

print("\n[2/5] Generating server DH keypair...")
run(["openssl", "genpkey", "-paramfile", f"{KEY_DIR}/dhparam.pem",
     "-out", f"{KEY_DIR}/server_dh_private.pem"])
run(["openssl", "pkey", "-in", f"{KEY_DIR}/server_dh_private.pem",
     "-pubout", "-out", f"{KEY_DIR}/server_dh_public.pem"])

print("\n[3/5] Generating client DH keypair...")
run(["openssl", "genpkey", "-paramfile", f"{KEY_DIR}/dhparam.pem",
     "-out", f"{KEY_DIR}/client_dh_private.pem"])
run(["openssl", "pkey", "-in", f"{KEY_DIR}/client_dh_private.pem",
     "-pubout", "-out", f"{KEY_DIR}/client_dh_public.pem"])

print("\n[4/5] Generating server RSA keypair (2048-bit)...")
run(["openssl", "genrsa", "-out", f"{KEY_DIR}/server_rsa_private.pem", "2048"])
run(["openssl", "rsa", "-pubout",
     "-in",  f"{KEY_DIR}/server_rsa_private.pem",
     "-out", f"{KEY_DIR}/server_rsa_public.pem"])

print("\n[5/5] Generating client RSA keypair (2048-bit)...")
run(["openssl", "genrsa", "-out", f"{KEY_DIR}/client_rsa_private.pem", "2048"])
run(["openssl", "rsa", "-pubout",
     "-in",  f"{KEY_DIR}/client_rsa_private.pem",
     "-out", f"{KEY_DIR}/client_rsa_public.pem"])

print("\n[✓] All keys written to Keys/")
print("    Copy the Keys/ folder into both Server/ and Client/ directories.")
print("    Then run: python3 alt_run_server.py  (in Server/)")
print("              python3 alt_run_client.py  (in Client/)")
