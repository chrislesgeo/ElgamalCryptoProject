"""
Simple relay server for CryptoMessenger
For two peers that cannot connect directly (different NATs/Wi‑Fis),
this relay accepts two TCP clients and forwards length-prefixed packets
between them without touching the encrypted payload.
"""
import socket
import threading
import struct


def send_packet(conn, data: bytes):
    conn.sendall(struct.pack('>I', len(data)) + data)


def recv_packet(conn) -> bytes:
    header = b''
    while len(header) < 4:
        chunk = conn.recv(4 - len(header))
        if not chunk:
            return b''
        header += chunk

    length = struct.unpack('>I', header)[0]

    payload = b''
    while len(payload) < length:
        chunk = conn.recv(length - len(payload))
        if not chunk:
            return b''
        payload += chunk

    return payload


class RelayServer:
    def __init__(self, host='0.0.0.0', port=5001):
        self.host = host
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.clients = []

    def start(self):
        self.sock.bind((self.host, self.port))
        self.sock.listen(5)
        print(f"[*] Relay listening on {self.host}:{self.port}")

        # Accept two clients and then forward between them
        while True:
            conn, addr = self.sock.accept()
            print(f"[+] Client connected from {addr}")
            self.clients.append((conn, addr))

            if len(self.clients) >= 2:
                # Pair the last two clients
                (a_conn, a_addr), (b_conn, b_addr) = self.clients[-2:]
                print(f"[*] Pairing {a_addr} <-> {b_addr}")
                threading.Thread(target=self._bridge, args=(a_conn, b_conn), daemon=True).start()

    def _bridge(self, a_conn, b_conn):
        # Forward from A->B and B->A
        def forward(src, dst, name):
            try:
                while True:
                    pkt = recv_packet(src)
                    if not pkt:
                        break
                    send_packet(dst, pkt)
            except Exception as e:
                print(f"[relay:{name}] error: {e}")
            finally:
                try:
                    src.close()
                except: pass
                try:
                    dst.close()
                except: pass

        threading.Thread(target=forward, args=(a_conn, b_conn, 'A->B'), daemon=True).start()
        threading.Thread(target=forward, args=(b_conn, a_conn, 'B->A'), daemon=True).start()


if __name__ == '__main__':
    RelayServer().start()
