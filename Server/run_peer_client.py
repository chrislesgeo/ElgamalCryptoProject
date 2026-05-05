import sys
from peer import Peer

def main():
    host = '127.0.0.1'
    port = 5001
    if len(sys.argv) >= 2:
        host = sys.argv[1]
    if len(sys.argv) >= 3:
        try:
            port = int(sys.argv[2])
        except ValueError:
            print('Usage: run_peer_client.py [host] [port]')
            return

    peer = Peer(is_server=False, host=host, port=port)
    peer.start()

if __name__ == '__main__':
    main()
