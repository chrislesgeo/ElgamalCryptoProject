from relay_server import RelayServer

# Start a simple relay so two peers on different networks can connect
relay = RelayServer(host='0.0.0.0', port=5001)
relay.start()
