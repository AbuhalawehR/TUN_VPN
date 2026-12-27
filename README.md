# Linux TUN & UDP VPN

A VPN daemon using OSI layer 3 in Linux that intercepts IP packets via a TUN VI, encrypts them with libsodium AEAD, handles bi-directional travel with epoll, and transports datagrams over UDP.

Current version is a local prototype, simulating a peer client with `ip netns` and `veth`.

## Current Features
- **TUN Interface Allocation (`tun_alloc`)**: Opens `/dev/net/tun` with `IFF_TUN | IFF_NO_PI` using `ioctl(TUNSETIFF)`
- **I/O Event Loop**: Uses `epoll_create1` & `epoll_wait` to multiplex `tun_fd` and `udp_fd` onto a single thread.
- **Authentication & Encryption**: Encrypts/decrypts each IP packet using aead (24B random nonce per datagram + 16B auth tag)
- **CLI Config**: Uses `--tun`, `--local-pot`, `--remote-port`, & `--remote-ip`.
- **Network Logs**: Displays IP version, IPv4 layer 4 protocol ID, byte counts, and any IP transit errors

## Prereqs
- Linux with `/dev/net/tun` support and `CAP_NET_ADMIN`/`root` privileges for TUN creation and ip commands
- g++
- libsodium
- Optional: iproute2, tcpdump, iputils-ping, netcat

## Note: Inline code comments
Frequent comments within the .cpp file are remnants of reminders for my own comprehension and now for future viewers.

## Build
```bash
g++ -Wall -O2 main.cpp -o main -lsodium
```

## Testing (Locally)
This is the setup for the use of two instances

```bash
# Create namespace and veth pair (Terminal 1)
sudo ip netns add vpn_client
sudo ip link add veth-host type veth peer name veth-client
sudo ip link set veth-client netns vpn_vlient
sudo ip addr add 192.168.100.1/24 dev veth-host
sudo ip link set veth-host up
sudo ip netns exec vpn_client ip link set lo up
sudo ip netns exec vpn_client ip addr add 192.168.100.2/24 dev veth-host
sudo ip netns exec vpn_client ip link set veth-client up

#Verification
ping -c # 192.168.100.2

# Start host instance
sudo ./main --tun tun0 --local-port 5000 --remote-port 5001 --remote-ip 192.168.100.2

# Configure tun0
sudo ip addr add 10.8.0.1/24 dev tun0
sudo ip link set tun0 up

# Start peer instance
sudo ip netns exec vpn_client ./main --tun tun1 --local-port 5001 --remote-port 5000 --remote-ip 192.168.100.1

# Configure tun1
sudo ip netns exec vpn_client ip addr add 10.8.0.2/24 dev tun1
sudp ip netns exec vpn_client ip link set tun1 up

# Verify Tunnel Traffic
sudo tcpdump -i veth-host -X udp port 5001

# Test ICMP & TCP over tunnel
ping -c # 10.8.0.2
sudo ip netns exec vpn_client nc -l 10.8.0.2 8080
nc 10.8.0.2 8080

# Cleanup
sudo ip netns del vpn_client 2>/dev/null
sudo ip link del veth-host 2>/dev/null
```

## Current Prototype Limitations
- The `key` in `main.cpp` is temporary and hardcoded, and currently shorter than 32 full initialized bytes if not replaced with a keyfile loader.
- Requires known remote ip and port. Does not perform dynamic peer learning.
- Uses pre-packet random nonces without handshake
- Manual setup of IP addresses, MTU, routes, and forwarding/NAT
- buffer is 1600, so an mtu of 1400 leaves headroom for IP/UDP + AEAD over the payload.

## Future Plans
- Load a 32B key from a restricted file and dynamic peer learning/handshake for VPS deployments
- Add VPS IP forwarding and client scripts to bypass default routing for full internet traffic using TUN.
- Rework `main.cpp` into modular classes
- Implement a UI to enable the VPN, using React UI & a Node.js backend, connected to the daemon via Unix.
- Routing data stored via SQLite for network diagnostics.




An in-progress lightweight VPN built from scratch in C++ using Linux TUN interfaces. Controlled via a local Unix domain socket IPC layer paired with a Node.js backend, SQLite diagnostics logger, and React management dashboard.
