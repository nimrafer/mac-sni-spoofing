# SNI-Spoofing Proxy — Linux Server Edition

A TCP proxy that injects fake TLS ClientHello packets with a spoofed SNI
during the TCP handshake, using the **wrong_seq** bypass method.

## How It Works

```
Client ──► [This Proxy :40443] ──► [Remote Server :443]
                 │
                 ├─ Sniffs the TCP 3-way handshake (SYN → SYN-ACK → ACK)
                 ├─ Right after ACK, injects a fake ClientHello with
                 │  allowed SNI (e.g. hcaptcha.com) but WRONG seq number
                 ├─ DPI middlebox sees the allowed SNI → allows the flow
                 ├─ Remote server ignores the packet (out-of-window seq)
                 └─ Proxy then relays real data bidirectionally
```

### Mechanism Detail (wrong_seq method)

1. **Listener** accepts an incoming TCP connection from the client
2. Opens a **new TCP connection** to the real destination server
3. A **Scapy sniffer** (running in a background thread) monitors this
   outgoing connection's 3-way handshake
4. As soon as the kernel sends the final ACK (handshake complete), the
   sniffer **injects a raw spoofed packet** containing a fake TLS
   ClientHello with:
   - The configured `FAKE_SNI` (e.g. `hcaptcha.com`)
   - A deliberately **wrong TCP sequence number** (`syn_seq + 1 - len(fake_data)`)
5. The DPI system inspects this packet and sees an allowed domain
6. The real server **drops** the packet because the sequence number is
   outside its receive window
7. Once the server ACKs the handshake (confirming injection worked),
   the proxy switches to **bidirectional relay** mode

## Requirements

- Linux (Ubuntu/Debian/CentOS/Fedora/Arch)
- Python 3.10+
- Root privileges (required for raw packet sniffing and sending)

## Quick Deploy (Recommended)

### 1. Upload to server

```bash
# From your local machine:
scp -r sni-spoof-linux/ root@YOUR_SERVER_IP:/opt/sni-spoof/
```

### 2. Edit configuration

```bash
ssh root@YOUR_SERVER_IP
nano /opt/sni-spoof/config.json
```

```json
{
  "LISTEN_HOST": "0.0.0.0",
  "LISTEN_PORT": 40443,
  "CONNECT_IP": "104.19.229.21",
  "CONNECT_PORT": 443,
  "FAKE_SNI": "hcaptcha.com"
}
```

| Field | Description |
|-------|-------------|
| `LISTEN_HOST` | Address to bind the proxy listener (use `0.0.0.0` for all interfaces, or `127.0.0.1` for local only) |
| `LISTEN_PORT` | Port the proxy listens on |
| `CONNECT_IP` | Real destination server IP |
| `CONNECT_PORT` | Real destination server port (usually `443`) |
| `FAKE_SNI` | The SNI hostname to spoof in the fake ClientHello |

### 3. Deploy

```bash
cd /opt/sni-spoof
sudo bash deploy.sh
```

This will:
- Install Python 3 and system dependencies
- Create a virtual environment and install pip packages
- Create and enable a `sni-spoof.service` systemd unit
- Start the service automatically

### 4. Verify

```bash
systemctl status sni-spoof
journalctl -u sni-spoof -f
```

## Service Management

```bash
# Check status
sudo systemctl status sni-spoof

# Restart (after config changes)
sudo systemctl restart sni-spoof

# Stop
sudo systemctl stop sni-spoof

# View live logs
sudo journalctl -u sni-spoof -f

# View last 100 log lines
sudo journalctl -u sni-spoof -n 100
```

## x3-ui Panel — Outbound Configuration

To route traffic from your x3-ui panel through this SNI-spoofing proxy:

### Method 1: Freedom Outbound + Route Rule

1. **Start the proxy** on your server (it listens on e.g. `127.0.0.1:40443`)

2. In **x3-ui Panel → Inbounds**, create your desired inbound (e.g. VMess,
   VLESS, Trojan) on any port

3. In **x3-ui Panel → Xray Configuration → Outbounds**, add a new outbound:

```json
{
  "tag": "sni-spoof-out",
  "protocol": "socks",
  "settings": {
    "servers": [
      {
        "address": "127.0.0.1",
        "port": 40443
      }
    ]
  }
}
```

> **Note:** Since this proxy is a raw TCP relay (not SOCKS), the simplest
> approach is to use **routing rules** to send specific destination IPs
> through a **freedom** outbound, while leveraging iptables or the proxy
> at the network level.

### Method 2: Direct iptables Redirect

If your goal is to route ALL traffic to a specific IP through the proxy:

```bash
# Redirect all traffic destined for CONNECT_IP:443 through the proxy
iptables -t nat -A OUTPUT -d 104.19.229.21 -p tcp --dport 443 \
  -j REDIRECT --to-port 40443
```

### Method 3: Configure Xray to Connect via Proxy

In your Xray outbound, set the destination address to `127.0.0.1:40443`
instead of the real server. The proxy will handle forwarding to the real
destination defined in `config.json`.

## Manual Run (Without systemd)

```bash
cd /opt/sni-spoof
sudo .venv/bin/python main.py
```

## Uninstall

```bash
cd /opt/sni-spoof
sudo bash uninstall.sh
```

## Project Structure

```
sni-spoof-linux/
├── main.py                 # Entry point and async event loop
├── fake_tcp.py             # Fake ClientHello injection engine
├── injector.py             # Abstract packet sniffer base class
├── monitor_connection.py   # TCP connection state tracker
├── utils/
│   ├── __init__.py
│   ├── network_tools.py    # Interface/IP detection helpers
│   └── packet_templates.py # TLS ClientHello builder
├── config.json             # Runtime configuration
├── requirements.txt        # Python dependencies
├── deploy.sh               # One-command deployment script
├── uninstall.sh            # Clean uninstall script
└── README.md               # This file
```

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `Could not detect default IPv4 interface address` | Server has no default route, check `ip route` |
| `Could not detect network interface for packet sniffing` | Scapy cannot find the interface, ensure `scapy` is installed correctly |
| `must be run as root` | Run with `sudo` or ensure the systemd service runs as root |
| Service keeps restarting | Check `journalctl -u sni-spoof -n 50` for errors |
| Connection timeout | Verify `CONNECT_IP` is reachable: `ping CONNECT_IP` |
| Firewall blocking | Ensure `LISTEN_PORT` is open: `ufw allow 40443/tcp` |
