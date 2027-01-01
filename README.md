# WG Route Manager

Lightweight, zero-dependency Web UI for selective Linux routing through one or multiple **WireGuard** interfaces (`wg0`, `wg1`, …) in Docker.

Designed for servers where you want default traffic to go directly over the main interface (`Table = off`), while selectively routing specific **CIDR subnets** or **domains** (with automatic DNS refresh) through WireGuard — transparently for both the host and all Docker containers.

## Features
- **Multi-WireGuard auto-discovery:** automatically detects all active WireGuard interfaces on the host (`wg show interfaces`), works with both kernel WireGuard and userspace `wireguard-go`.
- **Safe route isolation (`proto 199`):** tags all managed routes with Linux routing protocol `proto 199` and never touches pre-existing system or `wg-quick` routes (also displays existing system routes as read-only).
- **CIDR + Domain routing:** add IPv4 subnets (`104.16.0.0/12`), single IPs, or domains (`api.openai.com` — resolved to IPv4 `/32` routes and refreshed every 5 minutes).
- **Per-rule Kill-switch (`blackhole metric 1000`):** optional `KS` flag adds a `blackhole` fallback route so traffic never leaks over the default interface if WireGuard goes down.
- **Full CRUD UI:** create, edit, enable/disable, toggle Kill-switch, delete rules, and test outbound IP (`Direct` vs every `wg*` interface).
- **Safety guards:** dynamically blocks private/Docker subnets, `0.0.0.0/0`, and active WireGuard peer endpoints so you cannot accidentally lock yourself out.
- **Built-in HTTP Basic Auth** + works both at root (`/`) and behind Nginx subpath reverse proxies (e.g. `/techwg/`).
- **Tiny footprint:** pure Python 3 stdlib (~20–25 MB RAM, Alpine image).

## Quick Start

1. Copy `.env.example` to `.env` and set your credentials:
   ```bash
   cp .env.example .env
   chmod 600 .env
   ```
2. Start with Docker Compose:
   ```bash
   docker compose up -d --build
   ```
3. Open `http://127.0.0.1:8085` (or expose behind Nginx / Cloudflare Tunnel).

## WireGuard Host Configuration (Recommended)
To route selectively without hijacking the server's default route, configure your WireGuard client interface with `Table = off` and `AllowedIPs = 0.0.0.0/0`:

```ini
[Interface]
Address = 192.168.29.2/30
PrivateKey = <your-private-key>
Table = off
PostUp = iptables -t nat -A POSTROUTING -o %i -j MASQUERADE
PostDown = iptables -t nat -D POSTROUTING -o %i -j MASQUERADE

[Peer]
PublicKey = <peer-public-key>
Endpoint = example.com:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
```

## Nginx Subpath Example
```nginx
location = /techwg {
    return 301 /techwg/;
}

location /techwg/ {
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_pass http://127.0.0.1:8085/;
}
```

## License
MIT
