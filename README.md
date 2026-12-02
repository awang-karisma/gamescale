# GameScale

GameScale is a zero-configuration, userspace peer-to-peer game network tunneling system built on Go, Tailscale ([`tsnet`](https://pkg.go.dev/tailscale.com/tsnet)), and WireGuard.

It allows dedicated game servers and players behind NATs, firewalls, and CGNAT to establish secure, low-latency UDP and TCP connections directly with each other without requiring root/administrator privileges, virtual TUN/TAP network drivers, port forwarding on home routers, or conflicting with existing VPN installations.

---

## Architecture Overview

GameScale consists of three decoupled binaries:

```mermaid
flowchart TD
    subgraph ControlPlane["Control Plane (gamescale-control)"]
        UI["SolidJS Admin UI (/admin/)"]
        API["Huma/Fiber OpenAPI REST API (:8080)"]
        DB[("SQLite (Encrypted Credentials, State)")]
        GOAuth["Google OAuth 2.0 Handler"]
        TSAPI["Tailscale OAuth Client API"]
    end

    subgraph ServerHost["Server Node (gamescale-server)"]
        GS["gamescale-server Daemon"]
        ServerTSNet["Embedded tsnet Node (tag:gamescale-server)"]
        BackendGame["Dedicated Game Server (127.0.0.1 / LAN / Docker)"]
    end

    subgraph ClientHost["Player Machine (gamescale-client)"]
        GC["gamescale-client Daemon"]
        ClientTSNet["Embedded tsnet Node (tag:gamescale-client)"]
        GameClient["Game Process (Connects to 127.0.0.1:port)"]
    end

    %% Auth & Control Flows
    GC -- "1. Google OAuth Login" --> GOAuth
    GOAuth -- "2. JWT Access Token" --> GC
    GC -- "3. Enroll Device" --> API
    API -- "4. Mint Single-Use Client AuthKey" --> TSAPI
    API -- "5. Store Device & Enrollment" --> DB
    UI -- "6. Approve Device" --> API
    API -- "7. Authorize Node & Set Hostname" --> TSAPI

    %% Server Provisioning & Verification
    API -- "8. Provision Server AuthKey & Token" --> GS
    GS -- "9. Register Server & Catalog" --> API
    GS -- "10. Validate Peer StableID" --> API

    %% Tunnel Data Path
    ClientTSNet <== "Direct P2P Encrypted WireGuard Tunnel (UDP/TCP)" ==> ServerTSNet
    GameClient -- "Local Traffic" --> GC
    GC -- "Inject into tsnet" --> ClientTSNet
    ServerTSNet -- "Forward to Target" --> GS
    GS -- "Raw UDP/TCP Packets" --> BackendGame
```

### Component Roles

1. **`gamescale-control`**:
   - Central coordination API and embedded Single Page Application (SolidJS) admin dashboard.
   - Handles Google OAuth 2.0 authentication for players and administrators.
   - Interfaces with Tailscale's OAuth Client API to mint single-use, non-reusable node authentication keys (`tag:gamescale-client` and `tag:gamescale-server`).
   - Manages device approval queues, user status (active, pending, blocked), and server catalogs.
   - Provides internal validation endpoints (`/api/v1/internal/...`) for game servers to verify incoming peer identities in real time.
   - Encrypts Tailscale OAuth secrets at rest in SQLite using AES-256-GCM.
   - Runs a background reaper routine to prune expired enrollments and orphan nodes.

2. **`gamescale-server`**:
   - Runs as a sidecar to dedicated game servers (or directly on the server host/container).
   - Joins the tailnet using userspace `tsnet` without installing OS-level network drivers.
   - Registers its advertised game server name, region, and port-forwarding catalog with `gamescale-control`.
   - Listens on specified UDP/TCP ports inside the Tailscale overlay network.
   - Validates incoming peer connections against `gamescale-control` using the peer's Tailscale `StableID` (cached with `singleflight` and 30-second TTL).
   - Rejects unapproved or blocked peer packets and drops active sessions upon peer disconnection.
   - Forwards authorized traffic to target backend processes (e.g. `udp:17777=127.0.0.1:17777`).

3. **`gamescale-client`**:
   - Runs on the player's computer as an unprivileged userspace daemon.
   - Authenticates through Google OAuth via a local loopback server (`127.0.0.1:0`) and automated browser redirection.
   - Enrolls the device into `gamescale-control`, joins the tailnet with a generated auth key, and discovers its assigned node key and StableID.
   - Waits for admin approval (or reconnects seamlessly if already approved).
   - Automatically queries `gamescale-control` for the target server's advertised port catalog and binds corresponding local loopback ports (e.g. `127.0.0.1:17777`).
   - Proxies local game traffic across the WireGuard tunnel directly to the game server.

---

## Features

- **Rootless & Driverless**: Fully userspace network stack using Tailscale `tsnet`. No root/administrator access required, no TAP/TUN virtual network adapters, no driver installs.
- **Identity Enforcement & Access Control**: Player Google accounts are cryptographically bound to Tailscale `StableID` and node keys. Admins must approve devices before they can reach game servers.
- **Dynamic Forward Catalog**: Game servers advertise port mappings to the control plane. Clients auto-discover and bind matching local ports without manual player configuration.
- **Bidirectional UDP Proxying**: Custom session tracker with sliding idle expiration timeouts (default `2m`) handles connectionless UDP game protocols reliably (e.g., Valve Source engine, Unreal Engine, Unity).
- **Embedded Web Admin Console**: Self-contained web interface mounted at `/admin/` with session cookie authentication and real-time device approval queues.
- **Encrypted Secret Storage**: Master key-derived AES-256-GCM encryption for stored Tailscale OAuth credentials in SQLite.
- **OpenAPI 3.0 Documented**: Complete REST API specifications served live at `/openapi.json` and `/openapi.yaml`.
- **Docker-Ready**: Multi-stage Dockerfile and Docker Compose templates included for automated container deployments.

---

## Quick Start Guide

### Prerequisites

- Go 1.27+
- Tailscale Account with:
  - Admin access to generate OAuth Client credentials.
  - Tailnet ACL tags configured.
- Google Cloud Project with OAuth 2.0 Client ID credentials.

---

### Step 1: Configure Tailscale ACLs & OAuth

1. **Tailscale Access Controls (ACLs)**:
   Add the following tags and ACL rules in the Tailscale Admin Console:
   ```json
   {
     "tagOwners": {
       "tag:gamescale-server": ["autogroup:admin"],
       "tag:gamescale-client": ["autogroup:admin"]
     },
     "acls": [
       {
         "action": "accept",
         "src": ["tag:gamescale-client"],
         "dst": ["tag:gamescale-server:*"]
       }
     ]
   }
   ```
   *(Optional)* Enable **Device Authorization** in Tailscale settings so new nodes remain unapproved until GameScale validates them.

2. **Tailscale OAuth Client**:
   Navigate to **Settings > OAuth Clients** in Tailscale and generate an OAuth Client with:
   - Scopes: `devices:write`, `keys:write`
   - Tags: `tag:gamescale-server`, `tag:gamescale-client`
   - Note the Client ID and Client Secret.

---

### Step 2: Configure Google Cloud OAuth 2.0

1. Go to the [Google Cloud Console](https://console.cloud.google.com/) > **APIs & Services** > **Credentials**.
2. Create an **OAuth 2.0 Client ID** (Web application).
3. Set **Authorized redirect URIs** to:
   ```
   http://localhost:8080/auth/google/callback
   ```
   *(Replace with your public control URL in production, e.g., `https://control.example.com/auth/google/callback`)*.
4. Note the Client ID and Client Secret.

---

### Step 3: Run the Control Plane (`gamescale-control`)

1. **Generate Secrets**:
   ```bash
   # 32-byte (64 hex characters) AES-256 master key for secret encryption in DB
   openssl rand -hex 32

   # 32-byte (64 hex characters) HS256 secret for JWT sessions
   openssl rand -hex 32
   ```

2. **Create `config.yml`** (or copy from `config.control.example.yml`):
   ```yaml
   listen_addr: ":8080"
   public_url: "http://localhost:8080"
   master_key: "<64-hex-char-master-key>"
   jwt_secret: "<64-hex-char-jwt-secret>"
   google_client_id: "<your-google-client-id>.apps.googleusercontent.com"
   google_client_secret: "<your-google-client-secret>"
   bootstrap_admin_emails:
     - "admin@example.com"
   db_path: "gamescale.db"
   ```

3. **Build and Run**:
   ```bash
   go build -o gamescale-control ./control/cmd/gamescale-control
   ./gamescale-control --config config.yml
   ```

4. **Initialize Tailscale in Admin UI**:
   - Open `http://localhost:8080/admin/` in your browser.
   - Sign in with an email listed in `bootstrap_admin_emails`.
   - Submit your Tailscale OAuth Client ID, Secret, and Tailnet name.

---

### Step 4: Provision & Run Game Server (`gamescale-server`)

1. **Register the Server in Control Plane**:
   Using the Admin API or Swagger/OpenAPI:
   ```bash
   curl -X POST http://localhost:8080/api/v1/admin/servers \
     -H "Authorization: Bearer <admin-jwt-token>" \
     -H "Content-Type: application/json" \
     -d '{
       "name": "arena",
       "region": "us-east",
       "forwards": [
         "udp:17777=127.0.0.1:17777",
         "tcp:17778=127.0.0.1:17778"
       ]
     }'
   ```
   Response returns `serverId`, `hostname` (`gamescale-server-arena`), `authKey`, and `serviceToken`.

2. **Create Server `config.yml`** (or copy `config.server.example.yml`):
   ```yaml
   name: "arena"
   control_api: "http://localhost:8080"
   server_id: "<server-id-from-api>"
   server_token: "<service-token-from-api>"
   authkey: "<tskey-auth-from-api>"
   forward:
     - "udp:17777=127.0.0.1:17777"
     - "tcp:17778=127.0.0.1:17778"
   ```

3. **Start the Server Daemon**:
   ```bash
   go build -o gamescale-server ./server/cmd/gamescale-server
   ./gamescale-server --config config.yml
   ```

---

### Step 5: Connect a Player Client (`gamescale-client`)

1. **Run Client with Control Plane Integration**:
   ```bash
   go build -o gamescale-client ./client/cmd/gamescale-client
   ./gamescale-client --control-api http://<control-host>:8080 --server arena --name player1
   ```

2. **Sign In**:
   - The client opens a browser tab directing to Google OAuth.
   - Authenticate with your Google Account.
   - Upon completion, the client daemon claims the node enrollment.

3. **Approve Device**:
   - The admin opens `http://<control-host>:8080/admin/`.
   - The pending device enrollment will appear in the queue.
   - Click **Approve**.

4. **Connect Game**:
   - The client downloads the server's forward rules automatically and binds `127.0.0.1:17777` (UDP) and `127.0.0.1:17778` (TCP).
   - In your game client, connect to:
     ```
     127.0.0.1:17777
     ```

---

## Configuration Reference

Configuration can be supplied via CLI flags, environment variables, or a `config.yml` file in the working directory or `~/.config/<binary-name>/`.

**Precedence**: CLI flags > Environment variables > `config.yml` > Built-in defaults.

### Port Forwarding Syntax

#### Server Forward Syntax (`--forward`)
Format: `<proto>:<tunnelPort>=<targetHost>:<targetPort>`
- `proto`: `udp` or `tcp`.
- `tunnelPort`: Port exposed on the Tailscale network interface.
- `targetHost`: Target IP or hostname (e.g. `127.0.0.1` or docker container hostname `game`).
- `targetPort`: Port of the target backend service.

Example:
```yaml
forward:
  - "udp:17777=127.0.0.1:17777"
  - "tcp:27015=10.0.0.5:27015"
```

#### Client Forward Syntax (`--forward`)
Format: `<proto>:<localSpec>[=<remotePort>]`
- `proto`: `udp` or `tcp`.
- `localSpec`: Port or `ip:port` to bind locally on the player machine (e.g. `17777` or `127.0.0.1:17777`).
- `remotePort`: *(Optional)* Target port on the game server. Defaults to local port if omitted.
- *Note:* If `--control-api` is used and `--forward` is omitted, the client automatically adopts the port forwards advertised by the server in the control catalog.

Example:
```yaml
forward:
  - "udp:127.0.0.1:17777=17777"
  - "tcp:17778=17778"
```

---

### Options Table

| Key | CLI Flag | Environment Variable | Default | Description |
|---|---|---|---|---|
| **Control Service** (`gamescale-control`) | | | | |
| `config` | `--config` | `GAMESCALE_CONFIG` | `""` | Path to YAML/JSON/TOML config file |
| `listen_addr` | — *(config/env)* | `GAMESCALE_LISTEN_ADDR` | `:8080` | HTTP listen address for API & Admin UI |
| `public_url` | — *(config/env)* | `GAMESCALE_PUBLIC_URL` | `http://127.0.0.1:8080` | Public URL for OAuth redirects & client endpoints |
| `master_key` | — *(config/env)* | `GAMESCALE_MASTER_KEY` | *(Required)* | 64-hex char AES-256 master key for secret encryption |
| `jwt_secret` | — *(config/env)* | `GAMESCALE_JWT_SECRET` | *(Required)* | Secret key (≥32 bytes or 64 hex) for signing HS256 JWTs |
| `google_client_id` | — *(config/env)* | `GAMESCALE_GOOGLE_CLIENT_ID` | *(Required)* | Google OAuth 2.0 Client ID |
| `google_client_secret` | — *(config/env)* | `GAMESCALE_GOOGLE_CLIENT_SECRET` | *(Required)* | Google OAuth 2.0 Client Secret |
| `google_issuer_url` | — *(config/env)* | `GAMESCALE_GOOGLE_ISSUER_URL` | `https://accounts.google.com` | OpenID Connect discovery URL |
| `bootstrap_admin_emails`| — *(config/env)* | `GAMESCALE_BOOTSTRAP_ADMIN_EMAILS` | `[]` | Emails granted admin status on first login |
| `db_path` | — *(config/env)* | `GAMESCALE_DB_PATH` | `gamescale.db` | Path to SQLite database file |
| `tsapi_base_url` | — *(config/env)* | `GAMESCALE_TSAPI_BASE_URL` | `https://api.tailscale.com` | Tailscale API base URL |
| **Server Service** (`gamescale-server`) | | | | |
| `config` | `--config` | `GAMESCALE_CONFIG` | `""` | Path to YAML/JSON/TOML config file |
| `name` | `--name` | `GAMESCALE_NAME` | `arena` | Logical node name (`gamescale-server-<name>`) |
| `hostname` | `--hostname` | `GAMESCALE_HOSTNAME` | `""` | Optional explicit Tailscale hostname override |
| `control_api` | `--control-api` | `GAMESCALE_CONTROL_API` | `""` | Control plane URL for registration & peer identity checks |
| `server_id` | `--server-id` | `GAMESCALE_SERVER_ID` | `""` | Server ID issued during provisioning |
| `server_token` | `--server-token` | `GAMESCALE_SERVER_TOKEN` | `""` | Service token issued for internal authentication |
| `authkey` | `--authkey` | `GAMESCALE_AUTHKEY`, `TS_AUTHKEY`, `TS_AUTH_KEY` | `""` | Preauthorized Tailscale auth key (from control plane or manual) |
| `control_url` | `--control-url` | `GAMESCALE_CONTROL_URL`, `TS_CONTROL_URL` | `""` | Optional custom Tailscale coordination server (e.g. Headscale) |
| `forward` | `--forward` | `GAMESCALE_FORWARD` | `[]` | Forward rules: `<proto>:<tunnelPort>=<targetHost>:<targetPort>` |
| `state_dir` | `--state-dir` | `GAMESCALE_STATE_DIR` | `~/.config/gamescale-server` | Persistent tsnet state directory |
| `ephemeral` | `--ephemeral` | `GAMESCALE_EPHEMERAL` | `false` | Register as ephemeral node in Tailscale |
| `wg_port` | `--wg-port` | `GAMESCALE_WG_PORT` | `0` (auto) | WireGuard UDP listen port |
| `udp_timeout` | `--udp-timeout` | `GAMESCALE_UDP_TIMEOUT` | `2m` | Idle UDP session expiration timeout |
| `verbose` | `--verbose` | `GAMESCALE_VERBOSE` | `false` | Enable verbose userspace netstack logging |
| **Client Service** (`gamescale-client`) | | | | |
| `config` | `--config` | `GAMESCALE_CONFIG` | `""` | Path to YAML/JSON/TOML config file |
| `name` | `--name` | `GAMESCALE_NAME` | *(Auto-generated)* | Logical node name (`gamescale-client-<name>`) |
| `server` | `--server` | `GAMESCALE_SERVER` | *(Required)* | Target game server name (e.g. `arena`) or Tailscale hostname/IP |
| `control_api` | `--control-api` | `GAMESCALE_CONTROL_API` | `""` | Control plane URL for Google login, catalog & approval |
| `authkey` | `--authkey` | `GAMESCALE_AUTHKEY`, `TS_AUTHKEY`, `TS_AUTH_KEY` | `""` | Direct Tailscale auth key (standalone mode without `control_api`) |
| `hostname` | `--hostname` | `GAMESCALE_HOSTNAME` | `""` | Explicit hostname override (standalone mode only) |
| `control_url` | `--control-url` | `GAMESCALE_CONTROL_URL`, `TS_CONTROL_URL` | `""` | Optional custom Tailscale coordination server (e.g. Headscale) |
| `forward` | `--forward` | `GAMESCALE_FORWARD` | `[]` *(catalog default)* | Local forward rules: `<proto>:<localSpec>[=<remotePort>]` |
| `auto_local_ip` | `--auto-local-ip` | `GAMESCALE_AUTO_LOCAL_IP` | `false` | Automatically detect and bind to the machine's local IP instead of `127.0.0.1` |
| `state_dir` | `--state-dir` | `GAMESCALE_STATE_DIR` | `~/.config/gamescale-client` | Persistent tsnet & client enrollment state directory |
| `ephemeral` | `--ephemeral` | `GAMESCALE_EPHEMERAL` | `false` | Register as ephemeral node (standalone mode only) |
| `wg_port` | `--wg-port` | `GAMESCALE_WG_PORT` | `0` (auto) | WireGuard UDP listen port |
| `udp_timeout` | `--udp-timeout` | `GAMESCALE_UDP_TIMEOUT` | `2m` | Idle UDP session expiration timeout |
| `verbose` | `--verbose` | `GAMESCALE_VERBOSE` | `false` | Enable verbose userspace netstack logging |
---

## Docker Deployment

A production-ready `docker-compose.yml` and multi-stage `Dockerfile` are included.

1. **Configure Environment Variables**:
   ```bash
   cp .env.example .env
   # Edit .env with your Google OAuth credentials and generated keys
   ```

2. **Launch Services**:
   ```bash
   docker compose up -d --build
   ```

   This launches:
   - `gamescale-control` on port `:8080`.
   - `gamescale-server` exposing WireGuard port `41641/udp`.
   - `mock-game` simulating an Alpine echo service on UDP `17777` and TCP `17778`.

---

## Development & Building

### Build Binaries

```bash
# Build all three binaries
go build -trimpath -o bin/ ./control/cmd/gamescale-control ./server/cmd/gamescale-server ./client/cmd/gamescale-client
```

### Build Admin UI (Frontend)

The SolidJS Admin UI is embedded into `gamescale-control` via `//go:embed`. Pre-built assets are located in `control/adminui/dist`.

To rebuild the UI from source:
```bash
cd control/adminui
bun install --frozen-lockfile
bun run check
bun run build
```

### Run Tests

```bash
# Run unit tests
go test -race -count=1 ./client/... ./control/... ./internal/... ./server/... ./scripts/...

# Run end-to-end integration tests
go test -race -count=1 ./e2e/...
```

---

## License

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. See the [LICENSE](LICENSE) file for the full license text.
