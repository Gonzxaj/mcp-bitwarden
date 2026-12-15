# VaultMCP

An MCP server that lets an AI agent (e.g. Claude Code) **organize** a Bitwarden or Vaultwarden vault (domains, folders, duplicates, statistics) **without seeing secrets**. Every write requires human approval with the master password.

> Status: working and tested against Vaultwarden 1.34.3. Official Bitwarden cloud is not verified yet (see `PLAN.md`, phase 6).

## How it works

1. You start the container manually (Portainer or `docker compose --profile vaultmcp up -d vaultmcp`).
2. You unlock it from your own terminal: `docker exec -it vaultmcp vaultmcp unlock`.
3. Claude Code connects over HTTP with a bearer token and proposes changes.
4. You approve: `docker exec -it vaultmcp vaultmcp approve <plan_id>`.
5. You lock it (`vaultmcp lock`) or stop the container. Nothing stays unlocked.

## Installation

On the Docker host (Linux, Docker Engine 25 or later, Buildx, a recent Compose v2 and OpenSSL), from the repository root:

```sh
docker pull ghcr.io/gonzxaj/mcp-bitwarden:v0.1.0   # or build it: docker build -t vaultmcp:local .
install -d -m 0700 ~/.config/vaultmcp
scripts/gen-token.sh ~/.config/vaultmcp/token
sudo install -d -m 0711 /etc/vaultmcp
sudo install -o 65532 -g 65532 -m 0400 ~/.config/vaultmcp/token /etc/vaultmcp/token
cd deploy
cp .env.example .env
cat /proc/sys/kernel/random/uuid
```

Edit `.env`. Set the URL to your server's HTTPS base (without `/api`), the email to the account's email and the UUID to the one you just generated. Keep that UUID across sessions. To use the published image, set `VAULTMCP_IMAGE=ghcr.io/gonzxaj/mcp-bitwarden:v0.1.0`. Do not store passwords or tokens in `.env`, and keep it out of Git.

The generator creates a new file with mode 0600 holding 32 random bytes in base64url. Local Compose mounts the host file keeping its owner and permissions. With rootful Docker and no user namespace remapping, the service copy must be owned by UID 65532 and be private. If you use remapping, set the owner to the matching host UID. To rotate it, generate a new file, update both copies and recreate the container.

The build pins base images by digest, uses `Cargo.lock` and compiles Rust and C from the builder's platform. In CI, the OCI source label points to the repository. Locally you can set it with `--build-arg SOURCE=PUBLIC_REPOSITORY_URL`, without credentials. To also build the ARM64 variant without publishing it:

```sh
# From the repository root
docker buildx build --platform linux/arm64 --load -t vaultmcp:arm64 .
```

## Compose

From `deploy/`, with the standalone file:

```sh
docker compose --profile vaultmcp up -d vaultmcp
docker compose --profile vaultmcp ps
docker exec -it vaultmcp vaultmcp status
docker exec -it vaultmcp vaultmcp unlock
# Review the plan and replace p_XXXX with its id.
docker exec -it vaultmcp vaultmcp approve p_XXXX
docker exec -it vaultmcp vaultmcp lock
docker compose --profile vaultmcp stop vaultmcp
```

The `healthy` status checks the admin socket. The session starts locked and the container is started manually. **Run unlock and approve in a terminal the agent cannot read or control.** Do not give the agent access to the Docker daemon. Check the operations before entering the code and the master password.

To add it to your Vaultwarden Compose project, copy the required variables into its environment and run from that project:

```sh
docker compose -f compose.yml -f /path/to/deploy/docker-compose.vaultwarden.yml \
  --profile vaultmcp up -d vaultmcp
```

The fragment assumes a service named `vaultwarden` on the `default` network of the same project. If it uses another network, set its key under `networks`. No volumes are shared. The internal link to `http://vaultwarden:80` is unencrypted and requires a trusted private network on the same host. For shared networks or across hosts, use HTTPS.

## Portainer

On Docker Standalone, build or pull the image and prepare the secret file on the environment's host as in Installation. In **Stacks → Add stack**, paste the standalone Compose file into the editor, load the variables from `.env` and set `COMPOSE_PROFILES=vaultmcp`. Use the file's absolute path in `VAULTMCP_TOKEN_PATH`. The secret's content stays out of the editor. If the editor does not enable profiles, remove the `profiles` line only in that dedicated stack's copy.

**Deploy the stack** starts the service. In **Containers → vaultmcp**, use **Stop** when you are done and **Start** for the next session. Run the admin commands over SSH from your trusted terminal. The image has no shell.

## Connecting from Claude Code

**Never expose MCP to the Internet. Use plain HTTP for MCP only on loopback or inside the SSH tunnel.** Copy the private token over SSH to `~/.config/vaultmcp/token` on the client, with mode 0600. Keep the tunnel open in one terminal (if you changed the host port, adjust the last 8787):

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8787:127.0.0.1:8787 user@docker-host
```

In another client terminal, register the local connection. Protect the Claude Code configuration, because it contains the bearer token, and do not run the command with shell tracing enabled.

```sh
claude mcp add --transport http vaultmcp http://127.0.0.1:8787/mcp \
  --header "Authorization: Bearer $(cat ~/.config/vaultmcp/token)"
```

## Trying it without a real vault

`cargo run --example demo` starts an ephemeral Vaultwarden (Docker) with a fake vault: 17 logins across varied domains, duplicates, a private IP and a note. It prints `URL email device_id` for `VAULTMCP_SERVER_URL`, `VAULTMCP_EMAIL` and `VAULTMCP_DEVICE_ID`. The test master password is `CANARY-MASTER-7f3a`. The container lives until standard input is closed (Ctrl+D).

To try it from Claude Code without touching its configuration, use a temporary file with `--mcp-config` (the JSON includes the bearer token, so it must have mode 0600):

```sh
claude -p "Organize my vault with vaultmcp and generate the plan" \
  --strict-mcp-config --mcp-config ./mcp.json --allowedTools "mcp__vaultmcp__*"
```

## Metrics

Measured on 2026-12-15 with `scripts/measure.sh` on an amd64 image built from `main`, on an AMD Ryzen 5 7530U (12 threads), Docker 29.1.3 and an ephemeral Vaultwarden 1.34.3 on the same host. Single run: treat it as an order of magnitude, not a benchmark.

| Binary | Image (inspect) | Image gzip (`docker save`) | Uncompressed rootfs | Startup until healthy | Idle RAM | Idle CPU |
|---:|---:|---:|---:|---:|---:|---:|
| 10.4 MiB | 5.1 MiB | 5.1 MiB | 15.6 MiB | ≈1.2 s | ≈1.3 MiB | 0.00 % |

| Items | `unlock` (time / CPU) | Full `list_domains` (time / CPU) | Peak RAM |
|---:|---:|---:|---:|
| 100 | 246 ms / 97 ms | 2.9 ms / 1.2 ms | 2.7 MiB |
| 1,000 | 266 ms / 96 ms | 6.5 ms / 5.2 ms | 3.2 MiB |
| 10,000 | 814 ms / 236 ms | 103 ms / 84 ms | 7.0 MiB |

`unlock` includes the KDF (PBKDF2, 600,000 iterations), the login, the `/sync` against Vaultwarden and the selective decryption. CPU comes from the container cgroup's `cpu.stat`, so the Vaultwarden server's work is not counted. Startup is dominated by the healthcheck interval (`--start-interval=1s`), so it is an upper bound, not the process's real startup time. ARM64: the image builds (5.1 MiB) and the binary starts under qemu; performance on real ARM hardware was not measured.

From the repository root, run `scripts/measure.sh vaultmcp:local` with local Docker on Linux, cgroups v2, Rust, Python 3, OpenSSL and gzip. It outputs Markdown. It uses an ephemeral Vaultwarden with synthetic data and restarts VaultMCP for 100, 1,000 and 10,000 items. It uses the host network on loopback and the operator's UID to read the temporary token.

The script separates the `docker image inspect` size from the uncompressed filesystem (`SizeRootFs`), because some engines store compressed layers. Startup includes waiting for the first healthy status. Idle usage is measured while locked, with Docker Stats. The listing covers every page of up to 200 items, excluding seeding and unlocking, and reports the cgroup's peak memory sampled per page. It may miss peaks between samples.

## Documentation

- `ARCHITECTURE.md`: design, decisions and contracts.
- `SECURITY.md`: threat model and limitations.
- `PLAN.md`: phases and acceptance criteria.
- `TESTING.md`: strategy and commands.
- `AGENTS.md` / `CLAUDE.md`: development rules.

The documents other than this README are in Spanish.

## License

GPL-3.0-only (depends on `bitwarden-crypto`).
