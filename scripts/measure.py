"""Medición local, Linux con Docker y cgroups v2. Solo usa el fixture efímero."""
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def list_domains(port, token, total, memory):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    headers = {"Authorization": "Bearer " + token,
               "Accept": "application/json, text/event-stream",
               "Content-Type": "application/json"}
    args = {"limit": 200}
    ids = set()
    peak = 0
    start = time.monotonic()
    try:
        while True:
            body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "list_domains", "arguments": args}}
            conn.request("POST", "/mcp", json.dumps(body), headers)
            response = conn.getresponse()
            if response.status != 200:
                raise RuntimeError("MCP HTTP error")
            peak = max(peak, int(memory.read_text()))
            page = json.load(response)["result"]["structuredContent"]
            for item in page["items"]:
                if item["id"] in ids:
                    raise RuntimeError("duplicate item")
                ids.add(item["id"])
            if not page.get("next_cursor"):
                break
            if not page["items"] or len(ids) >= total:
                raise RuntimeError("invalid pagination")
            args["cursor"] = page["next_cursor"]
    finally:
        conn.close()
    elapsed = time.monotonic() - start
    if len(ids) != total:
        raise RuntimeError("incomplete listing")
    return elapsed * 1000, peak / 2**20


def measure(image, work, seed, total):
    print(total, file=seed.stdin, flush=True)
    url, email, device = seed.stdout.readline().split()
    if not url.startswith("http://127.0.0.1:"):
        raise RuntimeError("expected local fixture")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    uid, gid = os.getuid(), os.getgid()
    cid = docker("create", "--network=host", "--read-only", "--cap-drop=ALL",
                 "--security-opt=no-new-privileges", "--ulimit=core=0",
                 "--user", f"{uid}:{gid}", "--tmpfs", "/tmp",
                 "--tmpfs", f"/run/vaultmcp:mode=0700,uid={uid},gid={gid}",
                 "-v", f"{work}/token:/run/secrets/vaultmcp_token:ro",
                 "-v", f"{work}/unlock:/unlock:ro",
                 "-e", f"VAULTMCP_LISTEN=127.0.0.1:{port}",
                 "-e", f"VAULTMCP_SERVER_URL={url}",
                 "-e", f"VAULTMCP_EMAIL={email}",
                 "-e", f"VAULTMCP_DEVICE_ID={device}", image)
    try:
        if total == 100:
            binary = work / "vaultmcp"
            docker("cp", f"{cid}:/usr/local/bin/vaultmcp", str(binary))
            rootfs = docker("inspect", "--size", "-f", "{{.SizeRootFs}}", cid)
            print(f"| Imagen descomprimida (rootfs) | {rootfs} |")
            print(f"| Binario | {binary.stat().st_size} |")
            print("\n| Ítems | Healthy (ms) | RAM reposo | CPU reposo | Unlock (ms) | CPU unlock (ms) "
                  "| RAM listado (MiB) | Listado (ms) | CPU listado (ms) |")
            print("|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        start = time.monotonic()
        docker("start", cid)
        while docker("inspect", "-f", "{{.State.Health.Status}}", cid) != "healthy":
            if time.monotonic() - start > 60:
                raise TimeoutError("healthcheck")
            time.sleep(0.1)
        startup = (time.monotonic() - start) * 1000
        ram, cpu = docker("stats", "--no-stream", "--format",
                          "{{.MemUsage}}|{{.CPUPerc}}", cid).split("|")
        # Docker con systemd o cgroupfs, incluso desde un PID namespace.
        root = Path("/sys/fs/cgroup")
        memory = root / "system.slice" / f"docker-{cid}.scope" / "memory.current"
        if not memory.exists():
            memory = root / "docker" / cid / "memory.current"
        if not memory.exists():
            pid = docker("inspect", "-f", "{{.State.Pid}}", cid)
            group = Path(f"/proc/{pid}/cgroup").read_text().split("0::/")[1].strip()
            memory = root / group / "memory.current"
        cpu_stat = memory.with_name("cpu.stat")

        def cpu_ms():
            # usage_usec: CPU time of the whole container cgroup, user + system.
            line = next(l for l in cpu_stat.read_text().splitlines() if l.startswith("usage_usec"))
            return int(line.split()[1]) / 1000

        c0, t0 = cpu_ms(), time.monotonic()
        docker("exec", cid, "/unlock")
        unlock_ms, unlock_cpu = (time.monotonic() - t0) * 1000, cpu_ms() - c0
        c1 = cpu_ms()
        ms, peak = list_domains(port, (work / "token").read_text(), total, memory)
        list_cpu = cpu_ms() - c1
        print(f"| {total} | {startup:.0f} | {ram.split()[0]} | {cpu} | {unlock_ms:.0f} | {unlock_cpu:.0f} "
              f"| {peak:.2f} | {ms:.2f} | {list_cpu:.1f} |")
    finally:
        docker("rm", "-f", cid)


if __name__ == "__main__":
    with subprocess.Popen([sys.argv[3]], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as fixture:
        try:
            for size in (100, 1000, 10000):
                measure(sys.argv[1], Path(sys.argv[2]), fixture, size)
        finally:
            fixture.stdin.close()
