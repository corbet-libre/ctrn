#!/usr/bin/env python3
"""Disposable browser-to-public-Tor experiment, with no private authorities.

Reuse the maintained gateway's default public directory synchronizer and relay
allowlist. Nothing is deployed; temporary gateway logs, keys and state are removed.
Only coarse browser stages and canary counters become evidence.
"""
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time

artifact = Path(os.environ["PUBLIC_BROWSER_EVIDENCE"])
artifact.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(prefix="ctrn-public-browser-") as directory:
    temporary = Path(directory)
    data = temporary / "gateway"
    data.mkdir()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        port = udp.getsockname()[1]
    config = temporary / "gateway.json"
    config.write_text(json.dumps({
        "data_dir": str(data), "kps_port": port, "kps_bind_ip": "127.0.0.1",
        "kps_key_file": str(temporary / "gateway.key"), "keccak_dir": "",
        "advertised_addresses": ["127.0.0.1"], "tunnel_max": 128,
        "tunnel_per_ip": 128, "tunnel_idle_timeout": 300,
        "tunnel_max_lifetime": 1800,
    }))
    environment = {**os.environ, "RUST_LOG": "info", "NO_COLOR": "1"}
    environment.pop("TOR_JS_GATEWAY_ALLOW_LOCAL_TARGETS", None)
    log_path = temporary / "gateway.log"
    with log_path.open("w") as log:
        gateway = subprocess.Popen([
            os.environ["TOR_GATEWAY_BIN"], "--config", str(config), "run",
        ], env=environment, stdout=log, stderr=subprocess.STDOUT)
    try:
        address = None
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            if gateway.poll() is not None:
                raise RuntimeError("public directory gateway exited")
            text = log_path.read_text()
            match = re.search(r"127\.0\.0\.1:" + str(port) + r":[A-Za-z0-9_=-]+", text)
            # The maintained sync publishes its normal next-refresh message only
            # after the real public directory/archives and relay set are ready.
            if match and "next sync in" in text:
                address = match[0]
                break
            time.sleep(1)
        if address is None:
            raise RuntimeError("public directory gateway readiness deadline")
        fixture = temporary / "fixture.json"
        fixture.write_text(json.dumps({"testOnly": False, "gateway": address}))
        print("public directory gateway ready; relay allowlist active", flush=True)
        result = subprocess.run(["node", ".ci/browser-driver.mjs"], env={
            **os.environ, "TOR_FIXTURE_JSON": str(fixture),
            "BROWSER_EVIDENCE": str(artifact / "browser-contract.json"),
        }, timeout=1560, capture_output=True, text=True)
        # The driver writes structured evidence. Never copy upstream logs or
        # arbitrary exception diagnostics into this public experiment's log.
        if result.returncode:
            raise RuntimeError("public browser contract failed; inspect stage evidence")
        print("public HTTPS browser onion/Ferry contract passed", flush=True)
    except (RuntimeError, subprocess.TimeoutExpired) as error:
        (artifact / "runner-failure.txt").write_text(
            "Public browser experiment failed at directory readiness or browser execution.\n"
        )
        raise SystemExit(str(error) if isinstance(error, RuntimeError) else "public browser deadline")
    finally:
        if gateway.poll() is None:
            gateway.terminate()
            try:
                gateway.wait(timeout=5)
            except subprocess.TimeoutExpired:
                gateway.kill()
                gateway.wait(timeout=5)
