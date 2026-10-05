#!/usr/bin/env python3
"""Disposable browser-to-public-Tor experiment entering through Snowflake.

No gateway and nothing of ours on the path: each browser node reaches its
Snowflake bridge through volunteer proxies matched by the Tor Project broker.
Only coarse browser stages, canary counters and the broker request count
become evidence.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile

artifact = Path(os.environ["PUBLIC_BROWSER_EVIDENCE"])
artifact.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(prefix="ctrn-snowflake-browser-") as directory:
    fixture = Path(directory) / "fixture.json"
    fixture.write_text(json.dumps({"testOnly": False, "snowflake": True}))
    try:
        result = subprocess.run(["node", ".ci/browser-driver.mjs"], env={
            **os.environ, "TOR_FIXTURE_JSON": str(fixture),
            "BROWSER_EVIDENCE": str(artifact / "browser-contract.json"),
        }, timeout=1560, capture_output=True, text=True)
        # The driver writes structured evidence. Never copy upstream logs or
        # arbitrary exception diagnostics into this public experiment's log.
        if result.returncode:
            raise RuntimeError("Snowflake browser contract failed; inspect stage evidence")
        print("public HTTPS browser onion/Ferry contract passed through Snowflake", flush=True)
    except (RuntimeError, subprocess.TimeoutExpired) as error:
        (artifact / "runner-failure.txt").write_text(
            "Snowflake browser experiment failed during browser execution.\n"
        )
        raise SystemExit(str(error) if isinstance(error, RuntimeError) else "Snowflake browser deadline")
