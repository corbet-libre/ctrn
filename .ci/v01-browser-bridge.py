#!/usr/bin/env python3
"""Crow-only controlled browser bridge qualification; never a public Tor claim."""
import contextlib
import fcntl
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from urllib.parse import urlsplit

BRANCH = "foreman/v01-browser-bridge-20261005"
REPOSITORY = "https://forge.corbet.ch/corbet-libre/ctrn.git"
LOCK_SHA = "c7929dc56050d6072e64a226541292c1a5528ea15d41b69bac85f7478abe3733"
FERRY_REV = "219611e3dd0c50bbc284bff79f95651453524564"
FERRY_BUNDLE_SHA = "bacbe255a9d41e280104197de5bacbc959e9371d9d209d402aacc3e738860c3f"
FERRY_LOCK_SHA = "f81f589b715c7218ed0939814911e47693d9a3918209fcf85e875e0555797d49"
BROWSER_SETUP = Path("/nix/store/21z7gs8b28i9mrgcn0bkmyghv8919p4h-cmty-browser-tools/share/cmty-browser-tools/setup.sh")
BROWSER_SETUP_SHA = "4b4687d368b60df48b6c598b947c3a4715adcb7a1d23eca8b2e080fbb0f1866b"
TEST_COUNT = 12


def require(condition, description):
    if not condition:
        raise RuntimeError(description)


def sha(path):
    with Path(path).open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def capture(command, env=None):
    return subprocess.check_output(command, env=env, text=True, timeout=30).strip()


def browser_vectors(destination):
    # Only this mode uses the previously qualified Selenium Python closure.
    from selenium import webdriver
    from selenium.webdriver.chrome.service import Service

    root = Path.cwd()
    allowed = {"/browser/contracts.mjs", "/browser/tor-streams.mjs"}
    requests = []

    class Files(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            name = urlsplit(self.path).path
            requests.append(name)
            if name == "/":
                content, kind = b"<!doctype html><title>controlled ctrn vectors</title>", "text/html"
            elif name in allowed or (name.startswith("/browser/pkg/") and ".." not in name):
                file = (root / name.lstrip("/")).resolve()
                if not file.is_relative_to(root / "browser") or not file.is_file():
                    self.send_error(404)
                    return
                kind = "application/wasm" if file.suffix == ".wasm" else "text/javascript"
                content = file.read_bytes()
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'")
            self.end_headers()
            self.wfile.write(content)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Files)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    driver = None
    result = {"status": "failed", "scope": "controlled streams only", "public_tor_executed": False}
    try:
        options = webdriver.ChromeOptions()
        configured = json.loads(Path(os.environ["WASM_BINDGEN_TEST_WEBDRIVER_JSON"]).read_text())["goog:chromeOptions"]
        options.binary_location = configured["binary"]
        for argument in configured["args"]:
            options.add_argument(argument)
        options.add_argument("--headless=new")
        options.set_capability("goog:loggingPrefs", {"performance": "ALL", "browser": "ALL"})
        driver = webdriver.Chrome(service=Service(os.environ["CHROMEDRIVER"]), options=options)
        driver.set_page_load_timeout(30)
        driver.set_script_timeout(90)
        # Finish browser-owned startup navigation before the fixture window.
        # Preserve its requests separately; the strict guard below still covers
        # every request from fixture navigation through the completed vectors.
        driver.get("about:blank")
        startup = []
        for entry in driver.get_log("performance"):
            event = json.loads(entry["message"])["message"]
            if event["method"] == "Network.requestWillBeSent":
                startup.append(event["params"]["request"]["url"])
        result["pre_fixture_request_urls"] = startup
        write_json(destination, result)
        origin = f"http://127.0.0.1:{server.server_port}"
        driver.get(origin)
        observed = driver.execute_async_script("""
          const done = arguments[0];
          (async () => {
            const port = await import('/browser/pkg/ctrn.js');
            await port.default();
            const {runtimeVectors} = await import('/browser/contracts.mjs');
            return {vectors: await runtimeVectors(), secureContext: isSecureContext};
          })().then(value => done({ok: true, value}), error => done({ok: false, error: String(error)}));
        """)
        result.update(observed=observed, served_paths=list(requests))
        write_json(destination, result)
        urls = []
        for entry in driver.get_log("performance"):
            event = json.loads(entry["message"])["message"]
            if event["method"] == "Network.requestWillBeSent":
                urls.append(event["params"]["request"]["url"])
        external = [url for url in urls if not url.startswith(origin + "/")]
        # Persist the actual browser observation before any refusal. A failed
        # network guard must identify the request rather than erase its evidence.
        result.update(request_urls=urls, served_paths=list(requests),
                      unexpected_request_urls=external,
                      browser=driver.capabilities["browserVersion"],
                      chromedriver=driver.capabilities["chrome"]["chromedriverVersion"])
        write_json(destination, result)
        try:
            result["browser_console"] = driver.get_log("browser")
        except Exception as error:
            result["browser_console_capture_error"] = str(error)
        write_json(destination, result)
        require(not external, "controlled vectors requested an external resource")
        require(observed.get("ok") is True, "production runtimeVectors failed")
        require(observed["value"]["vectors"] >= 9, "production runtime vector count is incomplete")
        require(observed["value"]["secureContext"] is True, "browser loopback context is not secure")
        require("/browser/contracts.mjs" in requests and "/browser/tor-streams.mjs" in requests,
                "actual production runtime modules were not served")
        require("/browser/pkg/ctrn_bg.wasm" in requests, "actual ctrn Wasm was not loaded")
        result.update(status="passed", vectors=observed["value"]["vectors"],
                      browser=driver.capabilities["browserVersion"],
                      chromedriver=driver.capabilities["chrome"]["chromedriverVersion"],
                      external_requests=len(external), secure_context=True,
                      production_modules=["browser/contracts.mjs", "browser/tor-streams.mjs"],
                      wasm_sha256=sha(root / "browser/pkg/ctrn_bg.wasm"))
    finally:
        try:
            if driver is not None:
                driver.quit()
        finally:
            try:
                server.shutdown()
                server.server_close()
            finally:
                write_json(destination, result)


class Job:
    def __init__(self, evidence, env):
        self.evidence, self.env = evidence, env
        self.active = None
        self.stages = []

    def terminate(self):
        if self.active is not None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(self.active.pid, signal.SIGTERM)
            try:
                self.active.wait(timeout=10)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(self.active.pid, signal.SIGKILL)
                self.active.wait(timeout=10)
            # The direct child can exit before its browser/driver descendants.
            # This is only the session created by this stage, never a name match.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(self.active.pid, signal.SIGKILL)

    def stage(self, name, command, timeout=900, env=None):
        require(sha("Cargo.lock") == LOCK_SHA, "root lock changed before " + name)
        started = time.monotonic()
        code = None
        print("Starting " + name, flush=True)
        try:
            with (self.evidence / (name + ".log")).open("w") as log:
                self.active = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT,
                                               env=env or self.env, start_new_session=True)
                code = self.active.wait(timeout=timeout)
            require(code == 0, f"{name} failed; inspect retained {name}.log")
            require(sha("Cargo.lock") == LOCK_SHA, "root lock changed during " + name)
        finally:
            self.terminate()
            self.active = None
            self.stages.append({"name": name, "exit_code": code,
                                "seconds": round(time.monotonic() - started, 3)})
            write_json(self.evidence / "stages.json", self.stages)
            print(f"Finished {name}: {code}", flush=True)


def qualify():
    # Branch/event are fixed by the manual workflow, not guessed from CI flags.
    require(os.environ.get("CI_REPO_CLONE_URL") == REPOSITORY, "private Forgejo ctrn repository required")
    commit, run = os.environ["CI_COMMIT_SHA"], os.environ["CI_PIPELINE_NUMBER"]
    require(re.fullmatch(r"[0-9a-f]{40}", commit) and run.isdigit(), "invalid Crow source identity")
    require(sha("Cargo.lock") == LOCK_SHA, "reviewed root lock is required")
    archive = Path(os.environ["SOURCE_ARCHIVE"])
    require(sha(archive) == os.environ["SOURCE_SHA256"], "root archive hash mismatch")
    cache = Path(os.environ["CARGO_HOME"]) / "ctrn-v01-browser-bridge"
    cache.mkdir(exist_ok=True)
    with (cache / "job.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        evidence = cache / "evidence" / commit / run
        evidence.mkdir(parents=True, exist_ok=False)
        result = {"status": "failed", "commit": commit, "crow_repository": 149, "run": int(run), "workflow_branch": BRANCH,
                  "source_sha256": sha(archive), "scope": "controlled browser streams only",
                  "public_tor_executed": False, "source_lock_sha256": LOCK_SHA}
        job = None
        try:
            memory = next(int(line.split()[1]) for line in Path("/proc/meminfo").read_text().splitlines()
                          if line.startswith("MemAvailable:"))
            require(memory >= 8192 * 1024, "worker memory admission requires 8192 MiB")
            with tempfile.TemporaryDirectory(prefix="ctrn-bridge-job-", dir=os.environ["WORKER_TEMP_ROOT"]) as scratch_name, \
                 tempfile.TemporaryDirectory(prefix="ctrn-bridge-fonts-", dir="/tmp") as fonts:
                scratch = Path(scratch_name)
                env = dict(os.environ, TMPDIR=scratch_name, RUNNER_TEMP=scratch_name,
                           CARGO_TARGET_DIR=str(cache / "target"), CARGO_BUILD_JOBS="2", RUST_TEST_THREADS="2",
                           CARGO_PROFILE_DEV_DEBUG="0", CARGO_PROFILE_TEST_DEBUG="0", CARGO_TERM_COLOR="never",
                           CARGO_HTTP_USER_AGENT="transport-ci/1.0", CARGO_NET_GIT_FETCH_WITH_CLI="true",
                           PYTHONDONTWRITEBYTECODE="1", CMEET_BROWSER_CACHE=fonts)
                require(sha(BROWSER_SETUP) == BROWSER_SETUP_SHA, "qualified browser setup changed")
                names = ["PATH", "XDG_CACHE_HOME", "FONTCONFIG_FILE", "FONTCONFIG_PATH", "BROWSER_BIN",
                         "CHROME_BIN", "CHROMEDRIVER", "CMEET_BROWSER_PYTHON", "SE_OFFLINE", "SE_AVOID_STATS"]
                # Capture only reviewed non-secret fields; never dump the environment.
                loader = 'source "$1"; shift; for name in "$@"; do printf "%s\\0" "${!name}"; done'
                values = subprocess.check_output(["bash", "-euc", loader, "browser-setup", str(BROWSER_SETUP), *names],
                                                 env=env, timeout=30).decode().split("\0")[:-1]
                require(len(values) == len(names), "browser setup output mismatch")
                env.update(zip(names, values))
                binary_dir = Path(os.environ.get("WASM_BINDGEN_BIN_DIR", ""))
                require(binary_dir.is_absolute(), "pre-existing WASM_BINDGEN_BIN_DIR is required; no download fallback")
                bindgen, runner = binary_dir / "wasm-bindgen", binary_dir / "wasm-bindgen-test-runner"
                for binary, key in [(bindgen, "WASM_BINDGEN_CLI_SHA256"), (runner, "WASM_BINDGEN_RUNNER_SHA256")]:
                    require(binary.is_file() and os.access(binary, os.X_OK), "missing pre-existing " + binary.name)
                    require(re.fullmatch(r"[0-9a-f]{64}", os.environ.get(key, "")), key + " is required")
                    require(sha(binary) == os.environ[key], "provisioned binary hash mismatch: " + binary.name)
                packages = tomllib.loads(Path("Cargo.lock").read_text())["package"]
                abi = {package["version"] for package in packages if package["name"] == "wasm-bindgen"}
                require(len(abi) == 1, "one locked wasm-bindgen ABI required")
                abi = abi.pop()
                require(capture([str(bindgen), "--version"], env) == "wasm-bindgen " + abi, "bindgen ABI mismatch")
                runner_version = capture([str(runner), "--version"], env)
                require(runner_version.split()[-1] == abi, "test runner ABI mismatch")
                tools = {}
                for command in [["rustc", "--version"], ["cargo", "--version"], ["cargo", "clippy", "--version"],
                                ["rustfmt", "--version"], ["wasm-ld", "--version"], [env["BROWSER_BIN"], "--version"],
                                [env["CHROMEDRIVER"], "--version"], [env["CMEET_BROWSER_PYTHON"], "--version"]]:
                    tools[command[0] + " " + " ".join(command[1:])] = capture(command, env)
                require(tools["rustc --version"].startswith("rustc 1.98.1 "), "reviewed stable compiler required")
                library = Path(capture(["rustc", "--print", "target-libdir", "--target", "wasm32-unknown-unknown"], env))
                require(any(library.glob("libstd-*.rlib")), "provisioned stable Wasm std is missing")
                require(capture([env["CMEET_BROWSER_PYTHON"], "-c", "import selenium; print(selenium.__version__)"], env) == "4.40.0",
                        "qualified Selenium library is missing or changed")
                write_json(evidence / "toolchain.json", dict(tools, wasm_bindgen=abi, runner=runner_version,
                           bindgen_path=str(bindgen), runner_path=str(runner), bindgen_sha256=sha(bindgen),
                           runner_sha256=sha(runner), browser_setup_sha256=BROWSER_SETUP_SHA, wasm_std=str(library)))
                job = Job(evidence, env)
                bundle = Path(os.environ["FERRY_SOURCE_BUNDLE"])
                require(sha(bundle) == FERRY_BUNDLE_SHA, "reviewed Ferry bundle required")
                mirror = scratch / "cfry.git"
                job.stage("ferry-bundle", ["git", "clone", "--quiet", "--mirror", str(bundle), str(mirror)], 60)
                require(capture(["git", "--git-dir=" + str(mirror), "rev-parse", "refs/heads/main"], env) == FERRY_REV,
                        "Ferry bundle branch does not match reviewed lock")
                ferry_sources = {p.get("source") for p in packages if p["name"] == "cfry"}
                require(ferry_sources == {"git+https://git.corbet.ch/corbet-libre/cfry.git?branch=main#" + FERRY_REV},
                        "root lock does not select exact reviewed Ferry")
                ferry_lock = subprocess.check_output(["git", "--git-dir=" + str(mirror), "show", FERRY_REV + ":Cargo.lock"], env=env, timeout=30)
                require(hashlib.sha256(ferry_lock).hexdigest() == FERRY_LOCK_SHA, "Ferry committed lock changed")
                Path("cfry-Cargo.lock").write_bytes(ferry_lock)
                (evidence / "cfry-Cargo.lock").write_bytes(ferry_lock)
                shutil.copyfile("Cargo.lock", evidence / "Cargo.lock")
                env.update(GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="url.file://" + str(mirror) + ".insteadOf",
                           GIT_CONFIG_VALUE_0="https://git.corbet.ch/corbet-libre/cfry.git",
                           GIT_CONFIG_KEY_1="url.file://" + str(mirror) + ".insteadOf",
                           GIT_CONFIG_VALUE_1="https://git.corbet.ch/corbet-libre/cfry")
                write_json(evidence / "ferry-source.json", {"revision": FERRY_REV, "bundle_sha256": sha(bundle), "lock_sha256": FERRY_LOCK_SHA})
                job.stage("metadata", ["cargo", "metadata", "--locked", "--format-version", "1", "--all-features"], 600)
                job.stage("dependency-policy", ["python3", ".github/check-first-party.py"], 60)
                job.stage("fmt", ["cargo", "fmt", "--all", "--check"], 120)
                job.stage("clippy", ["cargo", "clippy", "--locked", "--all-targets", "--all-features", "--", "-D", "warnings"], 1800)
                job.stage("native", ["cargo", "test", "--locked", "--all-features"], 1200)
                job.stage("browser-typescript", ["esbuild", "browser/tor-streams.ts", "--format=esm", "--target=es2022",
                                                 "--outfile=browser/tor-streams.mjs"], 60)
                job.stage("wasm-library", ["cargo", "build", "--locked", "--target", "wasm32-unknown-unknown", "--no-default-features", "--lib"], 1800)
                job.stage("wasm-compile", ["cargo", "test", "--locked", "--target", "wasm32-unknown-unknown", "--no-default-features",
                                          "--test", "browser_bridge", "--no-run", "--message-format=json"], 1800)
                compiled = []
                for line in (evidence / "wasm-compile.log").read_text().splitlines():
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if item.get("reason") == "compiler-artifact" and item["target"]["name"] == "browser_bridge" and item["profile"]["test"]:
                        compiled.extend(Path(name) for name in item["filenames"] if name.endswith(".wasm"))
                require(len(compiled) == 1, "one actual browser_bridge Wasm artifact required")
                tests = re.findall(r"#\[wasm_bindgen_test\]\s*async fn (\w+)\(", Path("tests/browser_bridge.rs").read_text())
                require(len(tests) == TEST_COUNT, "review browser test inventory before changing expected count")
                profile = scratch / "wasm-browser-profile"
                webdriver_json = evidence / "wasm-webdriver.json"
                arguments = ["--no-sandbox", "--disable-dev-shm-usage", "--no-first-run", "--no-default-browser-check",
                             "--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-proxy-server",
                             "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1",
                             "--enable-logging", "--log-file=" + str(evidence / "wasm-chromium.log"),
                             "--user-data-dir=" + str(profile)]
                write_json(webdriver_json, {"goog:chromeOptions": {"binary": env["BROWSER_BIN"], "args": arguments}})
                env.update(WASM_BINDGEN_USE_BROWSER="1", WASM_BINDGEN_TEST_TIMEOUT="120", CHROME=env["BROWSER_BIN"],
                           WASM_BINDGEN_TEST_WEBDRIVER_JSON=str(webdriver_json))
                env.pop("NO_HEADLESS", None)
                # Preserve generated modules and driver diagnostics even when
                # Chromium cannot load the test graph before the runner starts.
                shutil.copyfile(compiled[0], evidence / "browser_bridge.wasm")
                build = scratch / "wasm-test-build"
                build.mkdir()
                env.update(TMPDIR=str(build), WASM_BINDGEN_KEEP_TEST_BUILD="1",
                           CHROMEDRIVER_ARGS=shlex.join(["--verbose", "--log-path=" + str(evidence / "wasm-driver.log")]))
                try:
                    job.stage("wasm-browser", [str(runner), str(compiled[0]), "--nocapture"], 300)
                finally:
                    env["TMPDIR"] = scratch_name
                    env.pop("WASM_BINDGEN_KEEP_TEST_BUILD", None)
                    env.pop("CHROMEDRIVER_ARGS", None)
                    retained = re.findall(r"^Retaining temporary build output folder: (.+)$",
                                          (evidence / "wasm-browser.log").read_text(), re.MULTILINE)
                    require(len(retained) <= 1, "ambiguous retained runner output")
                    if retained:
                        generated = Path(retained[0]).resolve()
                        require(generated.parent == build.resolve(), "runner output escaped its temporary root")
                        files = list(generated.rglob("*"))
                        require(len(files) <= 10000 and all(not path.is_symlink() for path in files),
                                "invalid generated runner tree")
                        require(sum(path.stat().st_size for path in files if path.is_file()) <= 256 * 1024 * 1024,
                                "generated runner output exceeds evidence bound")
                        shutil.copytree(generated, evidence / "wasm-test-build")
                browser_log = (evidence / "wasm-browser.log").read_text()
                require(re.search(r"test result: ok\.\s+12 passed;\s+0 failed;\s+0 ignored;", browser_log),
                        "runner did not report all 12 actual browser tests passing")
                require(all(name in browser_log for name in tests), "runner evidence omitted a required test name")
                wasm = Path(env["CARGO_TARGET_DIR"]) / "wasm32-unknown-unknown/debug/ctrn.wasm"
                job.stage("wasm-export", [str(bindgen), "--target", "web", "--out-dir", "browser/pkg", "--out-name", "ctrn", str(wasm)], 120)
                # Use a different disposable profile; never reopen the runner's profile.
                arguments[-1] = "--user-data-dir=" + str(scratch / "vectors-browser-profile")
                arguments[-2] = "--log-file=" + str(evidence / "vectors-chromium.log")
                webdriver_json = evidence / "vectors-webdriver.json"
                write_json(webdriver_json, {"goog:chromeOptions": {"binary": env["BROWSER_BIN"], "args": arguments}})
                env["WASM_BINDGEN_TEST_WEBDRIVER_JSON"] = str(webdriver_json)
                job.stage("runtime-vectors", [env["CMEET_BROWSER_PYTHON"], __file__, "vectors", str(evidence / "runtime-vectors.json")], 180)
                vectors = json.loads((evidence / "runtime-vectors.json").read_text())
                require(vectors["status"] == "passed" and vectors["vectors"] >= 9, "actual JS vectors failed")
                result.update(status="passed", browser_tests=TEST_COUNT, tests=tests, runtime_vectors=vectors["vectors"],
                              browser_test_wasm_sha256=sha(compiled[0]), library_wasm_sha256=sha(wasm),
                              native_checks=["fmt", "clippy", "native"], browser_execution="actual Chromium")
        except BaseException as error:
            if job is not None:
                job.terminate()
            result["failure"] = str(error)
            raise
        finally:
            write_json(evidence / "result.json", result)
            write_json(evidence / "SHA256SUMS.json", {str(path.relative_to(evidence)): sha(path)
                       for path in evidence.rglob("*") if path.is_file() and path.name != "SHA256SUMS.json"})
            print("Retained controlled bridge evidence: " + str(evidence), flush=True)


if __name__ == "__main__":
    if sys.argv[1:] and sys.argv[1] == "vectors":
        browser_vectors(sys.argv[2])
    else:
        def interrupted(_signal, _frame):
            raise RuntimeError("bounded worker run interrupted")
        signal.signal(signal.SIGTERM, interrupted)
        qualify()
