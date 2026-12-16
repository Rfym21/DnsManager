#!/usr/bin/env python3
"""Check the default Docker command using disposable SQLite and a local webhook."""

import argparse
import http.cookiejar
import http.server
import json
import os
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path


def docker(*args):
    result = subprocess.run(["docker", *args], capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError("docker " + args[0] + " failed: " + result.stderr.strip())
    return result.stdout.strip()


def wait_for(check, message, timeout=30):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = check()
        if value:
            return value
        time.sleep(0.1)
    raise RuntimeError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="local image built from current source")
    args = parser.parse_args()
    suffix = secrets.token_hex(6)
    name, volume = "dnsmgr-check-" + suffix, "dnsmgr-check-data-" + suffix
    received = threading.Event()

    class Webhook(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if body.get("event") == "test":
                received.set()
            self.send_response(200)
            self.end_headers()

        def log_message(self, *unused):
            pass

    remote = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Webhook)
    threading.Thread(target=remote.serve_forever, daemon=True).start()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    base = "http://127.0.0.1:" + str(port)
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    csrf = ""

    def api(path, body=None):
        headers = {"Origin": base, "Content-Type": "application/json", "X-CSRF-Token": csrf}
        request = urllib.request.Request(base + path, data=None if body is None else json.dumps(body).encode(), headers=headers)
        with opener.open(request, timeout=3) as response:
            return json.load(response)

    def ready():
        try:
            return api("/health/ready").get("status") == "ok"
        except (OSError, urllib.error.URLError):
            return False

    try:
        with tempfile.TemporaryDirectory(prefix="dnsmgr-single-check-") as private:
            token = secrets.token_hex(24)
            env = Path(private) / "env"
            env.write_text("DATABASE_DSN=sqlite:/data/check.sqlite\nSTATE_DIR=/data\nLISTEN_ADDR=127.0.0.1:" + str(port) + "\nPUBLIC_URL=" + base + "\nSETUP_TOKEN=" + token + "\nWORKER_CONCURRENCY=1\n")
            os.chmod(env, 0o600)
            docker("volume", "create", volume)
            docker("run", "--detach", "--name", name, "--network", "host", "--env-file", str(env), "--volume", volume + ":/data", args.image)
            wait_for(ready, "default command did not migrate and start HTTP")
            info = json.loads(docker("inspect", name))[0]
            assert info["Config"]["Cmd"] == ["run"], "image default must run API and Worker"
            assert info["Config"]["User"] == "10001:10001", "runtime must retain non-root user"
            assert not api("/api/v1/setup")["installed"]
            session = api("/api/v1/setup", {"username": "isolated-check", "password": secrets.token_hex(16), "setup_token": token})
            csrf = session["csrf_token"]
            channel = api("/api/v1/objects/notification_channels", {"name": "local webhook", "active": True, "data": {"provider": "webhook", "config": {"url": "http://127.0.0.1:" + str(remote.server_port)}, "events": ["manual-check-only"]}})
            job = api("/api/v1/objects/notification_channels/" + channel["id"] + "/actions/test", {})["job"]

            def finished():
                current = api("/api/v1/jobs/" + job["id"])["job"]
                assert current["state"] not in ("failed", "unknown", "cancelled"), "notification job failed"
                return current["state"] == "succeeded"

            wait_for(finished, "combined Worker did not execute the API-submitted job")
            assert received.wait(2), "local webhook never received notification"
            logs = docker("logs", name)
            assert "worker started" in logs and "API listening" in logs
            key_before = docker("exec", name, "sha256sum", "/data/master.key")
            docker("stop", "--time", "30", name)
            state = json.loads(docker("inspect", name))[0]["State"]
            assert state["ExitCode"] == 0 and not state["OOMKilled"], "SIGTERM did not stop cleanly"
            docker("start", name)
            wait_for(ready, "restart failed")
            assert api("/api/v1/setup")["installed"], "restart lost the database"
            assert docker("exec", name, "sha256sum", "/data/master.key") == key_before, "restart changed the master key"
            assert api("/api/v1/objects/notification_channels/" + channel["id"])["id"] == channel["id"], "restart lost the channel"
            assert api("/api/v1/jobs/" + job["id"])["job"]["state"] == "succeeded", "restart lost completed task"
            docker("stop", "--time", "30", name)
            assert json.loads(docker("inspect", name))[0]["State"]["ExitCode"] == 0
            print("Single container passed: default run, automatic migrations, non-root HTTP, API-submitted notification, SIGTERM, restart, persistent database and master key.")
    finally:
        subprocess.run(["docker", "rm", "--force", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["docker", "volume", "rm", volume], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        remote.shutdown()
        remote.server_close()


if __name__ == "__main__":
    main()
