#!/usr/bin/env python3
"""Check combined or split containers using disposable SQLite and a local webhook."""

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


def docker(*args, stdin=None):
    result = subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True)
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
    parser.add_argument("--split", action="store_true", help="migrate, then start serve and worker separately")
    args = parser.parse_args()
    suffix = secrets.token_hex(6)
    name, volume = "dnsmgr-check-" + suffix, "dnsmgr-check-data-" + suffix
    worker = name + "-worker" if args.split else name
    containers = [worker, name] if args.split else [name]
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
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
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

    def stop_cleanly():
        for container in containers:
            docker("stop", "--time", "30", container)
            state = json.loads(docker("inspect", container))[0]["State"]
            assert state["ExitCode"] == 0 and not state["OOMKilled"], container + " did not stop cleanly"

    try:
        with tempfile.TemporaryDirectory(prefix="dnsmgr-single-check-") as private:
            token = secrets.token_hex(24)
            env = Path(private) / "env"
            env.write_text("DATABASE_DSN_FILE=/data/fixture.dsn\nSTATE_DIR=/data\nLISTEN_ADDR=127.0.0.1:" + str(port) + "\nPUBLIC_URL=" + base + "\nSETUP_TOKEN_FILE=/data/fixture.setup\nWORKER_CONCURRENCY=1\n")
            os.chmod(env, 0o600)
            docker("volume", "create", volume)
            common = ["--pull=never", "--env-file", str(env), "--volume", volume + ":/data"]
            docker("run", "--rm", "-i", "--network", "none", *common, "--entrypoint", "/bin/sh", args.image,
                   "-ec", "umask 077; printf %s sqlite:/data/check.sqlite >/data/fixture.dsn; cat >/data/fixture.setup", stdin=token)
            if args.split:
                docker("run", "--rm", "--network", "none", *common, args.image, "migrate")
            command = ["serve"] if args.split else []
            docker("run", "--detach", "--name", name, "--network", "host", *common, args.image, *command)
            wait_for(ready, "HTTP service did not become ready")
            info = json.loads(docker("inspect", name))[0]
            assert info["Config"]["Cmd"] == (command or ["run"]), "unexpected image command"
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

            if args.split:
                assert api("/api/v1/jobs/" + job["id"])["job"]["state"] == "queued" and not received.is_set()
                docker("run", "--detach", "--name", worker, "--network", "host", *common, args.image, "worker")
            wait_for(finished, "Worker did not execute the API-submitted job")
            assert received.wait(2), "local webhook never received notification"
            logs = docker("logs", name)
            assert "worker started" in docker("logs", worker) and "API listening" in logs
            if args.split:
                assert "worker started" not in logs and "API listening" not in docker("logs", worker)
            key_before = docker("exec", name, "sha256sum", "/data/master.key")
            stop_cleanly()
            for container in reversed(containers):
                docker("start", container)
            wait_for(ready, "restart failed")
            assert api("/api/v1/setup")["installed"], "restart lost the database"
            assert docker("exec", name, "sha256sum", "/data/master.key") == key_before, "restart changed the master key"
            assert api("/api/v1/objects/notification_channels/" + channel["id"])["id"] == channel["id"], "restart lost the channel"
            assert api("/api/v1/jobs/" + job["id"])["job"]["state"] == "succeeded", "restart lost completed task"
            received.clear()
            job = api("/api/v1/objects/notification_channels/" + channel["id"] + "/actions/test", {})["job"]
            wait_for(finished, "Worker did not recover after restart")
            assert received.wait(2), "webhook did not receive post-restart notification"
            stop_cleanly()
            mode = "Split migrate/serve/worker" if args.split else "Single container with automatic migrations"
            print(mode + " passed. Non-root HTTP, API-submitted notifications, SIGTERM, restart, persistent database and master key.")
    finally:
        subprocess.run(["docker", "rm", "--force", *containers], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["docker", "volume", "rm", volume], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        remote.shutdown()
        remote.server_close()


if __name__ == "__main__":
    main()
