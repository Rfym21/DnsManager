#!/usr/bin/env python3
"""Exercise two local CLI versions against newly created, disposable databases."""

import argparse
import http.cookiejar
import json
import os
import secrets
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.request
from contextlib import closing, contextmanager
from pathlib import Path


def fixture(path, key=None, connection=None):
    path.mkdir(mode=0o700)
    dsn = path / "fixture.dsn"
    dsn.write_text(connection or "sqlite:" + str(path / "app.sqlite"))
    dsn.chmod(0o600)
    if key:
        shutil.copy(key, path / "master.key")
    return {"STATE_DIR": str(path), "DATABASE_DSN_FILE": str(dsn), "GOMAXPROCS": "2"}


def run(binary, env, *args, reject=False):
    result = subprocess.run([binary, *args], env=env, capture_output=True, text=True, timeout=30)
    if bool(result.returncode) != reject:
        raise RuntimeError(f"unexpected {args[0]} exit {result.returncode}")
    if not reject and args[0] in ("backup", "restore"):
        return json.loads(result.stdout.splitlines()[-1])


def db_state(env):
    path = Path(env["STATE_DIR"]) / "app.sqlite"
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        return tuple(db.execute(query).fetchone()[0] for query in (
            "SELECT MAX(version_id) FROM goose_db_version WHERE is_applied",
            "SELECT COUNT(*) FROM users", "SELECT COUNT(*) FROM objects"))


@contextmanager
def databases(engine):
    """Never accept an existing server, volume, key or connection string."""
    if engine == "sqlite":
        yield fixture, db_state
        return

    mysql = engine == "mysql"
    image, port, variable = ("mysql:8.4", "3306", "MYSQL_ROOT_PASSWORD") if mysql else (
        "postgres:18", "5432", "POSTGRES_PASSWORD")
    token = os.urandom(24).hex()
    env = {**os.environ, variable: token}
    cid = subprocess.check_output([
        "docker", "run", "--pull=never", "--rm", "--detach", "--label", "dnsmgr-archive-check=isolated",
        "--env", variable, "--publish", "127.0.0.1::" + port, image,
    ], text=True, env=env).strip()
    try:
        host = subprocess.check_output(["docker", "port", cid, port + "/tcp"], text=True).strip()
        if not host.startswith("127.0.0.1:") or not host.split(":", 1)[1].isdigit():
            raise RuntimeError("expected a loopback-only database port")

        def sql(query, db=None):
            if mysql:
                command = ["--env", "MYSQL_PWD", cid, "mysql", "-uroot", "-h127.0.0.1", "-N", "-B"]
                if db:
                    command.append(db)
                command.extend(["-e", query])
            else:
                command = ["--env", "PGPASSWORD", cid, "psql", "-h127.0.0.1", "-U", "postgres", "-v", "ON_ERROR_STOP=1",
                           "-A", "-t", "-F", "\t", "-d", db or "postgres", "-c", query]
            return subprocess.check_output(["docker", "exec", *command], text=True, timeout=10,
                                           stderr=subprocess.PIPE, env={**env, "MYSQL_PWD" if mysql else "PGPASSWORD": token})

        for _ in range(90):
            try:
                if sql("SELECT 1").strip() == "1":
                    break
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                pass
            time.sleep(1)
        else:
            raise RuntimeError(image + " did not become ready")

        names = {}

        def create(path, key=None):
            db = "archive_fixture_" + str(len(names))
            sql("CREATE DATABASE " + db + (" CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci" if mysql else ""))
            names[str(path)] = db
            connection = (f"root:{token}@tcp({host})/{db}" if mysql else
                          f"postgres://postgres:{token}@{host}/{db}?sslmode=disable")
            return fixture(path, key, connection)

        def state(config):
            row = sql("SELECT (SELECT MAX(version_id) FROM goose_db_version WHERE is_applied), "
                      "(SELECT COUNT(*) FROM users), (SELECT COUNT(*) FROM objects)", names[config["STATE_DIR"]])
            return tuple(map(int, row.split()))

        yield create, state
    finally:
        subprocess.run(["docker", "rm", "--force", "--volumes", cid], check=True, stdout=subprocess.DEVNULL)


@contextmanager
def serve(binary, env):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        address = "127.0.0.1:" + str(probe.getsockname()[1])
    base = "http://" + address
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    child = subprocess.Popen([binary, "serve"], env={**env, "LISTEN_ADDR": address, "PUBLIC_URL": base}, stdout=subprocess.DEVNULL)

    def api(route, data=None, csrf=""):
        headers = {"Content-Type": "application/json", "Origin": base, "X-CSRF-Token": csrf}
        body = None if data is None else json.dumps(data).encode()
        with opener.open(urllib.request.Request(base + route, body, headers), timeout=5) as response:
            return json.load(response)

    try:
        for _ in range(100):
            if child.poll() is not None:
                raise RuntimeError("isolated service stopped before readiness")
            try:
                if api("/health/ready").get("status") == "ok":
                    break
            except OSError:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("isolated service did not start")
        yield api
    finally:
        child.terminate()
        try:
            child.wait(timeout=15)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
            raise
        if child.returncode:
            raise RuntimeError("isolated service did not shut down cleanly")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous", required=True, type=Path, help="pre-upgrade CLI supporting the selected engine")
    parser.add_argument("--engine", choices=("sqlite", "mysql", "postgres"), default="sqlite")
    parser.add_argument("--current", required=True, type=Path, help="CLI built from the current source")
    args = parser.parse_args()
    old, new = args.previous.resolve(strict=True), args.current.resolve(strict=True)
    os.umask(0o077)
    if not __debug__:
        parser.error("run without -O so verification assertions are enabled")
    with tempfile.TemporaryDirectory(prefix="dnsmgr-archive-check-") as private, databases(args.engine) as (create, state):
        root = Path(private).resolve()
        source = create(root / "original")
        run(old, source, "migrate")
        login = {"username": "upgrade-check", "password": secrets.token_urlsafe(24)}
        with serve(old, source) as api:
            csrf = api("/api/v1/setup", login)["csrf_token"]
            channel = api("/api/v1/objects/notification_channels", {
                "name": "local upgrade fixture", "active": False,
                "data": {"provider": "webhook", "config": {"url": "http://127.0.0.1:1"}, "events": ["manual-check-only"]},
            }, csrf)
        archive = ["--archive", str(root / "previous.enc"), "--go-frozen"]
        before = run(old, source, "backup", *archive)["schema_version"]
        assert state(source) == (before, 1, 1)
        wrong = create(root / "wrong-key")
        run(old, wrong, "migrate")
        run(old, wrong, "restore", *archive, "--dry-run", reject=True)
        assert state(wrong) == (before, 0, 0)
        key = root / "original" / "master.key"
        target = create(root / "restored", key)
        run(old, target, "migrate")
        run(old, target, "restore", *archive, "--dry-run")
        assert state(target) == (before, 0, 0)
        run(old, target, "restore", *archive)
        assert state(target) == (before, 1, 1)
        run(new, target, "migrate")
        after, users, objects = state(target)
        assert after > before and (users, objects) == (1, 1)
        assert (root / "restored" / "master.key").read_bytes() == key.read_bytes()
        regenerated = ["--archive", str(root / "current.enc"), "--go-frozen"]
        run(new, target, "backup", *regenerated)
        clean = create(root / "current", key)
        run(new, clean, "migrate")
        run(new, clean, "restore", *regenerated, "--dry-run")
        assert state(clean) == (after, 0, 0)
        run(new, clean, "restore", *regenerated)
        assert state(clean) == (after, 1, 1)
        with serve(new, clean) as api:
            assert api("/api/v1/auth/login", login)["user"]["username"] == login["username"]
            obj = api("/api/v1/objects/notification_channels/" + channel["id"])
            assert obj["id"] == channel["id"] and obj["name"] == channel["name"]
        print(f"{args.engine} schema {before} -> {after} passed. Wrong key rejected, both dry runs empty, both restores valid, login and object readable.")


if __name__ == "__main__":
    main()
