import json
import os
import re
import secrets
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from contextlib import contextmanager, suppress
from pathlib import Path

from test_dialogue import BIN, terminal


FIXTURE = BIN.parent / "examples/session_fixture"
PROFILE = "report-service"
ALIASES = ["report-token", "report-signing-key"]
CONSOLE = b"[status / unlock / lock / quit] > "


def sign(path, identifier):
    subprocess.run(
        ["/usr/bin/codesign", "--force", "--sign", "-", "--options", "runtime",
         "--identifier", identifier, path],
        capture_output=True, check=True,
    )
    signature = subprocess.run(
        ["/usr/bin/codesign", "-dv", "--verbose=4", path],
        capture_output=True, check=True, text=True,
    )
    return re.search(r"^CDHash=([0-9a-f]{40})$", signature.stderr, re.MULTILINE)[1]


def wait_for(predicate, timeout=6):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError("Timed out waiting for Kee fixture state")
        time.sleep(0.03)


class Fixture:
    def __init__(self, path):
        self.path = path
        self.kee = path / "kee"
        self.broker = path / "broker"
        self.consumer = path / "report-service"
        self.audit_path = path / "audit.jsonl"
        self.desktop_state_path = path / "desktop-state"
        self.password = secrets.token_hex(24).encode()
        self.credentials = [secrets.token_hex(24).encode() for _ in ALIASES]
        shutil.copyfile(BIN, self.kee)
        shutil.copyfile(FIXTURE, self.broker)
        shutil.copyfile(FIXTURE, self.consumer)
        self.kee.chmod(0o700)
        self.broker.chmod(0o700)
        self.consumer.chmod(0o700)
        sign(self.kee, "kee.cli.fixture")
        self.kee_cdhash = sign(self.broker, "kee.broker.fixture")
        self.consumer_cdhash = sign(self.consumer, "kee.consumer.fixture")
        subprocess.run(
            [self.consumer, "seed", path, self.consumer_cdhash],
            input=b"\n".join([self.password, *self.credentials, b""]),
            capture_output=True, check=True,
        )

    def run(self, *args):
        return subprocess.run(
            [self.kee, *args], env=dict(os.environ, KEE_HOME=str(self.path)),
            text=True, capture_output=True, check=True,
        ).stdout

    def history(self):
        return [json.loads(line) for line in self.run("audit").splitlines()]

    def request(self, requester, alias=None):
        command = [self.consumer, "request", self.service_socket, requester]
        if alias is not None:
            command.extend(["--alias", alias])
        return subprocess.run(command, capture_output=True, check=True, text=True, timeout=10).stdout.strip()

    def desktop_state(self, generation, active):
        staging = self.desktop_state_path.with_suffix(".next")
        staging.write_text(f"{generation} {'active' if active else 'inactive'}\n")
        staging.replace(self.desktop_state_path)

    @contextmanager
    def running(self, ttl=30, simulate_desktop=True):
        self.service_socket = self.path / "report.sock"
        command = ["broker", PROFILE, "--ttl-seconds", str(ttl)]
        if simulate_desktop:
            self.desktop_state(0, True)
            command.extend(["--desktop-state", str(self.desktop_state_path)])
        with terminal(command, self.path, 115, self.broker) as tty:
            self.tty = tty
            ready = tty.wait(CONSOLE)
            self.socket = Path(re.search(rb"Session socket .+? (/private/tmp/[^\r\n]+)", ready)[1].decode())
            service = subprocess.Popen(
                [self.consumer, "serve", self.service_socket, self.socket, self.kee_cdhash, self.path / "expected"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                wait_for(self.service_socket.is_socket)
                yield self
            finally:
                service.terminate()
                service.wait(timeout=6)
                with suppress(FileNotFoundError):
                    self.service_socket.unlink()
                os.write(tty.fd, b"quit\n")
                wait_for(lambda: not self.socket.exists())

    def unlock(self):
        review = self.tty.send(b"unlock\n", b"Database password")
        if termios.tcgetattr(self.tty.fd)[3] & termios.ECHO:
            raise AssertionError("Kee left terminal echo enabled during unlock")
        self.tty.send(self.password + b"\n", b"Unlocked")
        self.tty.wait(CONSOLE, len(self.tty.transcript) - 70)
        return review


@unittest.skipUnless(sys.platform == "darwin", "Kee session prototype requires macOS")
class SessionTests(unittest.TestCase):
    def test_production_session_rejects_an_unprotected_installation(self):
        with tempfile.TemporaryDirectory(prefix="kee-fixture-", dir="/private/tmp") as path:
            fixture = Fixture(Path(path))
            with terminal(["session", PROFILE, "--policy-dir", path],
                          fixture.path, 115, fixture.kee) as tty:
                tty.wait(b"outside a trusted installation")
                self.assertNotIn(b"Database password", tty.transcript)

    def test_signed_recipient_reuses_group_and_records_visible_requesters(self):
        with tempfile.TemporaryDirectory(prefix="kee-fixture-", dir="/private/tmp") as path:
            fixture = Fixture(Path(path))
            mappings = json.loads(fixture.run("mappings", "--filter", PROFILE, "--json"))
            self.assertEqual({row["alias"] for row in mappings}, set(ALIASES))
            self.assertTrue(all(row["session_profiles"] == [PROFILE] for row in mappings))
            self.assertTrue(all("entry" not in row and "source" not in row for row in mappings))
            self.assertIn("entry", json.loads(fixture.run("mappings", "--filter", "REPORT_TOKEN_0", "--details", "--json"))[0])

            with fixture.running():
                self.assertEqual(fixture.request("/root/alpha"), "pending")
                self.assertEqual(fixture.request("/root/alpha"), "pending")
                self.assertEqual(fixture.request("/root/beta"), "pending")
                self.assertNotIn(b"Database password", fixture.tty.transcript)
                fixture.tty.send(b"unlock\n", b"Database password")
                fixture.tty.send(b"\n", b"Could not open Kee session")
                self.assertEqual(fixture.request("/root/alpha"), "pending")
                review = fixture.unlock()
                for label in [*ALIASES, "/root/alpha", "/root/beta", PROFILE, fixture.consumer_cdhash]:
                    self.assertIn(label.encode(), review)
                self.assertNotIn(fixture.password, fixture.tty.transcript)
                self.assertEqual(fixture.request("/root/alpha"), "ok")
                self.assertEqual(fixture.request("/root/beta"), "ok")
                self.assertEqual(fixture.request("/root/alpha", alias="undeclared"), "denied")
                with socket.socket(socket.AF_UNIX) as unapproved:
                    unapproved.settimeout(4)
                    unapproved.connect(str(fixture.socket))
                    with unapproved.makefile("rb") as response:
                        size = struct.unpack("!I", response.read(4))[0]
                        self.assertEqual(json.loads(response.read(size)), "denied")
                        self.assertEqual(response.read(), b"")
                fixture.audit_path.chmod(0o644)
                try:
                    self.assertEqual(fixture.request("/root/alpha"), "unavailable")
                finally:
                    fixture.audit_path.chmod(0o600)
                fixture.tty.send(b"lock\n", b"Locked")
                self.assertEqual(fixture.request("/root/beta"), "pending")

            with fixture.running():
                self.assertEqual(fixture.request("/root/beta"), "pending")

            history = fixture.history()
            outcomes = {event["outcome"] for event in history}
            self.assertTrue({
                "started", "pending", "unlock_aborted", "unlocked", "authorized", "denied_aliases",
                "denied_peer", "locked", "stopped",
            }.issubset(outcomes))
            self.assertEqual(len([event for event in history if event["outcome"] == "unlocked"]), 1)
            self.assertEqual(len({event["kee_session"] for event in history}), 2)
            allowed = [event for event in history if event["outcome"] == "authorized"]
            self.assertEqual({event["caller"]["reported_session"] for event in allowed}, {"/root/alpha", "/root/beta"})
            self.assertTrue(all(event["recipient_cdhash"] == fixture.consumer_cdhash for event in allowed))
            denied = next(event for event in history if event["outcome"] == "denied_aliases")
            self.assertEqual(denied["unmatched_alias_count"], 1)
            self.assertEqual(denied["aliases"], [])
            self.assertTrue(all(event["at"].endswith("Z") for event in history))
            self.assertEqual(stat.S_IMODE(fixture.audit_path.stat().st_mode), 0o600)
            for name in ["synthetic.kdbx", "config.json", "access.json", "session-profiles.json", "expected", "audit.jsonl"]:
                data = (fixture.path / name).read_bytes()
                self.assertFalse(any(value in data for value in [fixture.password, *fixture.credentials]), name)
            self.assertFalse(any(value in fixture.tty.transcript for value in [fixture.password, *fixture.credentials]))

    def test_expiry_runs_without_another_request(self):
        with tempfile.TemporaryDirectory(prefix="kee-fixture-", dir="/private/tmp") as path:
            fixture = Fixture(Path(path))
            with fixture.running(ttl=3):
                self.assertEqual(fixture.request("expiry"), "pending")
                fixture.unlock()
                self.assertEqual(fixture.request("expiry"), "ok")
                wait_for(lambda: any(event["outcome"] == "expired" for event in fixture.history()))
                self.assertEqual(fixture.request("expiry"), "pending")

    def test_desktop_loss_and_return_require_a_fresh_local_unlock(self):
        with tempfile.TemporaryDirectory(prefix="kee-fixture-", dir="/private/tmp") as path:
            fixture = Fixture(Path(path))
            with fixture.running():
                self.assertEqual(fixture.request("desktop-test"), "pending")
                fixture.unlock()
                self.assertEqual(fixture.request("desktop-test"), "ok")
                fixture.desktop_state(1, False)
                wait_for(lambda: any(event["outcome"] == "revoked_desktop" for event in fixture.history()))
                self.assertEqual(fixture.request("desktop-test"), "pending")
                fixture.tty.send(b"unlock\n", b"requires the active macOS desktop")

                fixture.desktop_state(2, True)
                time.sleep(0.15)
                self.assertEqual(fixture.request("desktop-test"), "pending")
                fixture.tty.send(b"unlock\n", b"Database password")
                fixture.desktop_state(3, True)
                time.sleep(0.15)
                fixture.tty.send(fixture.password + b"\n", b"desktop changed during approval")
                self.assertEqual(fixture.request("desktop-test"), "pending")

                fixture.unlock()
                self.assertEqual(fixture.request("desktop-test"), "ok")
                fixture.desktop_state(4, True)
                wait_for(lambda: sum(event["outcome"] == "revoked_desktop" for event in fixture.history()) == 2)
                self.assertEqual(fixture.request("desktop-test"), "pending")
