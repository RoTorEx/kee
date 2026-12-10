import json
import os
import secrets
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from test_dialogue import BIN, terminal


def wait_for(predicate, timeout=8):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError("Timed out waiting for Kee broker condition")
        time.sleep(0.04)


def run_kee(home, *args, input_bytes=None, check=True):
    return subprocess.run(
        [BIN, *args],
        env=dict(os.environ, KEE_HOME=str(home)),
        input=input_bytes,
        capture_output=True,
        check=check,
    )


class BrokerAndHttpTests(unittest.TestCase):
    def test_multi_profile_broker_http_proxy_scrubbing_and_mixed_kee_run(self):
        with tempfile.TemporaryDirectory(prefix="kee-broker-e2e-", dir="/private/tmp") as tmp:
            root = Path(tmp)
            home = root / "kee-home"
            home.mkdir(mode=0o700)
            vault = root / "tech.kdbx"
            master = f"master-{secrets.token_hex(12)}"
            cf_token = f"cf_tok_{secrets.token_hex(12)}"
            pb_api = f"pk1_{secrets.token_hex(10)}"
            pb_sec = f"sk1_{secrets.token_hex(10)}"
            cert_bytes = b"\x00BIN_CERT\xff\nline2"

            # Create synthetic KDBX4 vault using keepassxc-cli / pykeepass-free rust fixture?
            # We already have keepassxc-cli on macOS OR we can build via kee add/session_fixture!
            # Use pykeepass? Wait: let's check if keepassxc-cli is available; it is (tested by make check).
            # Create empty vault + entries via keepassxc-cli cleanly.
            subprocess.run(
                ["/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli", "db-create", "-p", str(vault)],
                input=f"{master}\n{master}\n".encode(),
                capture_output=True,
                check=True,
            )
            subprocess.run(
                ["/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli", "add", "-p", str(vault), "cf-entry"],
                input=f"{master}\n{cf_token}\n".encode(),
                capture_output=True,
                check=True,
            )
            subprocess.run(
                ["/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli", "add", "-p", str(vault), "pb-key"],
                input=f"{master}\n{pb_api}\n".encode(),
                capture_output=True,
                check=True,
            )
            subprocess.run(
                ["/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli", "add", "-p", str(vault), "pb-sec"],
                input=f"{master}\n{pb_sec}\n".encode(),
                capture_output=True,
                check=True,
            )
            cert_src = root / "cert.bin"
            cert_src.write_bytes(cert_bytes)
            subprocess.run(
                ["/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli", "attachment-import", str(vault), "cf-entry", "cert.bin", str(cert_src)],
                input=f"{master}\n".encode(),
                capture_output=True,
                check=True,
            )

            # Configure tech scope & identify UUIDs via kee
            run_kee(home, "config", "--scope", "tech", "--database", str(vault))
            # Seed temporary path bindings to identify UUIDs, then bind cleanly by UUID
            temp_cat = root / "seed.json"
            temp_cat.write_text(json.dumps({
                "version": 1,
                "database": str(vault),
                "secrets": {
                    "cf": {"entry": "cf-entry", "field": "Password", "env": "CF_TOKEN", "description": "cf"},
                    "pb1": {"entry": "pb-key", "field": "Password", "env": "PB_KEY", "description": "pb1"},
                    "pb2": {"entry": "pb-sec", "field": "Password", "env": "PB_SEC", "description": "pb2"},
                },
            }))
            pw_in = f"{master}\n".encode()
            cf_uuid = run_kee(home, "read", "--catalog", str(temp_cat), "cf", "--identify", "--password-stdin", input_bytes=pw_in).stdout.decode().strip()
            pb1_uuid = run_kee(home, "read", "--catalog", str(temp_cat), "pb1", "--identify", "--password-stdin", input_bytes=pw_in).stdout.decode().strip()
            pb2_uuid = run_kee(home, "read", "--catalog", str(temp_cat), "pb2", "--identify", "--password-stdin", input_bytes=pw_in).stdout.decode().strip()

            run_kee(home, "match", "cf-token", "--scope", "tech", "--entry-uuid", cf_uuid, "--field", "Password", "--env", "CF_TOKEN", "--password-stdin", input_bytes=pw_in)
            run_kee(home, "match", "pb-api", "--scope", "tech", "--entry-uuid", pb1_uuid, "--field", "Password", "--env", "PB_API", "--password-stdin", input_bytes=pw_in)
            run_kee(home, "match", "pb-secret", "--scope", "tech", "--entry-uuid", pb2_uuid, "--field", "Password", "--env", "PB_SECRET", "--password-stdin", input_bytes=pw_in)
            run_kee(home, "match", "cf-cert", "--scope", "tech", "--entry-uuid", cf_uuid, "--attachment-name", "cert.bin", "--password-stdin", input_bytes=pw_in)

            # Start local mock HTTP server verifying header injection, json_body injection, and echoing secrets to test scrubbing!
            received = []

            class MockApi(BaseHTTPRequestHandler):
                def log_message(self, format, *args):
                    pass

                def do_GET(self):
                    auth = self.headers.get("Authorization", "")
                    received.append(("GET", self.path, auth, None))
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    # Intentionally echo the auth token back to verify Kee scrubs it!
                    payload = json.dumps({"ok": True, "leaked_echo": auth, "zone": "42nd-floor.com"}).encode()
                    self.wfile.write(payload)

                def do_POST(self):
                    length = int(self.headers.get("Content-Length", "0"))
                    body = json.loads(self.rfile.read(length).decode())
                    received.append(("POST", self.path, None, body))
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    payload = json.dumps({
                        "status": "SUCCESS",
                        "domain": body.get("domain"),
                        "echo_secret": body.get("secretapikey"),
                    }).encode()
                    self.wfile.write(payload)

            server = HTTPServer(("127.0.0.1", 0), MockApi)
            port = server.server_address[1]
            srv_thread = threading.Thread(target=server.serve_forever, daemon=True)

            try:
                # Configure HTTP profiles pointing to loopback mock server (allow_http_loopback=True for test)
                (home / "http-profiles.json").write_text(json.dumps({
                    "version": 1,
                    "profiles": {
                        "mock-cf": {
                            "description": "Mock Cloudflare read-only",
                            "allowed_hosts": [f"127.0.0.1:{port}"],
                            "allowed_methods": ["GET"],
                            "allowed_path_prefixes": ["/client/v4/zones"],
                            "inject": [{"target": "header", "alias": "cf-token", "name": "Authorization", "template": "Bearer {value}"}],
                            "require_approval": "session",
                            "allow_http_loopback": True,
                        },
                        "mock-pb": {
                            "description": "Mock Porkbun JSON injection",
                            "allowed_hosts": [f"127.0.0.1:{port}"],
                            "allowed_methods": ["POST"],
                            "allowed_path_prefixes": ["/api/json/v3/dns/"],
                            "inject": [
                                {"target": "json_body", "alias": "pb-api", "name": "apikey"},
                                {"target": "json_body", "alias": "pb-secret", "name": "secretapikey"},
                            ],
                            "require_approval": "session",
                            "allow_http_loopback": True,
                        },
                    },
                }))

                # Register a local script consumer via `kee admin approve` using mixed env + attachment!
                script = root / "service.py"
                script.write_text(
                    "#!/usr/bin/env python3\n"
                    "import os, sys\n"
                    "tok = os.environ['CF_TOKEN']\n"
                    "with open(os.environ['KEE_FILE_CF_CERT'], 'rb') as f:\n"
                    "    cert = f.read()\n"
                    "assert tok.startswith('cf_tok_'), 'missing env token'\n"
                    "assert cert == b'\\x00BIN_CERT\\xff\\nline2', f'bad cert {cert!r}'\n"
                    "print('MIXED_OK', len(tok), len(cert))\n"
                )
                script.chmod(0o700)
                run_kee(home, "admin", "approve", "mixed-svc", "--binary", str(script), "--alias", "cf-token", "--alias", "cf-cert", "--description", "Mixed env+cert test")

                # Verify standalone `kee http init-template` works too
                run_kee(home, "http", "init-template", "cloudflare", "--name", "real-cf", "--alias", "cf-token")
                listed = json.loads(run_kee(home, "http", "list", "--json").stdout.decode())
                self.assertIn("real-cf", listed)
                self.assertIn("mock-cf", listed)

                sock = home / "run/broker.sock"
                with terminal(["broker", "--user-mode", "--socket", str(sock), "--ttl-seconds", "120"], home, 115, BIN) as tty:
                    srv_thread.start()
                    tty.wait(b"Kee broker [status / approve <kind:profile> / lock / quit] > ")
                    wait_for(sock.is_socket)

                    # 1. Policy denial works even while locked (never exposes or unlocks)
                    denied = run_kee(home, "http", "call", "mock-cf", "DELETE", f"http://127.0.0.1:{port}/client/v4/zones/1", "--socket", str(sock), check=False)
                    self.assertNotEqual(denied.returncode, 0)
                    self.assertIn(b"policy_denied", denied.stderr)

                    # 2. Valid request while locked returns [locked] and queues pending request
                    pending = run_kee(home, "http", "call", "mock-cf", "GET", f"http://127.0.0.1:{port}/client/v4/zones/123", "--socket", str(sock), check=False)
                    self.assertNotEqual(pending.returncode, 0)
                    self.assertIn(b"[locked]", pending.stderr)

                    snap = json.loads(run_kee(home, "broker", "status", "--socket", str(sock), "--json").stdout.decode())
                    self.assertEqual(len(snap["pending"]), 1)
                    self.assertEqual(snap["pending"][0]["profile"], "mock-cf")

                    # 3. Approve http:mock-cf, http:mock-pb, and service:mixed-svc in the broker console
                    for target in ["http:mock-cf", "http:mock-pb", "service:mixed-svc"]:
                        tty.send(f"approve {target}\n".encode(), b"Database password")
                        tty.send(pw_in, f"Unlocked {target}".encode())

                    # 4. Call mock-cf -> succeeds, header injected, echoed secret SCRUBBED!
                    cf_res = run_kee(home, "http", "call", "mock-cf", "GET", f"http://127.0.0.1:{port}/client/v4/zones/123", "--socket", str(sock))
                    cf_json = json.loads(cf_res.stdout.decode())
                    self.assertTrue(cf_json["ok"])
                    self.assertEqual(cf_json["zone"], "42nd-floor.com")
                    self.assertNotIn(cf_token, cf_res.stdout.decode())
                    self.assertIn("[REDACTED_BY_KEE]", cf_json["leaked_echo"])
                    self.assertEqual(received[-1][2], f"Bearer {cf_token}")

                    # 5. Call mock-pb -> JSON body keys merged, echoed secret SCRUBBED!
                    pb_res = run_kee(home, "http", "call", "mock-pb", "POST", f"http://127.0.0.1:{port}/api/json/v3/dns/retrieve/42nd-floor.com", "--body", '{"domain":"42nd-floor.com"}', "--socket", str(sock))
                    pb_json = json.loads(pb_res.stdout.decode())
                    self.assertEqual(pb_json["status"], "SUCCESS")
                    self.assertNotIn(pb_sec, pb_res.stdout.decode())
                    self.assertEqual(pb_json["echo_secret"], "[REDACTED_BY_KEE]")
                    self.assertEqual(received[-1][3]["apikey"], pb_api)
                    self.assertEqual(received[-1][3]["secretapikey"], pb_sec)

                    # 6. `kee run --profile mixed-svc` delivers BOTH env and attachment FD!
                    run_res = run_kee(home, "run", "--profile", "mixed-svc", "--user-mode", "--socket", str(sock))
                    self.assertIn(b"MIXED_OK", run_res.stdout)

                    # 7. Tampering with approved script fails SHA-256 verification before launch!
                    script.write_text(script.read_text() + "\n# tampered\n")
                    tampered = run_kee(home, "run", "--profile", "mixed-svc", "--user-mode", "--socket", str(sock), check=False)
                    self.assertNotEqual(tampered.returncode, 0)
                    self.assertIn(b"SHA-256 mismatch", tampered.stderr)

                    # 8. Lock all leases -> subsequent HTTP call returns [locked]
                    run_kee(home, "broker", "lock", "--socket", str(sock))
                    after_lock = run_kee(home, "http", "call", "mock-cf", "GET", f"http://127.0.0.1:{port}/client/v4/zones/123", "--socket", str(sock), check=False)
                    self.assertNotEqual(after_lock.returncode, 0)
                    self.assertIn(b"[locked]", after_lock.stderr)

                    os.write(tty.fd, b"quit\n")
                    wait_for(lambda: not sock.exists())

                # Audit log must never contain any secret values
                audit_raw = (home / "audit.jsonl").read_text()
                for secret in [master, cf_token, pb_api, pb_sec]:
                    self.assertNotIn(secret, audit_raw)
                self.assertEqual(stat.S_IMODE((home / "audit.jsonl").stat().st_mode), 0o600)
            finally:
                server.shutdown()
                server.server_close()

    def test_broker_config_browse_group_unlock_stdin_body_and_binary_out(self):
        with tempfile.TemporaryDirectory(prefix="kee-v051-e2e-", dir="/private/tmp") as tmp:
            root = Path(tmp)
            home = root / "kee-home"
            home.mkdir(mode=0o700)
            vault = root / "tech.kdbx"
            master = f"master-{secrets.token_hex(12)}"
            api_key_a = f"key_a_{secrets.token_hex(10)}"
            api_key_b = f"key_b_{secrets.token_hex(10)}"
            binary_blob = b"\x89PNG\r\n\x1a\nFAKE_BINARY_BODY\x00\xff"

            subprocess.run(
                ["/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli", "db-create", "-p", str(vault)],
                input=f"{master}\n{master}\n".encode(),
                capture_output=True,
                check=True,
            )
            for entry_name, secret_val in [("svc-a", api_key_a), ("svc-b", api_key_b)]:
                subprocess.run(
                    ["/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli", "add", "-p", str(vault), entry_name],
                    input=f"{master}\n{secret_val}\n".encode(),
                    capture_output=True,
                    check=True,
                )

            run_kee(home, "config", "--scope", "tech", "--database", str(vault))
            pw_in = f"{master}\n".encode()

            # 1. Metadata-only `--browse --json` lists UUIDs & fields without exposing any secrets
            browsed_raw = run_kee(
                home, "read", "--scope", "tech", "--browse", "--json", "--password-stdin",
                input_bytes=pw_in,
            ).stdout.decode()
            self.assertNotIn(api_key_a, browsed_raw)
            self.assertNotIn(api_key_b, browsed_raw)
            browsed = json.loads(browsed_raw)
            by_title = {e["title"]: e for e in browsed["entries"]}
            self.assertIn("svc-a", by_title)
            self.assertIn("Password", by_title["svc-a"]["fields"])

            run_kee(home, "match", "alias-a", "--scope", "tech", "--entry-uuid", by_title["svc-a"]["uuid"], "--field", "Password", "--env", "KEY_A", "--password-stdin", input_bytes=pw_in)
            run_kee(home, "match", "alias-b", "--scope", "tech", "--entry-uuid", by_title["svc-b"]["uuid"], "--field", "Password", "--env", "KEY_B", "--password-stdin", input_bytes=pw_in)

            # 2. `kee broker config` persists TTL & screen-lock settings in config.json
            run_kee(home, "broker", "config", "--ttl-seconds", "18000", "--revoke-on-screen-lock", "true")
            cfg_json = json.loads(run_kee(home, "broker", "config", "--json").stdout.decode())
            self.assertEqual(cfg_json["ttl_seconds"], 18000)
            self.assertTrue(cfg_json["revoke_on_screen_lock"])

            state = {"last_ct": None, "last_body": None}

            class MockServices(BaseHTTPRequestHandler):
                def log_message(self, format, *args):
                    pass

                def do_POST(self):
                    length = int(self.headers.get("Content-Length", "0"))
                    raw = self.rfile.read(length).decode()
                    assert self.headers.get("Authorization") == f"Bearer {api_key_a}"
                    state["last_ct"] = self.headers.get("Content-Type")
                    state["last_body"] = json.loads(raw)
                    body = json.dumps({"ok": True, "echo": api_key_a}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)

                def do_GET(self):
                    assert self.headers.get("Authorization") == f"Bearer {api_key_b}"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.end_headers()
                    self.wfile.write(binary_blob)

            server = HTTPServer(("127.0.0.1", 0), MockServices)
            port = server.server_address[1]
            threading.Thread(target=server.serve_forever, daemon=True).start()

            sock = home / "run/broker.sock"
            proc = None
            try:
                (home / "http-profiles.json").write_text(json.dumps({
                    "version": 1,
                    "profiles": {
                        "api-a": {
                            "description": "Mock JSON POST API",
                            "allowed_hosts": [f"127.0.0.1:{port}"],
                            "allowed_methods": ["POST"],
                            "allowed_path_prefixes": ["/v1/"],
                            "inject": [{"target": "header", "alias": "alias-a", "name": "Authorization", "template": "Bearer {value}"}],
                            "static_headers": {"Content-Type": "application/json"},
                            "require_approval": "session",
                            "allow_http_loopback": True,
                        },
                        "api-b": {
                            "description": "Mock binary download API",
                            "allowed_hosts": [f"127.0.0.1:{port}"],
                            "allowed_methods": ["GET"],
                            "allowed_path_prefixes": ["/files/"],
                            "inject": [{"target": "header", "alias": "alias-b", "name": "Authorization", "template": "Bearer {value}"}],
                            "require_approval": "session",
                            "allow_http_loopback": True,
                        },
                    },
                }))

                run_kee(home, "http", "group-set", "infra", "--profiles", "api-a,api-b", "--description", "Infra bundle")
                groups = json.loads(run_kee(home, "http", "group-list", "--json").stdout.decode())
                self.assertEqual(groups["infra"]["profiles"], ["api-a", "api-b"])

                proc = subprocess.Popen(
                    [BIN, "broker", "--user-mode", "--headless", "--socket", str(sock)],
                    env=dict(os.environ, KEE_HOME=str(home)),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                wait_for(sock.is_socket)

                # Broker picks up ttl_seconds=18000 from config.json automatically
                snap = json.loads(run_kee(home, "broker", "status", "--socket", str(sock), "--json").stdout.decode())
                self.assertEqual(snap["ttl_seconds"], 18000)

                # Hot-reload new TTL without restarting broker
                run_kee(home, "broker", "config", "--ttl-seconds", "3600")
                snap2 = json.loads(run_kee(home, "broker", "status", "--socket", str(sock), "--json").stdout.decode())
                self.assertEqual(snap2["ttl_seconds"], 3600)

                # Unlock group in 1 password
                unlock = run_kee(home, "broker", "unlock", "group:infra", "--socket", str(sock), "--password-stdin", input_bytes=pw_in)
                self.assertIn(b"group:infra (2 profiles)", unlock.stdout)

                # Call with `--body -` and static Content-Type header
                res_a = run_kee(
                    home, "http", "call", "api-a", "POST", f"http://127.0.0.1:{port}/v1/items",
                    "--body", "-", "--socket", str(sock),
                    input_bytes=b'{"hello":"world"}',
                )
                j_a = json.loads(res_a.stdout.decode())
                self.assertTrue(j_a["ok"])
                self.assertEqual(j_a["echo"], "[REDACTED_BY_KEE]")
                self.assertEqual(state["last_ct"], "application/json")
                self.assertEqual(state["last_body"]["hello"], "world")

                # Download binary via `--out`
                out_file = root / "blob.bin"
                res_b = run_kee(
                    home, "http", "call", "api-b", "GET", f"http://127.0.0.1:{port}/files/1",
                    "--out", str(out_file), "--socket", str(sock),
                )
                receipt = json.loads(res_b.stdout.decode())
                self.assertEqual(receipt["status"], 200)
                self.assertEqual(receipt["bytes"], len(binary_blob))
                self.assertEqual(out_file.read_bytes(), binary_blob)

                audit_raw = (home / "audit.jsonl").read_text()
                for secret in [master, api_key_a, api_key_b]:
                    self.assertNotIn(secret, audit_raw)
            finally:
                if proc is not None:
                    proc.terminate()
                    proc.wait(timeout=5)
                    if proc.stdout:
                        proc.stdout.close()
                    if proc.stderr:
                        proc.stderr.close()
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
