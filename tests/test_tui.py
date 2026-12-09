import json
import os
import secrets
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from test_broker_http import run_kee, wait_for
from test_dialogue import BIN, terminal


class TuiControlCenterTests(unittest.TestCase):
    def test_tui_approves_live_request_scrubs_http_and_binds_vault_entry_manually(self):
        with tempfile.TemporaryDirectory(prefix="kee-tui-e2e-", dir="/private/tmp") as tmp:
            root = Path(tmp)
            home = root / "kee-home"
            home.mkdir(mode=0o700)
            vault = root / "tech.kdbx"
            master = f"master-{secrets.token_hex(10)}"
            cf_token = f"cf_tok_{secrets.token_hex(12)}"
            new_secret = f"fresh_secret_{secrets.token_hex(12)}"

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
                ["/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli", "add", "-p", str(vault), "new-service"],
                input=f"{master}\n{new_secret}\n".encode(),
                capture_output=True,
                check=True,
            )

            run_kee(home, "config", "--scope", "tech", "--database", str(vault))
            temp_cat = root / "seed.json"
            temp_cat.write_text(json.dumps({
                "version": 1,
                "database": str(vault),
                "secrets": {
                    "cf": {"entry": "cf-entry", "field": "Password", "env": "CF_TOKEN", "description": "cf"},
                },
            }))
            pw_in = f"{master}\n".encode()
            cf_uuid = run_kee(home, "read", "--catalog", str(temp_cat), "cf", "--identify", "--password-stdin", input_bytes=pw_in).stdout.decode().strip()
            run_kee(home, "match", "cf-token", "--scope", "tech", "--entry-uuid", cf_uuid, "--field", "Password", "--env", "CF_TOKEN", "--password-stdin", input_bytes=pw_in)

            class MockApi(BaseHTTPRequestHandler):
                def log_message(self, format, *args):
                    pass

                def do_GET(self):
                    auth = self.headers.get("Authorization", "")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"ok": True, "echo": auth}).encode())

            server = HTTPServer(("127.0.0.1", 0), MockApi)
            port = server.server_address[1]
            srv_thread = threading.Thread(target=server.serve_forever, daemon=True)

            try:
                (home / "http-profiles.json").write_text(json.dumps({
                    "version": 1,
                    "profiles": {
                        "mock-cf": {
                            "description": "Mock Cloudflare via TUI",
                            "allowed_hosts": [f"127.0.0.1:{port}"],
                            "allowed_methods": ["GET"],
                            "allowed_path_prefixes": ["/client/v4/zones"],
                            "inject": [{"target": "header", "alias": "cf-token", "name": "Authorization", "template": "Bearer {value}"}],
                            "require_approval": "session",
                            "allow_http_loopback": True,
                        }
                    },
                }))

                sock = home / "run/tui-broker.sock"
                with terminal(["ui", "--user-mode", "--socket", str(sock), "--ttl-seconds", "120"], home, 120, BIN) as tty:
                    tty.resize(120, 34)
                    srv_thread.start()
                    tty.wait(b"Control Center")
                    tty.wait(b"1 Requests & Leases")
                    wait_for(sock.is_socket)

                    # 1. Trigger a pending request from outside while TUI is open
                    pending = run_kee(home, "http", "call", "mock-cf", "GET", f"http://127.0.0.1:{port}/client/v4/zones", "--socket", str(sock), check=False)
                    self.assertNotEqual(pending.returncode, 0)
                    self.assertIn(b"[locked]", pending.stderr)

                    # TUI refreshes automatically and shows the pending request
                    tty.wait(b"http:mock-cf")

                    # 2. Approve the pending request inside TUI with `a` + masked password + Enter
                    tty.send(b"a", b"Database password")
                    tty.send(master.encode() + b"\r", b"Approved")

                    # 3. Now `kee http call` succeeds and scrubs echoed secret
                    ok = run_kee(home, "http", "call", "mock-cf", "GET", f"http://127.0.0.1:{port}/client/v4/zones", "--socket", str(sock))
                    body = json.loads(ok.stdout.decode())
                    self.assertTrue(body["ok"])
                    self.assertNotIn(cf_token, ok.stdout.decode())
                    self.assertIn("[REDACTED_BY_KEE]", body["echo"])

                    # 4. Navigate across tabs: Policies (2), Activity (4), Vault & Match (3)
                    tty.send(b"2", b"mock-cf")
                    tty.send(b"4", b"ACTIVITY")
                    tty.send(b"3", b"cf-token")

                    # 5. Manually browse vault metadata and bind `new-service` inside TUI
                    tty.send(b"m", b"Values stay hidden")
                    tty.send(master.encode() + b"\r", b"new-service")

                    # Select `new-service` (second entry alphabetically after `cf-entry`)
                    tty.send(b"j", b"new-service")
                    tty.send(b"\r", b"Password")
                    tty.send(b"\r", b"BIND CREDENTIAL ALIAS")
                    tty.send(b"\r", b"Bound 'new-service'")

                    # Verify access.json now has UUID binding for new-service
                    catalog = json.loads((home / "access.json").read_text())
                    self.assertIn("new-service", catalog["secrets"])
                    self.assertEqual(catalog["secrets"]["new-service"]["env"], "NEW_SERVICE")
                    self.assertTrue(catalog["secrets"]["new-service"]["entry_uuid"])

                    # 6. Lock all leases with `L`, then quit cleanly with `q`
                    tty.send(b"1", b"http:mock-cf")
                    tty.send(b"L", b"Locked 1 active lease(s)")
                    os.write(tty.fd, b"q")
                    wait_for(lambda: not sock.exists())

                    # Critical security assertion: NEVER exposed master password or any vault secret in PTY output!
                    transcript = bytes(tty.transcript)
                    self.assertNotIn(master.encode(), transcript)
                    self.assertNotIn(cf_token.encode(), transcript)
                    self.assertNotIn(new_secret.encode(), transcript)
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
