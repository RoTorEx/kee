import fcntl
import json
import os
import pty
import select
import shlex
import signal
import struct
import subprocess
import tempfile
import termios
import time
import unittest
from contextlib import contextmanager
from pathlib import Path


BIN = Path(os.environ.get("CARGO_TARGET_DIR", Path.home() / "construction_side/kee/target")) / "debug/kee"
BACK_TAB = b"\x1b[Z"
RIGHT = b"\x1b[C"
UP = b"\x1b[A"
DOWN = b"\x1b[B"
NATIVE = "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli"
PASSWORD = b"synthetic-only keeper\n"


class Terminal:
    def __init__(self, fd):
        self.fd = fd
        self.transcript = bytearray()

    def resize(self, columns, rows=24):
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))

    def wait(self, marker, start=0):
        markers = (marker,) if isinstance(marker, bytes) else marker
        deadline = time.monotonic() + 8
        while not any(item in self.transcript[start:] for item in markers):
            if time.monotonic() > deadline:
                raise AssertionError(f"Missing terminal marker {markers!r}")
            if select.select([self.fd], [], [], 0.1)[0]:
                try:
                    chunk = os.read(self.fd, 65536)
                    if not chunk:
                        raise OSError("Terminal reached EOF")
                    self.transcript.extend(chunk)
                except OSError as error:
                    raise AssertionError(f"Terminal closed before {markers!r}: {self.transcript[-500:]!r}") from error
        return bytes(self.transcript[start:])

    def send(self, keys, marker):
        start = len(self.transcript)
        os.write(self.fd, keys)
        return self.wait(marker, start)

    def paste(self, value, marker, accept=False):
        suffix = b"\r" if accept else b""
        return self.send(b"\x1b[200~" + value + b"\x1b[201~" + suffix, marker)


@contextmanager
def terminal(args, home, columns=46, binary=BIN):
    pid, fd = pty.fork()
    if pid == 0:
        os.execve(binary, [str(binary), *args], dict(os.environ, KEE_HOME=str(home), KEE_ADD_TUI="1"))
    try:
        tty = Terminal(fd)
        tty.resize(columns)
        yield tty
    finally:
        os.close(fd)
        try:
            done, _ = os.waitpid(pid, os.WNOHANG)
            if not done:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
        except (ChildProcessError, ProcessLookupError):
            pass


class DialogueTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(BIN.is_file(), "Run cargo test before the dialogue checks")

    def test_one_draft_keeps_text_keys_and_shortcuts_separate(self):
        for columns in (46, 80):
            with self.subTest(columns=columns), tempfile.TemporaryDirectory(prefix="kee-dialog-") as directory:
                root = Path(directory)
                db = root / "synthetic.kdbx"
                original = b"synthetic placeholder: cancelled before unlock"
                db.write_bytes(original)
                files = [root / "first file.json", root / "second.env"]
                for file in files:
                    file.write_bytes(b"synthetic file bytes")
                with terminal(["add", "--database", str(db)], root / "home", columns) as tty:
                    tty.wait(b"New Entry")
                    tty.wait(b"Esc Cancel")
                    # Ctrl+S with empty Name validates required title
                    tty.send(b"\x13", b"Title is required")
                    tty.paste(b"bad multiline\nname", b"Paste one line")
                    tty.send(b"AF synthetic draft", b"AF synthetic draft")
                    self.assertNotIn(b"Database password", tty.transcript)
                    self.assertNotIn(b"Kee \xc2\xb7 Add attachments", tty.transcript)

                    # Enter advances cleanly field-by-field: Name -> Username -> URL -> Password -> Notes -> Buttons
                    tty.send(b"\rsynthetic-user", b"synthetic-user")
                    tty.send(b"\rsynthetic-url", b"synthetic-url")
                    tty.send(b"\rsynthetic-hidden-entry-password", "••••••".encode())
                    self.assertNotIn(b"synthetic-hidden-", tty.transcript)
                    tty.send(b"\rsynthetic-inline-note", b"synthetic-inline-note")
                    tty.send(b"\r", b"Switch")

                    tty.send(b"f", "Attachments ›".encode())
                    paths = " ".join(shlex.quote(str(file)) for file in files).encode()
                    frame = tty.paste(paths, b"second.env", accept=True)
                    self.assertIn(b"first file.json", frame)
                    tty.wait(b"Switch")

                    tty.send(b"A", "Attribute name ›".encode())
                    tty.send(b"\x1b", b"New Entry")
                    tty.send(b"A", "Attribute name ›".encode())
                    tty.send(b"Client token\r", "Protected value ›".encode())
                    tty.send(b"synthetic-hidden-attribute\r", b"Client token")
                    tty.wait(b"Switch")

                    # Up arrow jumps back into fields, Down arrow returns to buttons
                    tty.send(UP, b"Enter Next")
                    tty.send(DOWN, b"Switch")

                    # From Save, the seventh action removes one file.
                    tty.send(RIGHT * 6 + b"\r", b"Esc Back")
                    start = len(tty.transcript)
                    tty.send(DOWN * 2 + b"\r", b"New Entry")
                    tty.wait(b"Esc Cancel", start)
                    frame = tty.transcript[start:].split(b"New Entry", 1)[1]
                    self.assertIn(b"first file.json", frame)
                    self.assertNotIn(b"second.env", frame)

                    start = len(tty.transcript)
                    tty.resize(62)
                    tty.wait(b"New Entry", start)
                    tty.send(b"\x1b", b"Cancelled; nothing was saved")
                    self.assertTrue(termios.tcgetattr(tty.fd)[3] & termios.ECHO)
                    self.assertNotIn(b"synthetic-hidden-", tty.transcript)
                    self.assertEqual(db.read_bytes(), original)
                    self.assertTrue(all(file.read_bytes() == b"synthetic file bytes" for file in files))

    def test_name_and_save_go_directly_to_unlock(self):
        with tempfile.TemporaryDirectory(prefix="kee-quick-") as directory:
            root = Path(directory)
            db = root / "synthetic.kdbx"
            db.write_bytes(b"synthetic placeholder")
            with terminal(["add", "--database", str(db)], root / "home") as tty:
                tty.wait(b"Esc Cancel")
                # Stepping Enter through all 5 fields lands on [ Save entry ], next Enter unlocks
                tty.send(b"Fast entry\r\r\r\r\r\r", b"Unlock to save")
                tty.wait((b"Database password", b"Save and quit KeePassXC"))
                self.assertNotIn(b"Entry overview", tty.transcript)
            self.assertEqual(db.read_bytes(), b"synthetic placeholder")

    def test_missing_draft_attachment_and_terminal_password_pipe_fail_before_unlock(self):
        with tempfile.TemporaryDirectory(prefix="kee-preflight-") as directory:
            root = Path(directory)
            home = root / "home"
            db = root / "synthetic.kdbx"
            db.write_bytes(b"synthetic placeholder")
            subprocess.run(
                [str(BIN), "config", "--scope", "tech", "--database", str(db)],
                env=dict(os.environ, KEE_HOME=str(home)), check=True, capture_output=True,
            )
            with terminal(["add", "--scope", "tech", "--bind", "demo"], home) as tty:
                tty.wait(b"Esc Cancel")
                tty.send(b"Fast entry\x13", b"Add one attachment")
                self.assertNotIn(b"Database password", tty.transcript)
                tty.send(b"\x03", b"Cancelled; nothing was saved")

            with terminal([
                "match", "--scope", "tech", "demo", "--entry-uuid",
                "4be46789-b679-4af3-b580-20151674ab63", "--env", "DEMO", "--password-stdin",
            ], home) as tty:
                tty.wait(b"requires private non-terminal input")
                self.assertNotIn(b"Database password", tty.transcript)

            with terminal(["add", "--scope", "tech", "--bind=-demo"], home) as tty:
                tty.wait(b"start without a hyphen")
                self.assertNotIn(b"Database password", tty.transcript)
            (home / "access.json.lock").mkdir()
            with terminal(["match", "--scope", "tech", "demo", "--env", "VAR"], home) as tty:
                tty.wait(b"lock path must be a regular file")
                self.assertNotIn(b"Database password", tty.transcript)
            self.assertFalse((home / "access.json").exists())
            self.assertEqual(db.read_bytes(), b"synthetic placeholder")

    def test_attachment_picker_guards_hidden_selection_and_shows_consumer(self):
        with tempfile.TemporaryDirectory(prefix="kee-pick-") as directory:
            root = Path(directory)
            home = root / "home"
            catalog = home / "access.json"
            db = root / "synthetic.kdbx"
            source = root / "source.bin"
            source.write_bytes(b"synthetic\0\xff")
            title = "Synthetic attachment sources with a deliberately long title"

            def native(args, password=PASSWORD):
                subprocess.run([NATIVE, *map(str, args)], input=password,
                               capture_output=True, check=True, timeout=15)

            native(["db-create", "-q", "-p", "-t", 100, db], PASSWORD * 2)
            native(["add", "-q", db, title])
            for name in ("first.json", "second.json"):
                native(["attachment-import", "-q", db, title, name, source])
            original = db.read_bytes()
            subprocess.run(
                [str(BIN), "config", "--scope", "tech", "--database", str(db)],
                env=dict(os.environ, KEE_HOME=str(home)), check=True, capture_output=True,
            )

            args = ["match", "--scope", "tech", "--attachment", "interactive", "--query", "missing"]
            with terminal(args, home, columns=112) as tty:
                tty.wait(b"Database password")
                tty.send(PASSWORD, b"No matching sources")
                tty.send(b"\r", b"No matching sources")
                tty.send(b"\x15second", "Filter › second".encode())

                start = len(tty.transcript)
                tty.resize(40, rows=6)
                tty.wait(b"Resize to see the source", start)
                tty.send(b"\r", b"Resize to see the source")
                self.assertFalse(catalog.exists())

                start = len(tty.transcript)
                tty.resize(112)
                tty.wait(b"Enter Bind", start)
                self.assertIn(b"Attachment second.json", tty.transcript[start:])
                self.assertNotIn(b"first.json", tty.transcript[start:])
                tty.send(b"\r", b"Bound interactive")
                self.assertNotIn(PASSWORD.strip(), tty.transcript)

            binding = json.loads(catalog.read_bytes())["secrets"]["interactive"]
            self.assertEqual(binding["attachment"], "second.json")
            self.assertTrue(binding["entry_uuid"])
            self.assertEqual(db.read_bytes(), original)

            with terminal(["read", "--scope", "tech", "interactive", "--", "/bin/cat"], home, 112) as tty:
                tty.wait(b"Database password")
                self.assertIn("Attachment second.json → stdin".encode(), tty.transcript)
                self.assertIn("Consumer · cat".encode(), tty.transcript)
