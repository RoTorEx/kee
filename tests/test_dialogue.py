import fcntl
import os
import pty
import select
import shlex
import signal
import struct
import tempfile
import termios
import time
import unittest
from pathlib import Path


class DialogueTests(unittest.TestCase):
    def test_overview_keeps_mixed_draft_private_until_save(self):
        for columns in (46, 80):
            with self.subTest(columns=columns):
                self.exercise_overview(columns)

    def exercise_overview(self, columns):
        build = Path(os.environ.get("CARGO_TARGET_DIR", Path.home() / "construction_side/kee/target"))
        binary = build / "debug/kee"
        self.assertTrue(binary.is_file(), "Run cargo test before the dialogue checks")
        with tempfile.TemporaryDirectory(prefix="kee-dialog-") as directory:
            root = Path(directory)
            database = root / "synthetic.kdbx"
            original = b"synthetic placeholder: cancelled before unlock"
            database.write_bytes(original)
            files = [root / "first file.json", root / "second.env", root / "third.txt"]
            for file in files:
                file.write_bytes(b"synthetic file bytes")
            pid, fd = pty.fork()
            if pid == 0:
                os.execv(binary, [str(binary), "add", "--database", str(database)])
            transcript = bytearray()
            reaped = False
            try:
                fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, columns, 0, 0))

                def until(marker, start=0):
                    deadline = time.monotonic() + 8
                    while marker not in transcript[start:]:
                        if time.monotonic() > deadline:
                            self.fail("Dialogue did not reach the expected prompt")
                        if select.select([fd], [], [], 0.1)[0]:
                            transcript.extend(os.read(fd, 65536))

                def choose(index, marker):
                    start = len(transcript)
                    os.write(fd, b"j" * index + b"\r")
                    until(marker, start)

                def paste(value):
                    os.write(fd, b"\x1b[200~" + value + b"\x1b[201~\r")

                def return_to_overview(keys):
                    start = len(transcript)
                    os.write(fd, keys)
                    until(b"Entry overview", start)
                    until(b"Cancel", start)
                    return transcript[start:].split(b"Entry overview", 1)[1]

                until(b"1/4")
                os.write(fd, b"Synthetic UI check\r")
                until(b"2/4")
                os.write(fd, b"\r")
                until(b"3/4")
                os.write(fd, b"\r")
                until(b"Entry password")
                os.write(fd, b"xyz")
                until(b"***")
                start = len(transcript)
                os.write(fd, b"\x7f")
                until(b"**", start)
                os.write(fd, b"\x15\r")
                until(b"Entry overview")
                until("Enter Select · Esc Cancel".encode())
                self.assertIn(b"Entry overview", transcript)
                self.assertIn(b"[A] Add additional attribute", transcript)
                self.assertIn(b"[F] Add attachments", transcript)
                self.assertNotIn(b"Database password", transcript)
                self.assertNotIn(b"Remove attribute", transcript)
                self.assertNotIn(b"Remove attachment", transcript)

                start = len(transcript)
                os.write(fd, b"f")
                until("Attachments ›".encode(), start)
                overview = return_to_overview(b"\x1b")
                self.assertNotIn(b"Remove attachment", overview)

                choose(4, b"Edit which field?")
                choose(1, b"Edit name")
                # Ctrl+H is read as Backspace without the PTY's cooked-mode DEL handling.
                overview = return_to_overview(b"\b" * len("Synthetic UI check") + b"Revised draft\r")
                self.assertIn(b"Revised draft", overview)
                self.assertNotIn(b"Synthetic UI check", overview)

                choose(4, b"Edit which field?")
                choose(2, b"Edit username")
                overview = return_to_overview(b"synthetic-user\r")
                self.assertIn("Username → UserName".encode(), overview)

                choose(4, b"Edit which field?")
                choose(3, b"Edit URL")
                overview = return_to_overview(b"https://example.invalid\r")
                self.assertIn("URL → URL".encode(), overview)

                choose(4, b"Edit which field?")
                choose(4, b"New entry password")
                overview = return_to_overview(b"synthetic-hidden-password\r")
                self.assertIn("Entry password → Password (protected)".encode(), overview)

                choose(4, b"Edit which field?")
                choose(4, b"New entry password")
                overview = return_to_overview(b"\x1b")
                self.assertIn("Entry password → Password (protected)".encode(), overview)

                for name in (b"API Token", b"Client secret"):
                    start = len(transcript)
                    os.write(fd, b"a")
                    until(b"Attribute name", start)
                    start = len(transcript)
                    os.write(fd, name + b"\r")
                    until(b"Protected value", start)
                    start = len(transcript)
                    os.write(fd, b"synthetic-hidden-attribute\r")
                    until(name + b" (protected)", start)
                    until(b"Cancel", start)

                for batch in (files[:2], files[2:]):
                    start = len(transcript)
                    os.write(fd, b"F")
                    until("Attachments ›".encode(), start)
                    start = len(transcript)
                    paste(" ".join(shlex.quote(str(file)) for file in batch).encode())
                    for file in batch:
                        until(b"    " + file.name.encode(), start)
                    until(b"Originals stay in place.", start)
                    until(b"Cancel", start)

                choose(3, "Notes ›".encode())
                start = len(transcript)
                paste(b"synthetic-hidden-first\nsynthetic-hidden-second")
                until("Notes → Notes".encode(), start)
                until(b"Cancel", start)
                overview = transcript[start:]
                for name in (b"API Token", b"Client secret", *(file.name.encode() for file in files)):
                    self.assertIn(name, overview)

                choose(4, b"Edit which field?")
                choose(5, b"New protected value")
                overview = return_to_overview(b"synthetic-hidden-replacement\r")
                self.assertIn(b"API Token (protected)", overview)

                choose(5, b"Remove which attribute?")
                overview = return_to_overview(b"jj\r")
                self.assertIn(b"API Token", overview)
                self.assertNotIn(b"Client secret", overview)

                choose(6, b"Choose attachment to remove")
                overview = return_to_overview(b"\r")
                self.assertIn(b"second.env", overview)

                choose(6, b"Choose attachment to remove")
                overview = return_to_overview(b"jj\r")
                self.assertNotIn(b"second.env", overview)
                for file in (files[0], files[2]):
                    self.assertIn(file.name.encode(), overview)
                self.assertNotIn(b"Database password", transcript)
                os.write(fd, b"q")
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if select.select([fd], [], [], 0.1)[0]:
                        try:
                            transcript.extend(os.read(fd, 65536))
                        except OSError:
                            break
                    done, _ = os.waitpid(pid, os.WNOHANG)
                    if done:
                        reaped = True
                        break
                self.assertFalse(b"synthetic-hidden-" in transcript, "Hidden input was echoed")
                self.assertTrue(b"Cancelled" in transcript, "Cancellation message missing")
                self.assertEqual(database.read_bytes(), original)
                self.assertTrue(all(file.read_bytes() == b"synthetic file bytes" for file in files))
            finally:
                os.close(fd)
                if not reaped:
                    try:
                        done, _ = os.waitpid(pid, os.WNOHANG)
                        if not done:
                            os.kill(pid, signal.SIGTERM)
                            os.waitpid(pid, 0)
                    except ChildProcessError:
                        pass
