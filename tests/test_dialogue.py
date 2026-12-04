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
                fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))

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
                until(b"Add or edit notes")
                self.assertIn(b"Entry overview", transcript)
                self.assertNotIn(b"Database password", transcript)

                for name in (b"API Token", b"Client secret"):
                    choose(1, b"Attribute name")
                    start = len(transcript)
                    os.write(fd, name + b"\r")
                    until(b"Protected value", start)
                    start = len(transcript)
                    os.write(fd, b"synthetic-hidden-attribute\r")
                    until(b"Additional attribute \xe2\x86\x92 " + name, start)
                    until(b"Add or edit notes", start)

                for batch in (files[:2], files[2:]):
                    choose(2, "Attachments ›".encode())
                    start = len(transcript)
                    paste(" ".join(shlex.quote(str(file)) for file in batch).encode())
                    for file in batch:
                        until(b"File " + file.name.encode(), start)
                    until(b"Originals stay in place.", start)
                    until(b"Add or edit notes", start)

                choose(3, "Notes ›".encode())
                start = len(transcript)
                paste(b"synthetic-hidden-first\nsynthetic-hidden-second")
                until("Notes → Notes".encode(), start)
                until(b"Add or edit notes", start)
                overview = transcript[start:]
                for name in (b"API Token", b"Client secret", *(file.name.encode() for file in files)):
                    self.assertIn(name, overview)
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
                self.assertTrue(all(file.is_file() for file in files))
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
