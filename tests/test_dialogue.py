import fcntl
import os
import pty
import select
import signal
import struct
import tempfile
import termios
import time
import unittest
from pathlib import Path


class DialogueTests(unittest.TestCase):
    def test_multiline_input_is_hidden_and_cancel_keeps_database(self):
        build = Path(os.environ.get("CARGO_TARGET_DIR", Path.home() / "construction_side/kee/target"))
        binary = build / "debug/kee"
        self.assertTrue(binary.is_file(), "Run cargo test before the dialogue checks")
        with tempfile.TemporaryDirectory(prefix="kee-dialog-") as directory:
            database = Path(directory) / "synthetic.kdbx"
            original = b"synthetic placeholder: cancelled before unlock"
            database.write_bytes(original)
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

                until(b"1/7")
                os.write(fd, b"Synthetic UI check\r")
                until(b"2/7")
                os.write(fd, b"\r")
                until(b"3/7")
                os.write(fd, b"\r")
                until(b"Entry password")
                os.write(fd, b"xyz")
                until(b"***")
                start = len(transcript)
                os.write(fd, b"\x7f")
                until(b"**", start)
                os.write(fd, b"\x15\r")
                until(b"Notes")
                payload = b"synthetic-hidden-first\nsynthetic-hidden-second"
                os.write(fd, b"\x15\x1b[200~" + payload + b"\x1b[201~")
                until(f"({len(payload)} characters)".encode())
                os.write(fd, b"\x03")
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
