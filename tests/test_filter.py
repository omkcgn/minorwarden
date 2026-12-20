# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""Real filter process: any error must yield exit code 75."""
import os
import subprocess
import sys

from .base import KID, Base, eml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class FilterProcess(Base):
    def run_filter(self, *args, data=None, conf=None):
        path = os.path.join(self.dir, "mg.conf")
        with open(path, "w") as fh:
            fh.write(conf or f"[minorwarden]\nstate_dir={self.dir}\nsmtp_port=1\nlmtp_socket=/nonexistent\nrspamd_url=http://127.0.0.1:1\nlog_stderr=yes\n")
        return subprocess.run([sys.executable, "-m", "minorwarden.filter", *args], input=data if data is not None else eml().as_bytes(),
                              capture_output=True, env={"MINORWARDEN_CONFIG": path, "PYTHONPATH": ROOT}, timeout=30).returncode

    OUT = ("out", f"s={KID}", f"u={KID}", "q=Z1", "r=new@x.example", "o=new@x.example")

    def test_normal_hold(self):
        self.assertEqual(self.run_filter(*self.OUT), 0); self.assertEqual(len(self.pending()), 1)

    def test_failures(self):
        self.allow("new@x.example")
        self.assertEqual(self.run_filter(*self.OUT), 75)  # Postfix not reachable
        self.assertEqual(self.run_filter(*self.OUT, conf="[broken"), 75)
        self.assertEqual(self.run_filter(*self.OUT, data=b""), 75)
        self.assertEqual(self.run_filter("out", "s=x", "u=", "q=1", "r=a@b.example"), 75)
        self.assertEqual(self.run_filter(), 75)
        self.assertEqual(self.run_filter("in", "r=stranger@test.example", "q=1"), 75)

    def test_cli_reads_files_before_dropping_privileges(self):
        from unittest import mock
        from minorwarden import cli
        path, gone = os.path.join(self.dir, "notice.txt"), []
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("Our own notice")
        with mock.patch.object(cli, "drop_privileges", lambda: (os.unlink(path), gone.append(1))), \
                mock.patch.object(cli.config, "load", lambda: self.cfg), mock.patch("builtins.print"):
            self.assertEqual(cli.main(["user", "set", KID, "--disclaimer-file", path]), 0)
        self.assertEqual(self.con.execute("SELECT disclaimer FROM users WHERE username=?", (KID,)).fetchone()[0], "Our own notice")
        self.assertEqual(gone, [1])

    def test_database_broken(self):
        with open(self.cfg.db_path, "r+b") as fh:
            fh.write(b"\0" * 4096)
        self.assertEqual(self.run_filter(*self.OUT), 75)
        os.rename(self.cfg.db_path, self.cfg.db_path + ".away")
        self.assertEqual(self.run_filter(*self.OUT), 75)
        self.assertFalse(os.path.exists(self.cfg.db_path))
