# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure functions of the setup program; changes no system."""
import importlib.util
import os
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("mw_setup", os.path.join(os.path.dirname(__file__), "..", "deploy", "setup.py"))
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
E = "hash:/etc/postfix/minorwarden/alias"


class Lists(unittest.TestCase):
    def test_roundtrip(self):
        for old in ("", "mysql:/a.cf", "mysql:/a.cf, hash:/b", "$virtual_maps"):
            new = S.list_prepend(old, E)
            self.assertTrue(new.startswith(E))
            self.assertEqual(S.list_prepend(new, E), new)
            self.assertEqual(S.list_remove(new, E), old)

    def test_remove_foreign_untouched(self):
        self.assertEqual(S.list_remove("mysql:/a.cf,  hash:/b", E), "mysql:/a.cf,  hash:/b")


class Dovecot(unittest.TestCase):
    def tree(self, **files):
        d = tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup)
        for name, text in files.items():
            p = os.path.join(d.name, name.replace("__", "/").replace("_dot_", "."))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as fh:
                fh.write(text)
        return S.dovecot_files(os.path.join(d.name, "dovecot.conf"))

    SQL = "passdb {\n  driver = sql\n}\n#userdb {\n#  driver = static\n#}\nuserdb {\n  driver = sql\n}\n"

    def test_only_included_files_count(self):
        files = self.tree(dovecot_dot_conf="!include conf.d/*.conf\n!include_try missing.conf\n", conf_dot_d__10_dot_conf="#!include b.ext\n!include a.ext\n",
                          conf_dot_d__a_dot_ext=self.SQL, conf_dot_d__b_dot_ext="userdb {\n  driver = passwd\n}\n")
        f, pos, done = S.find_userdb(files)
        self.assertTrue(f.endswith("a.ext")); self.assertFalse(done)
        with open(f) as fh:
            self.assertTrue(fh.read()[pos:].startswith("  driver = sql"))

    def test_prefetch_ignored(self):
        self.assertFalse(S.find_userdb(self.tree(dovecot_dot_conf="userdb {\n  driver = prefetch\n}\n" + self.SQL))[2])

    def test_ambiguous_refused(self):
        for text in ("", self.SQL * 2, "userdb {\n  driver = sql\n  result_success = return-ok\n}\n"):
            with self.assertRaises(S.SetupError):
                S.find_userdb(self.tree(dovecot_dot_conf=text))
