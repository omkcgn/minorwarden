# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
from minorwarden import core, status

from .base import KID, KID2, MUM, Base


class Status(Base):
    def test_only_enabled_accounts_counted(self):
        one = core.Actor("mum", False, frozenset({self.user2["id"]}))
        self.assertEqual(status.collect(self.cfg, self.con)["users"], 2)
        core.save_user(self.cfg, self.con, self.actor, KID2, notify=[MUM], enabled=0)
        self.assertEqual(status.collect(self.cfg, self.con)["users"], 1)
        self.assertEqual(status.collect(self.cfg, self.con, one)["users"], 0)
