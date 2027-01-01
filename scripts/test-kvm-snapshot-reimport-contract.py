#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Static held KVM fixture checks. Never invokes the actual KVM script."""
from pathlib import Path
import re
import subprocess
import unittest

ROOT=Path(__file__).resolve().parents[1]
SCRIPT=(ROOT/"scripts/kvm-test.sh").read_text()


class ReimportFixture(unittest.TestCase):
    def test_exact_postgres_order_and_measurement_scope(self):
        points=(
            'snapshot_manifest_digest=$(fixture_file_digest /var/lib/ironcell/snapshots/iso-db/data-test/manifest.json)',
            'ctl snapshot export iso-db data-test',
            'benchmark_finish db_existing_disk_verified',
            "db_query 'UPDATE recovery_test SET value = 43'",
            'current_db_digest=$(fixture_file_digest /var/lib/ironcell/vms/iso-db/rootfs.ext4)',
            'ctl snapshot delete iso-db data-test --confirm',
            'reimport_ctl snapshot stage-import',
            'reimport_ctl snapshot import iso-db data-test',
            'test "$(fixture_file_digest /var/lib/ironcell/vms/iso-db/rootfs.ext4)" = "$current_db_digest"',
            'snapshot_restore_started=$(benchmark_now)',
            'snapshot_restore_receipt=$(ctl snapshot restore iso-db data-test --confirm)',
            'benchmark_finish snapshot_restore "$snapshot_restore_started"',
            'test "$(fixture_file_digest "/var/lib/ironcell/vms/iso-db/$snapshot_recovery_id/rootfs.ext4")" = "$current_db_digest"',
            'benchmark_finish db_restored_disk_verified',
            'remove_fixture_backup_pair /var/lib/ironcell/snapshot-incoming/iso-db/data-test',
            'echo "Verified same-incarnation exported PostgreSQL snapshot re-import and explicit restore"',
        )
        indexes=[SCRIPT.index(x) for x in points]
        self.assertEqual(indexes,sorted(indexes))
        self.assertEqual(SCRIPT.count("Verified same-incarnation exported PostgreSQL snapshot re-import and explicit restore"),1)
        self.assertEqual(SCRIPT.count("reimport_ctl snapshot stage-import "),1)
        self.assertEqual(SCRIPT.count("reimport_ctl snapshot import iso-db data-test "),1)
        self.assertEqual(SCRIPT.count("ctl snapshot restore iso-db data-test --confirm"),1)
        self.assertEqual(SCRIPT.count("ctl snapshot delete iso-db data-test --confirm"),2)
        self.assertNotIn("reimport",SCRIPT[ indexes[9]:indexes[11] ])
        self.assertEqual(len(re.findall(r"^benchmark_finish [a-z0-9_]+ ",SCRIPT,re.MULTILINE)),13)

    def test_dual_digest_and_cleanup_fail_closed(self):
        stage=SCRIPT[SCRIPT.index("reimport_ctl snapshot stage-import"):SCRIPT.index("snapshot_restore_started=$(benchmark_now)")]
        self.assertEqual(stage.count('--expected-sha256 "$snapshot_digest"'),2)
        self.assertEqual(stage.count('--expected-manifest-sha256 "$snapshot_manifest_digest"'),2)
        self.assertIn(".restore_authorized == false",stage)
        self.assertIn('timeout --foreground --kill-after=5 240',SCRIPT)
        helper=SCRIPT[SCRIPT.index("remove_fixture_backup_pair()"):SCRIPT.index("cleanup_snapshot_plaintext()")]
        self.assertIn('test ! -L "$pair/$file"',helper)
        self.assertIn('stat -c \'%u:%a:%h\'',helper)
        self.assertIn('0:600:1',helper)
        self.assertIn('return 1',helper)
        self.assertNotRegex(helper,r"\brm\s+(?:-[A-Za-z]*[rR][A-Za-z]*|--recursive)\b")
        self.assertIn('rm -- "$pair/manifest.json" "$pair/rootfs.ext4"',helper)
        self.assertIn('test "${GITHUB_ACTIONS:-}" = true',SCRIPT)
        self.assertIn('test ! -e /var/lib/ironcell',SCRIPT)
        subprocess.run(["bash","-n",str(ROOT/"scripts/kvm-test.sh")],check=True)


if __name__=="__main__":
    unittest.main()
