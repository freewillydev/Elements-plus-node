"""Offline checks for the ECX mainnet systemd preflight."""
from pathlib import Path
import json
import runpy
import subprocess
import unittest
from unittest.mock import Mock

module = runpy.run_path(str(Path(__file__).with_name("wait-ecx-parent.py")))
fork = module["FORK_HASH"]
info = dict(chain="main", initialblockdownload=False, blocks=987025, headers=987025,
            bestblockhash="1" * 64)


class Readiness(unittest.TestCase):
    def test_warmup_then_sync(self):
        responses = Mock(side_effect=[OSError(), subprocess.CalledProcessError(1, "cli"),
                                      "invalid", json.dumps(dict(info, headers=987026)),
                                      json.dumps(info), fork, info["bestblockhash"]])
        delay = Mock()
        module["wait"](responses, delay)
        self.assertEqual(delay.call_count, 4)

    def test_unusable_parent(self):
        for change in [dict(chain="test"), dict(initialblockdownload=True),
                       dict(headers=987024), dict(blocks=5, headers=5), dict(blocks=None)]:
            with self.subTest(change=change):
                self.assertFalse(module["ready"](Mock(return_value=json.dumps(dict(info, **change)))))

    def test_wrong_fork_or_tip(self):
        for checkpoint, tip in [("0" * 64, info["bestblockhash"]), (fork, "2" * 64)]:
            rpc = Mock(side_effect=[json.dumps(info), checkpoint, tip])
            self.assertFalse(module["ready"](rpc))


if __name__ == "__main__":
    unittest.main()
