#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the additive Fedora-compatible fallback using real shell startup."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "rootfs/etc/profile.d/90-ironcell-login-prompt.sh"
DEFAULT = r"\s-\v\$ "
EXPECTED = r"[\u@\h \W]\$ "


class LoginPrompt(unittest.TestCase):
    def shell(self, *, login=True, interactive=True, before="", after="", shell="bash"):
        with tempfile.TemporaryDirectory() as home:
            args = [shell]
            if login:
                args += ["--login"]
            if shell == "bash":
                args += ["--noprofile", "--norc"]
            args += ["-ic" if interactive else "-c",
                     before + '\n. "$1"\n' + after +
                     '\nprintf "%s\\n" "${PS1-}"', "shell", str(PROFILE)]
            return subprocess.run(
                args, text=True, capture_output=True, check=True,
                env={"PATH": "/usr/bin:/bin", "HOME": home, "TERM": "dumb"},
                timeout=10,
            ).stdout.removesuffix("\n")

    def test_exact_bash_login_default(self):
        want = DEFAULT if os.geteuid() == 0 else EXPECTED
        self.assertEqual(self.shell(), want)
        # Repeated sourcing is idempotent and user-specific startup has
        # the last word, just as when /etc/profile runs before ~/.bash_profile.
        self.assertEqual(self.shell(after='. "$1"'), want)
        self.assertEqual(self.shell(after="PS1='my choice > '"), "my choice > ")

    def test_noninteractive_and_non_login_unchanged(self):
        self.assertEqual(self.shell(login=False), DEFAULT)
        self.assertEqual(self.shell(interactive=False, before="PS1='noninteractive'"), "noninteractive")
        self.assertEqual(self.shell(interactive=False), "")

    def test_custom_privacy_and_hook_preserved(self):
        for prompt in ("private > ", "", "custom@custom:~$ "):
            self.assertEqual(self.shell(before=f"PS1='{prompt}'"), prompt)
        self.assertEqual(self.shell(before="PROMPT_COMMAND=':'"), DEFAULT)
        self.assertEqual(self.shell(before="PROMPT_COMMAND=(':' 'true')"), DEFAULT)
        self.assertEqual(self.shell(before="PROMPT_COMMAND=('' 'true')"), DEFAULT)
        self.assertEqual(self.shell(before="set -o posix"), DEFAULT)

    def test_posix_shell_can_source_without_bash_builtins(self):
        self.assertEqual(self.shell(login=False, interactive=False, shell="sh", before="set -u; PS1='posix'"), "posix")

    def test_install_wiring(self):
        containerfile = (ROOT / "Containerfile").read_text()
        self.assertIn("COPY --chmod=0644 rootfs/etc/profile.d/90-ironcell-login-prompt.sh /etc/profile.d/90-ironcell-login-prompt.sh", containerfile)


if __name__ == "__main__":
    unittest.main()
