#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Regression checks for Solitude UI tokens (not a full accessibility audit)."""
import re
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
CSS = (ROOT / "crates/ironcelld/web/style.css").read_text()
HTML = (ROOT / "crates/ironcelld/web/index.html").read_text()
PROPERTIES = dict(re.findall(r"(--[a-z-]+)\s*:\s*([^;]+);", CSS))
COLORS = {name: value.strip().lower() for name, value in PROPERTIES.items()
          if re.fullmatch(r"\s*#[0-9a-fA-F]{6}\s*", value)}


def relative_luminance(color):
    channels = [int(color[index:index + 2], 16) / 255 for index in (1, 3, 5)]
    linear = [value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4
              for value in channels]
    return sum(value * weight for value, weight in zip(linear, (0.2126, 0.7152, 0.0722)))


def contrast(foreground, background):
    first, second = sorted((relative_luminance(COLORS[foreground]),
                            relative_luminance(COLORS[background])))
    return (second + 0.05) / (first + 0.05)


class PaletteTest(unittest.TestCase):
    def assertContrast(self, foreground, background, minimum):
        actual = contrast(foreground, background)
        self.assertGreaterEqual(
            actual, minimum,
            f"{foreground} on {background}: {actual:.2f}:1 < {minimum}:1")

    def test_primary_solitude_roles_and_theme_color(self):
        # Original HANCORE-linux Omarchy Solitude colors.toml. Derived
        # shades and independent statuses are deliberately separate tokens.
        expected = {
            "--bg": "#101315", "--text": "#cacccc", "--brand": "#798186",
            "--brand-ink": "#101315", "--brand-strong": "#a8adb0",
            "--brand-dim": "#343d41", "--focus": "#a8adb0",
            "--muted": "#a5aeb4", "--muted-strong": "#cbc2be",
            "--ember": "#de6145",
        }
        for token, value in expected.items():
            self.assertEqual(COLORS[token], value)
        self.assertEqual(CSS.count(":root {"), 1)
        self.assertIn(f'<meta name="theme-color" content="{COLORS["--bg"]}">', HTML)
        references = set(re.findall(r"var\((--[a-z-]+)\)", CSS))
        self.assertFalse(references - PROPERTIES.keys(), "undefined CSS custom property")

    def test_text_on_login_dashboard_and_store_surfaces(self):
        surfaces = (
            "--bg", "--sidebar", "--panel", "--panel-raised", "--panel-hover",
            "--control-bg", "--brand-dim", "--brand-faint",
        )
        for foreground in ("--text", "--muted", "--muted-strong", "--brand-strong", "--code"):
            for background in surfaces:
                with self.subTest(foreground=foreground, background=background):
                    self.assertContrast(foreground, background, 4.5)

    def test_interactive_and_semantic_text_contrast(self):
        # Primary buttons, hovered buttons and selected text.
        for fill in ("--brand", "--brand-hover", "--accent", "--accent-hover"):
            self.assertContrast("--brand-ink", fill, 4.5)
        # Badges, notices, operation toasts, destructive button hover.
        for foreground, fill in (
            ("--accent", "--accent-dark"), ("--warning", "--warning-dark"),
            ("--danger", "--danger-dark"), ("--danger", "--danger-hover"),
            ("--accent", "--sidebar"), ("--warning", "--sidebar"),
        ):
            self.assertContrast(foreground, fill, 4.5)

    def test_focus_and_control_boundaries(self):
        for background in (
            "--bg", "--sidebar", "--panel", "--panel-raised", "--panel-hover",
            "--control-bg", "--brand-dim",
        ):
            self.assertContrast("--focus", background, 3)
        for background in ("--panel", "--panel-raised", "--panel-hover", "--control-bg"):
            self.assertContrast("--line-strong", background, 3)
        for border, fill in (
            ("--success-border", "--accent-dark"), ("--warning-border", "--warning-dark"),
            ("--danger-border", "--danger-dark"), ("--ember", "--danger-hover"),
            ("--brand-strong", "--brand-dim"), ("--brand", "--brand-faint"),
        ):
            self.assertContrast(border, fill, 3)


if __name__ == "__main__":
    unittest.main()
