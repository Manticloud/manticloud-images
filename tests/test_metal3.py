"""Ironic's image: its inputs pinned, both platforms built, and Renovate moving its pins."""

import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import metal3  # noqa: E402


class Ironic(unittest.TestCase):
    def test_its_commit_and_base_image_are_pinned(self):
        metal3.load()

    def test_the_workflow_builds_every_platform_and_publishes_them_as_one(self):
        text = (ROOT / ".github" / "workflows" / "metal3-ironic.yaml").read_text()
        for platform in metal3.PLATFORMS:
            self.assertRegex(text, rf"platform: {platform}, runner: ")
            self.assertIn(platform, re.search(r"for p in ([^;]+);", text).group(1))

    def test_renovate_moves_its_commit_and_base_image(self):
        managers = json.loads((ROOT / "renovate.json").read_text())["customManagers"]
        text = metal3.SPEC.read_text()
        for name in ("commit", "base"):
            with self.subTest(pin=name):
                self.assertTrue(any(any(re.search(f.strip("/"), "metal3/ironic.toml") for f in m["managerFilePatterns"])
                                    and any(name in s and re.search(s.replace("(?<", "(?P<"), text) for s in m["matchStrings"])
                                    for m in managers), f"renovate.json doesn't move metal3/ironic.toml's {name}")

    def test_a_short_commit_or_a_floating_base_is_refused(self):
        good = metal3.build.load(metal3.SPEC)
        for bad in ({"commit": good["commit"][:9]}, {"base": "quay.io/centos/centos:stream9-minimal"}):
            with self.subTest(**bad):
                orig = metal3.build.load
                metal3.build.load = lambda _p, b=bad: {**good, **b}
                try:
                    with self.assertRaises(SystemExit):
                        metal3.load()
                finally:
                    metal3.build.load = orig

    def test_it_builds_from_our_copy_of_the_base(self):
        """The build's BASE_IMAGE is build.mirrored(base): quay.io/centos deletes a digest once its tag moves on."""
        calls, orig = [], (metal3.checkout, metal3.build.run, metal3.sources)
        metal3.checkout, metal3.build.run = (lambda _s: Path("src")), (lambda *a, **_k: calls.append(a))
        metal3.sources = lambda _src: ["--build-arg", "IRONIC_SOURCE=ironic"]
        try:
            metal3.build_image("amd64", "localhost/t", False)
        finally:
            metal3.checkout, metal3.build.run, metal3.sources = orig
        self.assertIn("IRONIC_SOURCE=ironic", calls[0])
        base = metal3.load()["base"]
        self.assertIn(f"BASE_IMAGE={metal3.build.mirrored(base)}", calls[0])
        self.assertNotEqual(metal3.build.mirrored(base), base)
        self.assertEqual({e["source"] for e in metal3.build.mirrors("metal3")}, {base})

    def test_what_the_dockerfile_clones_from_opendev_comes_from_github_at_its_pinned_commit(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            src, calls, orig = Path(tmp), [], metal3.build.run
            pins = {arg: f"{i:040x}" for i, arg in enumerate(metal3.SOURCES, 1)}
            (src / "Dockerfile").write_text("".join(f"ARG {a}={c} # a branch\n" for a, c in pins.items()))
            metal3.build.run = lambda *a, **_k: calls.append(a)
            try:
                args = metal3.sources(src)
                (src / "Dockerfile").write_text("ARG IRONIC_SOURCE\n")
                with self.assertRaises(SystemExit):
                    metal3.sources(src)
            finally:
                metal3.build.run = orig
        for arg, name in metal3.SOURCES.items():
            self.assertIn(f"{arg}={name}", args)
            self.assertIn(("git", "clone", "-q", f"https://github.com/openstack/{name}", str(src / "sources" / name)), calls)
            self.assertIn(("git", "-C", str(src / "sources" / name), "checkout", "-q", "-B", "pinned", pins[arg]), calls)


if __name__ == "__main__":
    unittest.main()
