"""kubernetes-entrypoint's image: its inputs pinned, both platforms built, and Renovate moving its pins."""

import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import entrypoint  # noqa: E402


class KubernetesEntrypoint(unittest.TestCase):
    def test_its_commit_and_images_are_pinned(self):
        entrypoint.load()

    def test_the_workflow_builds_every_platform_and_publishes_them_as_one(self):
        text = (ROOT / ".github" / "workflows" / "kubernetes-entrypoint.yaml").read_text()
        self.assertIn("for: entrypoint", text)
        for platform in entrypoint.PLATFORMS:
            self.assertRegex(text, rf"platform: {platform}, runner: ")
            self.assertIn(platform, re.search(r"for p in ([^;]+);", text).group(1))

    def test_renovate_moves_its_commit_and_images(self):
        managers = json.loads((ROOT / "renovate.json").read_text())["customManagers"]
        text = entrypoint.SPEC.read_text()
        for name in ("commit", "base", "golang"):
            with self.subTest(pin=name):
                self.assertTrue(any(any(re.search(f.strip("/"), "entrypoint/kubernetes-entrypoint.toml") for f in m["managerFilePatterns"])
                                    and any(name in s and re.search(s.replace("(?<", "(?P<"), text) for s in m["matchStrings"])
                                    for m in managers), f"renovate.json doesn't move kubernetes-entrypoint's {name}")

    def test_a_short_commit_or_a_floating_image_is_refused(self):
        good = entrypoint.build.load(entrypoint.SPEC)
        for bad in ({"commit": good["commit"][:9]}, {"base": "public.ecr.aws/ubuntu/ubuntu:noble"},
                    {"golang": "public.ecr.aws/docker/library/golang:1.26.9-trixie"}):
            with self.subTest(**bad):
                orig = entrypoint.build.load
                entrypoint.build.load = lambda _p, b=bad: {**good, **b}
                try:
                    with self.assertRaises(SystemExit):
                        entrypoint.load()
                finally:
                    entrypoint.build.load = orig

    def test_it_builds_upstreams_dockerfile_from_our_copy_of_both_images(self):
        calls, orig = [], (entrypoint.checkout, entrypoint.build.run, entrypoint.same_tags)
        entrypoint.checkout, entrypoint.build.run = (lambda _s: Path("src")), (lambda *a, **_k: calls.append(a))
        entrypoint.same_tags = lambda *_a: None
        try:
            entrypoint.build_image("arm64", "localhost/t", False)
        finally:
            entrypoint.checkout, entrypoint.build.run, entrypoint.same_tags = orig
        spec = entrypoint.load()
        self.assertIn(str(Path("src") / spec["dockerfile"]), calls[0])
        self.assertIn(f"FROM={entrypoint.build.mirrored(spec['base'])}", calls[0])
        self.assertIn(f"GOLANG_IMAGE={entrypoint.build.mirrored(spec['golang'])}", calls[0])
        self.assertIn(f"{entrypoint.COMMIT_LABEL}={spec['commit']}", calls[0])
        self.assertEqual({e["source"] for e in entrypoint.build.mirrors("entrypoint")}, {spec["base"], spec["golang"]})


if __name__ == "__main__":
    unittest.main()


class Tags(unittest.TestCase):
    def test_a_base_or_go_tag_other_than_upstreams_default_is_refused(self):
        spec = entrypoint.load()
        good = "ARG FROM=quay.io/airshipit/ubuntu:noble\nARG GOLANG_IMAGE=quay.io/airshipit/golang:1.26.9-trixie\n"
        entrypoint.same_tags(spec, good)
        with self.assertRaises(SystemExit):
            entrypoint.same_tags(spec, good.replace("1.26.9", "1.27.0"))
