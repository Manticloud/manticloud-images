"""The libvirt image: its inputs pinned, a QEMU that loses writes refused, only the snapshot's and Ceph's packages, and its pins moved."""

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import libvirt  # noqa: E402

GOOD = "1:8.2.2+ds-0ubuntu1.20"


def image(release="noble", qemu=GOOD, packages=(), keyring=None, machine_id=False, holds=True):
    """build.in_image as an image like this answers; dpkg's comparison is of Ubuntu's own number, the last one."""
    spec = libvirt.load()

    def answer(_tag, script):
        out, rc = "", 0
        if "os-release" in script:
            out = release
        elif "dpkg --compare-versions" in script:
            found, least = re.findall(r"'([^']+)'", script)
            rc = int(int(found.rsplit(".", 1)[1]) < int(least.rsplit(".", 1)[1]))
        elif script.endswith("qemu-system-x86"):
            out = qemu
        elif "dpkg-query" in script:
            out = "\n".join([f"qemu-system-x86 {qemu}", f"librbd1 {spec['ceph']}", *packages])
        elif script == f"sha256sum {libvirt.CEPH_KEYRING}":
            out = f"{spec['ceph_keyring'] if keyring is None else keyring}  {libvirt.CEPH_KEYRING}"
        elif libvirt.MACHINE_ID in script:
            rc = int(machine_id)
        elif script == spec["check"]:
            rc = int(not holds)
        return subprocess.CompletedProcess([], rc, out, "")
    return mock.patch.object(libvirt.build, "in_image", answer)


class Libvirt(unittest.TestCase):
    def test_its_images_commit_and_snapshot_are_pinned_or_refused(self):
        good = {p: libvirt.build.load(p) for p in (libvirt.SPEC, ROOT / "branches" / "2026.1.toml", ROOT / "upstream.toml")}
        libvirt.load()
        for path, bad in ((libvirt.SPEC, {"base": "public.ecr.aws/ubuntu/ubuntu:noble"}), (libvirt.SPEC, {"qemu": {"why": "x", "resolute": "1"}}),
                          (libvirt.SPEC, {"check": ""}), (libvirt.SPEC, {"ceph_keyring": good[libvirt.SPEC]["ceph_keyring"][:12]}),
                          (ROOT / "branches" / "2026.1.toml", {"snapshot": "2026-12-24"}),
                          (ROOT / "upstream.toml", {"commit": good[ROOT / "upstream.toml"]["commit"][:9]})):
            with self.subTest(file=path.name, **bad), mock.patch.object(libvirt.build, "load", lambda p, f=path, b=bad: {**good[p], **(b if p == f else {})}), \
                    self.assertRaises(SystemExit):
                libvirt.load()

    def test_a_qemu_that_loses_writes_is_refused_and_so_is_an_ubuntu_nobody_looked_at(self):
        spec = libvirt.load()
        for release, qemu, wrong in (("noble", GOOD, ""), ("noble", "1:8.2.2+ds-0ubuntu1.19", ""), ("noble", "1:8.2.2+ds-0ubuntu1.18", "older than 1:8.2.2+ds-0ubuntu1.19"),
                                     ("stonking", GOOD, "doesn't name"), ("noble", "", "missing")):
            with self.subTest(release=release, qemu=qemu), image(release, qemu):
                found = libvirt.old_qemu(spec, "t")
                self.assertIn(wrong, found) if wrong else self.assertEqual(found, "")

    def build(self, qemu):
        calls = []
        with image(qemu=qemu), mock.patch.object(libvirt.build, "run", lambda *a, **_k: calls.append(a)), \
                mock.patch.object(libvirt.build, "upstream_checkout", lambda _s: Path("src")):
            try:
                libvirt.build_image("localhost/t", False)
            except SystemExit as e:
                return calls, str(e)
        return calls, ""

    def test_an_image_gets_its_name_only_once_its_qemu_is_new_enough(self):
        calls, why = self.build(GOOD)
        self.assertEqual((why, calls[-1][1:]), ("", ("tag", libvirt.UNCHECKED, "localhost/t")))
        calls, why = self.build("1:8.2.2+ds-0ubuntu1.18")
        self.assertIn("https://bugs.launchpad.net/bugs/2156307", why)
        self.assertFalse(any("localhost/t" in c for c in calls))

    def test_it_builds_upstreams_dockerfile_on_ubuntu_at_the_snapshot_with_nothing_from_the_cloud_archive(self):
        (base, built, _tag), spec = self.build(GOOD)[0], libvirt.load()
        self.assertIn(f"FROM={libvirt.build.mirrored(spec['base'])}", base)
        self.assertIn(str(Path("src") / spec["dockerfile"]), built)
        self.assertIn(f"FROM={libvirt.BASE.format(spec['branch'])}", built)
        self.assertIn(f"org.manticloud.snapshot={spec['snapshot']}", built)
        self.assertEqual(built[-1], str(Path("src") / "libvirt"))      # upstream's own context: its key is copied from there
        context = libvirt.build.WORK / "libvirt"
        apt = (context / "50-manti-snapshot").read_text().splitlines()
        self.assertIn(f'APT::Snapshot "{spec["snapshot"]}";', apt)
        self.assertIn('APT::Update::Error-Mode "any";', apt)
        self.assertEqual((context / "50-manti-no-cloud-archive").read_text(),
                         f"Package: *\nPin: origin {libvirt.CLOUD_ARCHIVE}\nPin-Priority: -1\n")
        lines = (context / "Containerfile").read_text().splitlines()
        self.assertIn("COPY 50-manti-snapshot 50-manti-no-machine-id /etc/apt/apt.conf.d/", lines)
        self.assertIn("COPY 50-manti-ceph 50-manti-no-cloud-archive /etc/apt/preferences.d/", lines)
        self.assertTrue(lines[-1].startswith(f"RUN {libvirt.update(spec['snapshot'])} && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y "))

    def test_the_base_layer_fails_unless_the_snapshot_has_every_list_apt_read(self):
        snapshot = libvirt.load()["snapshot"]
        read = f"Get:3 https://snapshot.ubuntu.com/ubuntu/{snapshot} noble InRelease [256 kB]"
        live = "Get:1 http://archive.ubuntu.com/ubuntu noble InRelease [256 kB]"
        security = "Hit:2 http://security.ubuntu.com/ubuntu noble-security InRelease"       # where QEMU's fixes land
        for says, code, ok in ((read, 0, True), (f"{live}\n{read}", 0, True), (live, 0, False), (f"{live}\n{security}\n{read}", 0, False),
                               (read.replace("Get:", "Ign:"), 0, False), (read.replace(snapshot, "20250101T000000Z"), 0, False), (read, 100, False)):
            with self.subTest(says=says, code=code), tempfile.TemporaryDirectory() as fakes:
                apt = Path(fakes) / "apt-get"
                apt.write_text(f"#!/bin/sh\necho '{says}'\nexit {code}\n")
                apt.chmod(0o755)
                done = subprocess.run(["sh", "-c", f"{libvirt.update(snapshot)} && echo went on"], text=True, capture_output=True,
                                      env={"PATH": f"{fakes}:{os.environ['PATH']}"})
                self.assertEqual((done.returncode == 0, "went on" in done.stdout), (ok, ok), done)

    def test_check_names_what_is_wrong(self):
        spec = libvirt.load()
        for given, wrong in (({}, ""), ({"qemu": "1:8.2.2+ds-0ubuntu1.18"}, "older than"), ({"packages": ["librados2 20.2.0-1"]}, "librados2 is 20.2.0-1"),
                             ({"packages": ["python3-rgw 20.2.5-1+mirantis1"]}, "python3-rgw is 20.2.5-1+mirantis1"),
                             ({"keyring": "0" * 64}, "another key"), ({"keyring": ""}, f"{libvirt.CEPH_KEYRING} is missing"),
                             ({"packages": ["openvswitch-switch 3.7.1-2~cloud0"]}, "Cloud Archive"), ({"machine_id": True}, "/etc/machine-id"),
                             ({"holds": False}, "image:")):
            def inspect(cmd, **_k):
                return subprocess.CompletedProcess(cmd, 0, libvirt.labels(spec)[cmd[4].split('"')[1]] + "\n", "")
            with self.subTest(**given), image(**given), mock.patch.object(libvirt.subprocess, "run", inspect), mock.patch("builtins.print"):
                if wrong:
                    with self.assertRaisesRegex(SystemExit, re.escape(wrong)):
                        libvirt.check("t")
                else:
                    libvirt.check("t")

    def test_the_published_tag_names_qemu_the_snapshot_and_upstreams_commit(self):
        with image():
            tag, spec = libvirt.version("t"), libvirt.load()
        self.assertEqual(tag, f"2026.1-ubuntu_noble-qemu_8.2.2-0ubuntu1.20-{spec['snapshot'][:8]}-{spec['upstream']['commit'][:9]}")
        self.assertRegex(tag, r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")

    def test_the_workflow_runs_for_every_input_and_compares_two_builds(self):
        text, spec = (ROOT / ".github" / "workflows" / "libvirt.yaml").read_text(), libvirt.load()
        self.assertIn("for: libvirt", text)
        self.assertEqual({e["source"] for e in libvirt.build.mirrors("libvirt")}, {spec["base"]})
        for path in ("libvirt/**", f"branches/{spec['branch']}.toml", "upstream.toml", "tools/libvirt.py", "tools/build.py"):
            self.assertEqual(text.count(f'"{path}"'), 2, path)          # for a pull request and for main
        steps = [text.index(s) for s in ('build "$ONE"', 'check "$ONE"', 'scan "$ONE"', 'build "$TWO" --no-cache', 'compare_builds.py "$ONE" "$TWO"', "podman push")]
        self.assertEqual(steps, sorted(steps))

    def test_renovate_moves_its_base(self):
        managers = json.loads((ROOT / "renovate.json").read_text())["customManagers"]
        self.assertTrue(any(any(re.search(f.strip("/"), "libvirt/libvirt.toml") for f in m["managerFilePatterns"])
                            and any(re.search(s.replace("(?<", "(?P<"), libvirt.SPEC.read_text()) for s in m["matchStrings"]) for m in managers))


if __name__ == "__main__":
    unittest.main()
