"""The daily scan's script, run as the workflow runs it, with docker and gh standing in for the real ones."""

import json
import os
import re
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Trivy's exit code and report by image
DOCKER = """#!/bin/sh
for ref; do :; done
name=${ref##*/}; name=${name%%:*}
cp "$FAKES/$name.json" report.json 2>/dev/null
echo "trivy's own words on $name" >&2
exit "$(cat "$FAKES/$name.exit")"
"""
GH = """#!/bin/sh
case "$1 $2" in
  "release download") cp "$FAKES/images.txt" images.txt ;;
  "issue list") cat "$FAKES/issues.json" ;;
  "issue comment"|"issue create"|"issue close")
    t=; [ "$2" = create ] && t=" $4"
    echo "$2 $3$t" >> "$FAKES/posted"
    case "$*" in *--body-file*) cat body.md >> "$FAKES/posted" ;; *) exit 0 ;; esac
    grep -q refused body.md 2>/dev/null && { echo "GraphQL: Body is too long" >&2; exit 1; }; exit 0 ;;
esac
"""


def script() -> str:
    text = (ROOT / ".github" / "workflows" / "scan.yaml").read_text()
    return textwrap.dedent(re.search(r"^        run: \|\n((?:          .*\n|\n)+)", text, re.M).group(1))


def finding(package: str, cve: str, severity: str = "HIGH") -> dict:
    return {"PkgName": package, "InstalledVersion": "1.0", "FixedVersion": "1.1", "VulnerabilityID": cve, "Severity": severity}


def titled(image: str) -> str:
    return f"CVEs in ghcr.io/x/{image}"


class Scan(unittest.TestCase):
    def run_scan(self, images: dict, issues: dict[int, str] | None = None, tag: str = "1-ubuntu_noble-2.0-abc",
                 results=None) -> tuple[subprocess.CompletedProcess, str]:
        """`images` by name: (Trivy's exit code, what it found in Ubuntu's packages); `issues` those open, by number."""
        with tempfile.TemporaryDirectory() as tmp:
            fakes, work = Path(tmp, "fakes"), Path(tmp, "work")
            fakes.mkdir()
            work.mkdir()
            for name, body in (("docker", DOCKER), ("gh", GH)):
                (fakes / name).write_text(body)
                (fakes / name).chmod(0o755)
            for name, (code, found) in images.items():
                (fakes / f"{name}.exit").write_text(str(code))
                (fakes / f"{name}.json").write_text(json.dumps({"Results": results or [
                    {"Target": name}, {"Target": "os", "Class": "os-pkgs", "Vulnerabilities": found}]}) if found is not None else "cut sho")
            (fakes / "images.txt").write_text("".join(f"ghcr.io/x/{n}:{tag}@sha256:0\n" for n in images))
            (fakes / "issues.json").write_text(json.dumps([{"number": n, "title": t} for n, t in (issues or {}).items()]))
            env = {"PATH": f"{fakes}:{os.environ['PATH']}", "FAKES": str(fakes), "GITHUB_ACTOR": "a", "GH_TOKEN": "t", "TRIVY": "trivy"}
            done = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script()], cwd=work, env=env,
                                  capture_output=True, text=True)
            posted = fakes / "posted"
            return done, posted.read_text() if posted.exists() else ""

    def test_a_list_is_a_line_per_package_and_fits_in_a_comment(self):
        many = [finding("linux-libc-dev", f"CVE-2026-{n}") for n in range(2000)]
        done, posted = self.run_scan({"known": (3, [*many, finding("login", "CVE-1"), finding("login", "CVE-0", "CRITICAL")]),
                                      "fresh": (3, [finding("apache2", "CVE-2")])}, {8: titled("known:1")})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("- **login** 1.0, fixed in 1.1: CVE-0 (critical), CVE-1\n", posted)
        self.assertIn("- **linux-libc-dev** 1.0, fixed in 1.1: CVE-2026-0, ", posted)
        self.assertLess(len(posted), 65536)
        self.assertIn("comment 8", posted)
        self.assertIn(f"create --title {titled('fresh:1')}\n", posted)

    def test_a_release_that_moves_the_projects_commit_keeps_the_images_issue(self):
        """Its title held the whole tag once, so the issue of an image since moved stayed open for good."""
        old = {7: titled("nova:1-ubuntu_noble-1.9-def"), 8: titled("nova:2-ubuntu_noble-1.9-def"), 9: titled("nova:1.1"), 10: "Nova is slow"}
        self.assertEqual(self.run_scan({"nova": (0, [])}, old)[1], "close 7\n")
        self.assertIn("comment 7\n", self.run_scan({"nova": (3, [finding("login", "CVE-1")])}, old)[1])
        self.assertIn("comment 11\n", self.run_scan({"nova": (3, [finding("login", "CVE-1")])}, {**old, 7: "x", 11: titled("nova:1")})[1])

    def test_a_program_outside_ubuntus_packages_is_named_with_its_file(self):
        """Two Go programs built with one Go read as one line, and neither was named."""
        go = [{"Target": t, "Class": "lang-pkgs", "Vulnerabilities": [finding("stdlib", "CVE-3")]} for t in ("usr/bin/one", "usr/bin/two")]
        posted = self.run_scan({"nova": (3, [])}, results=[*go, {"Target": "os", "Class": "os-pkgs", "Vulnerabilities": [finding("login", "CVE-1")]}])[1]
        for line in ("- **stdlib** 1.0 (usr/bin/one), fixed in 1.1: CVE-3\n", "- **stdlib** 1.0 (usr/bin/two), fixed in 1.1: CVE-3\n",
                     "- **login** 1.0, fixed in 1.1: CVE-1\n"):
            self.assertIn(line, posted)

    def test_an_image_that_cant_be_scanned_or_posted_never_stops_the_rest(self):
        done, posted = self.run_scan({"refused": (3, [finding("apache2", "CVE-2")]), "broken": (1, []), "garbled": (3, None),
                                      "clean": (0, []), "quiet": (0, [])}, {8: titled("refused:1"), 7: titled("clean:1")})
        self.assertEqual(done.returncode, 1)
        self.assertIn(f"::error::Couldn't post on \"{titled('refused:1')}\"", done.stdout)
        self.assertIn("::error::Couldn't scan ghcr.io/x/broken:1-ubuntu_noble-2.0-abc@sha256:0\ntrivy's own words on broken", done.stdout)
        self.assertIn("::error::Couldn't read what the scan of ghcr.io/x/garbled:1-ubuntu_noble-2.0-abc@sha256:0 found", done.stdout)
        self.assertIn("close 7", posted)
        self.assertNotIn("garbled", posted)
        self.assertNotIn("quiet", posted)


if __name__ == "__main__":
    unittest.main()
