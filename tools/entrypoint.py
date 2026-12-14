#!/usr/bin/env python3
"""Build, check and scan kubernetes-entrypoint from airship's own Dockerfile, unchanged, one platform at a time.

  entrypoint.py build PLATFORM TAG [--no-cache]   PLATFORM is amd64 or arm64
  entrypoint.py check TAG                         its commit label (checkout() verified the commit), and the spec's check
  entrypoint.py scan TAG [--out DIR]              Trivy's report and SBOM: reported, never failed on
  entrypoint.py version                           the tag to publish: <branch>-<commit>
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build  # noqa: E402

SPEC = build.ROOT / "entrypoint" / "kubernetes-entrypoint.toml"
PLATFORMS = ("amd64", "arm64")
COMMIT_LABEL = "org.manticloud.upstream-commit"


def load() -> dict:
    """The spec, refused unless the commit is full and both images it pulls are pinned by digest."""
    spec = build.load(SPEC)
    if not build.COMMIT.match(spec.get("commit", "")):
        raise SystemExit(f"{SPEC.name}: commit must be a full 40-character commit")
    for key in ("base", "golang"):
        if not build.DIGEST_REF.match(spec.get(key, "")):
            raise SystemExit(f"{SPEC.name}: {key} must be name:tag@sha256:<digest>")
    if not spec.get("dockerfile") or not spec.get("check"):
        raise SystemExit(f"{SPEC.name}: dockerfile names upstream's Dockerfile, and check what the image must hold")
    return spec


def checkout(spec: dict) -> Path:
    path = build.WORK / "kubernetes-entrypoint"
    if not (path / ".git").exists():
        build.run("git", "clone", "-q", spec["repo"], str(path))
    if build.run("git", "rev-parse", "HEAD", capture=True, cwd=path).strip() != spec["commit"]:
        build.run("git", "fetch", "-q", "origin", spec["branch"], cwd=path)
        build.run("git", "checkout", "-q", "--detach", spec["commit"], cwd=path)
    if build.run("git", "rev-parse", "HEAD", capture=True, cwd=path).strip() != spec["commit"]:
        raise SystemExit(f"kubernetes-entrypoint isn't at {spec['commit']}")
    return path


def same_tags(spec: dict, dockerfile: str | Path) -> None:
    """Refused unless base and golang carry the tags upstream's Dockerfile names for FROM and GOLANG_IMAGE."""
    dockerfile = dockerfile.read_text() if isinstance(dockerfile, Path) else dockerfile
    for arg, key in (("FROM", "base"), ("GOLANG_IMAGE", "golang")):
        found = re.search(rf"^ARG {arg}=(\S+)", dockerfile, re.M)
        want = spec[key].split("@")[0].rsplit("/", 1)[1]
        if not found or found[1].rsplit("/", 1)[1] != want:
            raise SystemExit(f"upstream's {arg} is {found[1] if found else 'gone'}, not {want}: move {key} with it")


def labels(spec: dict) -> dict[str, str]:
    return {"org.opencontainers.image.source": build.SOURCE,
            "org.opencontainers.image.licenses": "Apache-2.0",
            "org.manticloud.upstream": spec["repo"],
            COMMIT_LABEL: spec["commit"]}


def build_image(platform: str, tag: str, no_cache: bool) -> None:
    if platform not in PLATFORMS:
        raise SystemExit(f"platform is one of {', '.join(PLATFORMS)}")
    spec = load()
    src = checkout(spec)
    same_tags(spec, src / spec["dockerfile"])
    cmd = [build.ENGINE, "build", "--platform", f"linux/{platform}", "-f", str(src / spec["dockerfile"]),
           "--build-arg", f"FROM={build.mirrored(spec['base'])}", "--build-arg", f"GOLANG_IMAGE={build.mirrored(spec['golang'])}",
           *[a for k, v in labels(spec).items() for a in ("--label", f"{k}={v}")], "-t", tag]
    build.run(*cmd, *(["--no-cache"] if no_cache else []), str(src))


def check(tag: str) -> None:
    spec, failures = load(), []
    found = subprocess.run([build.ENGINE, "image", "inspect", "--format", f'{{{{index .Labels "{COMMIT_LABEL}"}}}}', tag],
                           text=True, capture_output=True).stdout.strip()
    if found != spec["commit"]:
        failures.append(f"built from {found or 'unknown'}, not commit {spec['commit']}")
    result = build.in_image(tag, spec["check"])
    print(f"image: {'ok' if result.returncode == 0 else 'FAILED'}")
    if result.returncode:
        failures.append(f"image: {spec['check']}\n{result.stdout}{result.stderr}".rstrip())
    if failures:
        raise SystemExit("\n".join(failures))


def scan(tag: str, out: Path) -> None:
    try:
        build.scan(tag, out)
    except SystemExit as found:      # upstream's Dockerfile, unchanged: the report is for reading, not a gate
        print(f"Reported, not failed on: {str(found).split(':', 1)[0]}")


def version() -> str:
    spec = load()
    return f"{spec['branch']}-{spec['commit'][:9]}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("build")
    p.add_argument("platform")
    p.add_argument("tag")
    p.add_argument("--no-cache", action="store_true")
    sub.add_parser("check").add_argument("tag")
    p = sub.add_parser("scan")
    p.add_argument("tag")
    p.add_argument("--out", type=Path, default=build.WORK / "scan-kubernetes-entrypoint")
    sub.add_parser("version")
    args = parser.parse_args(argv)
    if args.cmd == "build":
        build_image(args.platform, args.tag, args.no_cache)
    elif args.cmd == "check":
        check(args.tag)
    elif args.cmd == "scan":
        scan(args.tag, args.out)
    else:
        print(version())
    return 0


if __name__ == "__main__":
    sys.exit(main())
