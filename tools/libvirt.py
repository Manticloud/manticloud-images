#!/usr/bin/env python3
"""Build, check and scan the libvirt image from openstack-helm-images' own Dockerfile, unchanged, on Ubuntu's packages at a snapshot.

  libvirt.py build TAG [--no-cache]   named TAG only once its QEMU is new enough (libvirt.toml's [qemu])
  libvirt.py check TAG                its QEMU, commit and snapshot, where its packages come from, Ceph's key, the spec's check
  libvirt.py scan TAG [--out DIR]     Trivy, failing on a fixable critical or high CVE outside vex.json
  libvirt.py version TAG              the tag to publish: <branch>-<ubuntu>-qemu_<version>-<snapshot's day>-<upstream's commit>
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build  # noqa: E402

SPEC = build.ROOT / "libvirt" / "libvirt.toml"
PLATFORM = "linux/amd64"
BASE, UNCHECKED = "localhost/manti-pin/libvirt-base:{}", "localhost/manti-pin/libvirt:unchecked"
CLOUD_ARCHIVE = "ubuntu-cloud.archive.canonical.com"
SNAPSHOTS = "https://snapshot.ubuntu.com/ubuntu"
CEPH_KEYRING = "/etc/apt/keyrings/ceph.gpg"
# systemd's install writes a random one, which every pod would share; the libvirt chart mounts the server's own there
MACHINE_ID = "/etc/machine-id"


def load() -> dict:
    """The spec with what it shares with its branch and upstream.toml, refused unless every input is pinned."""
    spec = build.load(SPEC)
    branch, upstream = build.load(build.ROOT / "branches" / f"{spec['branch']}.toml"), build.load(build.ROOT / "upstream.toml")
    spec |= {"snapshot": branch["snapshot"], "ceph": branch["ceph"]["version"], "ubuntu": branch["ubuntu"],
             "ca": branch["base"], "upstream": upstream}
    for key in ("base", "ca"):
        if not build.DIGEST_REF.match(spec.get(key, "")):
            raise SystemExit(f"{SPEC.name}: {key} must be name:tag@sha256:<digest>")
    if not build.COMMIT.match(upstream["commit"]) or not re.match(r"^\d{8}T\d{6}Z$", spec["snapshot"]):
        raise SystemExit(f"{SPEC.name}: upstream.toml's commit is a full one, and {spec['branch']}'s snapshot a snapshot.ubuntu.com time")
    if not re.match(r"^[0-9a-f]{64}$", spec.get("ceph_keyring", "")):
        raise SystemExit(f"{SPEC.name}: ceph_keyring is the sha256 of {CEPH_KEYRING} in the image")
    release = spec["ubuntu"].removeprefix("ubuntu_")
    if not spec.get("qemu", {}).get(release) or not spec["qemu"].get("why") or not spec.get("check"):
        raise SystemExit(f"{SPEC.name}: [qemu] names the oldest QEMU for {release} and why, and check what the image must hold")
    return spec


def labels(spec: dict) -> dict[str, str]:
    return {"org.opencontainers.image.source": build.SOURCE,
            "org.opencontainers.image.licenses": "Apache-2.0",
            "org.manticloud.branch": spec["branch"],
            "org.manticloud.upstream-commit": spec["upstream"]["commit"],
            "org.manticloud.snapshot": spec["snapshot"]}


def update(snapshot: str) -> str:
    """Shell that reads apt's package lists, and fails unless the snapshot has each: apt reads the live ones beside it, and takes
    packages from one the snapshot lacks. Get: and Hit: are lists it has, Ign: one it couldn't read."""
    url = f"{SNAPSHOTS}/{snapshot}"
    each = (f'/^(Get|Hit):/ {{ if ($2 == "{url}") {{ ours[$3] = 1; n++ }} else live[$3] = 1 }} '
            'END { for (list in live) if (!(list in ours)) { print "only live: " list; exit 1 } exit !n }')
    return (f'lists="$(apt-get update)" && echo "$lists" && {{ echo "$lists" | awk \'{each}\' '
            f'|| {{ echo "apt read a package list {url} doesn\'t have, or none of its own"; exit 1; }}; }}')


def base_layer(spec: dict, fresh: list[str]) -> str:
    """Ubuntu's image at the snapshot, with Ceph's packages at one version, none from the Cloud Archive, and no machine ID."""
    context = build.WORK / "libvirt"
    shutil.rmtree(context, ignore_errors=True)
    context.mkdir(parents=True)
    # apt reaches snapshot.ubuntu.com over HTTPS before Ubuntu's image has CA certificates: they come from the branch's base.
    # By itself it goes on without a list it can't read; "any" fails every update that misses one, upstream's own too.
    (context / "50-manti-snapshot").write_text(f'APT::Snapshot "{spec["snapshot"]}";\nAPT::Update::Error-Mode "any";\n'
                                              'Acquire::https::CaInfo "/etc/ssl/certs/ca-certificates.crt";\n')
    (context / "50-manti-ceph").write_text("".join(
        f"Package: {p}\nPin: version {spec['ceph']}\nPin-Priority: 1001\n\n" for p in build.CEPH_PACKAGES))
    (context / "50-manti-no-cloud-archive").write_text(f"Package: *\nPin: origin {CLOUD_ARCHIVE}\nPin-Priority: -1\n")
    (context / "50-manti-no-machine-id").write_text(f'DPkg::Post-Invoke {{ "[ ! -s {MACHINE_ID} ] || : > {MACHINE_ID}"; }};\n')
    (context / "Containerfile").write_text(
        "ARG FROM\nARG CA\nFROM ${CA} AS ca\nFROM ${FROM}\n"
        "COPY --from=ca /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt\n"
        "COPY 50-manti-snapshot 50-manti-no-machine-id /etc/apt/apt.conf.d/\n"
        "COPY 50-manti-ceph 50-manti-no-cloud-archive /etc/apt/preferences.d/\n"
        f"RUN {update(spec['snapshot'])} && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y "
        f"&& apt-get clean && rm -rf /var/lib/apt/lists/* {build.PEBBLE}\n")
    tag = BASE.format(spec["branch"])
    build.run(build.ENGINE, "build", "--platform", PLATFORM, "-f", str(context / "Containerfile"),
              "--build-arg", f"FROM={build.mirrored(spec['base'])}", "--build-arg", f"CA={build.mirrored(spec['ca'])}",
              "-t", tag, *fresh, str(context))
    return tag


def old_qemu(spec: dict, tag: str) -> str:
    """Why this image's QEMU can't be used, or nothing: compared by Ubuntu's own rules, for the image's own release."""
    release = build.in_image(tag, ". /etc/os-release && echo $VERSION_CODENAME").stdout.strip()
    found = build.in_image(tag, "dpkg-query -W -f '${Version}' qemu-system-x86").stdout.strip()
    least = spec["qemu"].get(release)
    if not least or not found:
        return f"QEMU is {found or 'missing'} on Ubuntu {release or 'unknown'}, which libvirt.toml's [qemu] doesn't name"
    if build.in_image(tag, f"dpkg --compare-versions '{found}' ge '{least}'").returncode:
        return f"QEMU is {found}, older than {least}: {spec['qemu']['why']}. Move the branch's snapshot"
    return ""


def build_image(tag: str, no_cache: bool) -> None:
    spec, fresh = load(), ["--no-cache"] if no_cache else []
    ohi = build.upstream_checkout(SimpleNamespace(upstream=spec["upstream"]))
    dockerfile = ohi / spec["dockerfile"]
    args = {"FROM": base_layer(spec, fresh), "RELEASE": spec["release"], "CEPH_REPO": spec["ceph_repo"], "CEPH_KEY": spec["ceph_key"]}
    build.run(build.ENGINE, "build", "--platform", PLATFORM, "-f", str(dockerfile),
              *[a for k, v in args.items() for a in ("--build-arg", f"{k}={v}")],
              *[a for k, v in labels(spec).items() for a in ("--label", f"{k}={v}")],
              "-t", UNCHECKED, *fresh, str(dockerfile.parent))
    if why := old_qemu(spec, UNCHECKED):
        raise SystemExit(why)
    build.run(build.ENGINE, "tag", UNCHECKED, tag)


def check(tag: str) -> None:
    spec, failures = load(), []
    if why := old_qemu(spec, tag):
        failures.append(why)
    for label, want in labels(spec).items():
        found = subprocess.run([build.ENGINE, "image", "inspect", "--format", f'{{{{index .Config.Labels "{label}"}}}}', tag],
                               text=True, capture_output=True).stdout.strip()
        if found != want:
            failures.append(f"{label} is {found or 'missing'}, not {want}")
    packages = [line.split(" ", 1) for line in build.in_image(tag, "dpkg-query -W -f '${Package} ${Version}\\n'").stdout.splitlines()]
    failures += [f"{n} is {v}, not {spec['ceph']}" for n, v in packages
                 if (n in build.CEPH_PACKAGES or "mirantis" in v) and v != spec["ceph"]]
    failures += [f"{n} {v} is the Cloud Archive's, which has no snapshots" for n, v in packages if "~cloud" in v]
    keyring = build.in_image(tag, f"sha256sum {CEPH_KEYRING}").stdout.split(" ", 1)[0]
    if keyring != spec["ceph_keyring"]:
        failures.append(f"{CEPH_KEYRING} is {keyring or 'missing'}, not {spec['ceph_keyring']}: Ceph's repository has another key")
    if build.in_image(tag, f"test ! -s {MACHINE_ID}").returncode:
        failures.append(f"{MACHINE_ID} isn't empty: every pod would share it")
    result = build.in_image(tag, spec["check"])
    print(f"image: {'ok' if result.returncode == 0 else 'FAILED'}")
    if result.returncode:
        failures.append(f"image: {result.stdout}{result.stderr}".rstrip())
    if failures:
        raise SystemExit("\n".join(failures))


def version(tag: str) -> str:
    spec = load()
    found = build.in_image(tag, "dpkg-query -W -f '${Version}' qemu-system-x86")
    if found.returncode or not found.stdout.strip():
        raise SystemExit(f"no QEMU in {tag}: {found.stderr}")
    qemu = found.stdout.strip().split(":", 1)[-1].replace("+ds", "")      # a tag holds no "+" and no ":"
    return f"{spec['branch']}-{spec['ubuntu']}-qemu_{qemu}-{spec['snapshot'][:8]}-{spec['upstream']['commit'][:9]}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("build", "check", "scan", "version"):
        p = sub.add_parser(name)
        p.add_argument("tag")
        if name == "build":
            p.add_argument("--no-cache", action="store_true")
        if name == "scan":
            p.add_argument("--out", type=Path, default=build.WORK / "scan-libvirt")
    args = parser.parse_args(argv)
    if args.cmd == "build":
        build_image(args.tag, args.no_cache)
    elif args.cmd == "check":
        check(args.tag)
    elif args.cmd == "scan":
        build.scan(args.tag, args.out)
    else:
        print(version(args.tag))
    return 0


if __name__ == "__main__":
    sys.exit(main())
