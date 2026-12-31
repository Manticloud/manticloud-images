# MANTI images

OpenStack service images: openstack-helm-images' own, built from its Dockerfiles, with some extra security on top.
Published to `ghcr.io/manticloud/<image>`.

- **Every input pinned**: the project and upstream at a commit, base images by digest, Ubuntu's packages at a snapshot
  date. Two builds from scratch must hold the same files (`tools/compare_builds.py`).
- **CVE fixes**: libraries with a fixable critical or high CVE are pinned to the fixed version before anything installs,
  each with the CVEs it fixes; the build fails on any left.
- **Attested**: each published image carries build provenance and an SBOM; a daily scan reopens an issue when a new CVE
  lands in a published image.
- **Storage drivers added as data**, each with a check that it loads (`drivers/`).

| Path | What |
|---|---|
| `upstream.toml` | openstack-helm-images, at a commit |
| `branches/<branch>.toml` | one OpenStack branch: Ubuntu, base images by digest, the package snapshot, Ceph's version, the constraints we pin and why |
| `images/<image>.toml` | upstream's Dockerfile for the image, and the project's commit on each branch it's built for |
| `carried/<image>/Dockerfile` | a Dockerfile openstack-helm-images doesn't have yet, built until it does (`carried = true`) |
| `drivers/<image>/<driver>.toml` | one driver: its packages, its check, license and source |
| `vex.json` | CVEs that don't apply, each with its reason (OpenVEX) |
| `build-noise.toml` | the files two builds from the same inputs may differ in, and the upstream change that would end each |
| `tools/build.py` | build, check, scan and name an image, the same way on a workstation and in CI |
| `tools/compare_builds.py` | compares two builds file by file; fails on anything `build-noise.toml` doesn't name |
| `metal3/ironic.toml` | `metal3-ironic`, metal3's standalone Ironic: metal3-io/ironic-image at a commit, its base image by digest, and what it must hold |
| `tools/metal3.py` | build, check and scan `metal3-ironic` for one platform |
| `entrypoint/kubernetes-entrypoint.toml` | `kubernetes-entrypoint`, openstack-helm's dependency-wait init container: airship's source at a commit, its Ubuntu and Go images by digest |
| `tools/entrypoint.py` | build, check and scan `kubernetes-entrypoint` for one platform |
| `libvirt/libvirt.toml` | `libvirt`, libvirt and QEMU for compute servers: its Ubuntu image by digest, the oldest QEMU it may hold and why, and what it must hold |
| `tools/libvirt.py` | build, check, scan and name `libvirt` |

## Build one

Needs podman 5 and Python 3.11 or later; the tools use the standard library only. master's Ubuntu image and metal3's
CentOS base are pulled from our copy on `ghcr.io/manticloud/mirror/`: `podman login ghcr.io` first while those packages
are private, and a digest moved by hand is there only once CI's mirror has copied it ([docs/updates.md](docs/updates.md)).

```console
python3 tools/build.py build cinder 2026.1 localhost/manti/cinder:one
python3 tools/build.py check cinder 2026.1 localhost/manti/cinder:one
python3 tools/build.py scan localhost/manti/cinder:one
python3 tools/build.py build cinder 2026.1 localhost/manti/cinder:two --no-cache
python3 tools/compare_builds.py localhost/manti/cinder:one localhost/manti/cinder:two
python3 -m unittest discover -s tests
```

CI runs the same steps for every image on every branch (`.github/workflows/build.yaml`); a `v*` tag publishes,
attests (provenance and SBOM) and writes the release. `scan.yaml` scans what's published daily and keeps an issue open
per image while a fixable critical or high CVE is found. Renovate moves the pins by pull request.

**How the pins move, and what to do with each pull request and issue: [docs/updates.md](docs/updates.md).**

## metal3's Ironic

`metal3-ironic` is metal3-io/ironic-image's own standalone Ironic, built from its Dockerfile unchanged, for amd64 and arm64: upstream
publishes it for amd64 only. It installs CentOS Stream's packages as it builds, so it isn't held to `compare_builds.py`,
and its scan is reported, not failed on. `.github/workflows/metal3-ironic.yaml` builds each platform on its own runner, and a
`metal3-ironic-*` tag publishes both as one multi-arch image, `ghcr.io/manticloud/metal3-ironic:<branch>-<commit>`.
It isn't an openstack-helm Ironic service image: that would be `images/ironic.toml`, published as
`ghcr.io/manticloud/ironic` like the others.

```console
python3 tools/metal3.py build arm64 localhost/manti/metal3-ironic:arm64
python3 tools/metal3.py check localhost/manti/metal3-ironic:arm64
python3 tools/metal3.py scan localhost/manti/metal3-ironic:arm64
```

## kubernetes-entrypoint

`kubernetes-entrypoint` is the init container every openstack-helm pod waits in until its dependencies are up. It's built
from airship's own `images/Dockerfile.ubuntu_noble`, unchanged, at a commit, for amd64 and arm64: quay.io/airshipit
publishes it only under moving tags and drops a digest once its tag moves on. Like metal3's Ironic, its build installs
Ubuntu's current packages, so it isn't held to `compare_builds.py` and its scan is reported, not failed on. A
`kubernetes-entrypoint-*` tag publishes `ghcr.io/manticloud/kubernetes-entrypoint:<branch>-<commit>`, both platforms as one image.

```console
python3 tools/entrypoint.py build amd64 localhost/manti/kubernetes-entrypoint:amd64
python3 tools/entrypoint.py check localhost/manti/kubernetes-entrypoint:amd64
```

## libvirt

`libvirt` runs the instances on a compute server. It's openstack-helm-images' own `libvirt/Dockerfile`, unchanged, at
`upstream.toml`'s commit, for amd64. It takes the snapshot, Ceph's version and the Ubuntu release from its branch's file, and
is held to `compare_builds.py` and the scan like the service images.

- **An old QEMU fails the build.** `libvirt.toml`'s `[qemu]` names the oldest QEMU for its Ubuntu release: Ubuntu 24.04's
  before `1:8.2.2+ds-0ubuntu1.19` can lose what an instance writes as a live move starts to copy its disks, with no error
  ([2156307](https://bugs.launchpad.net/bugs/2156307)). An image that fails never gets the tag you asked for.
- **Nothing from the Cloud Archive.** It has no snapshots, so two builds could differ. Open vSwitch's tools, libxdp,
  libbrotli and python3-yaml are Ubuntu's own instead.
- **The build fails unless the snapshot has every Ubuntu package list.** Ceph's repository has no snapshots, so the check holds
  every package from it to the branch's Ceph version, and its key to `ceph_keyring`.
- **An instance keeps the QEMU it started with** until it's stopped and started, whatever image libvirt runs from.
- **It's scanned as it's built, not daily**: the daily scan reads the list of the latest `v*` release, which this isn't in.

A `libvirt-*` tag publishes `ghcr.io/manticloud/libvirt:<branch>-<ubuntu>-qemu_<version>-<snapshot>-<commit>`, the commit
being openstack-helm-images'.

```console
python3 tools/libvirt.py build localhost/manti/libvirt:one
python3 tools/libvirt.py check localhost/manti/libvirt:one
python3 tools/libvirt.py scan localhost/manti/libvirt:one
```

## Add

- **A driver**: `drivers/<image>/<name>.toml`. Its Python packages are in upper-constraints, pinned with `==`, or a
  git source at a full commit; its `check` proves it loads; `branches` limits it to some branches. A program Ubuntu doesn't
  package (Magnum's Helm) is a `[[go]]` entry: its source at a full commit, the Go image by digest, and any newer modules.
- **A branch** (2027.1): `branches/2027.1.toml` once openstack-helm-images publishes its base images, and a line in
  each `images/*.toml`.
- **An image**: `images/<image>.toml` naming upstream's Dockerfile, and its project in `renovate.json`.
  Upstream has no Dockerfile for it: `carried/<image>/Dockerfile` and `carried = true`, removed when upstream's lands.
  Its package starts private: after the first release that publishes it, an organization administrator makes it public
  once, in its package settings.
- **A constraint**: a line in the branch's `[constraints]`, with the CVEs or the reason.
