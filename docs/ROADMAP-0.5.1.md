# 0.5.1 roadmap

## Status (2026-11-21)

| Part | State |
|---|---|
| A. Look-alike disks | merged into dev; unit tests and Disk tools e2e (94, incl. the look-alike resume test) pass |
| B. Certificates from the helper | merged into dev; removes the 0.4.x release certificate (SHA-256 294bd966...260a); MokManager steps still to check on real hardware |
| C. Runner-dependent tests | on feature/0.5.1-runner-tests; passes on Linux under Xvfb (devtools/e2e-on-kvm-host.sh gui); the macOS skip paths still need a macOS run |
| D. Vulnerability remediation | merged into dev; see section D |

Found while testing C: `test_small_screens_cut_nothing[1920-1080-2.0-*]` fails on dev
with Ubuntu's python3-tk under Xvfb ("only 2 drive cards visible"); not caused by C.

## A. Look-alike disks

Two gaps left by the shared-serial fix of 0.5.0 (docs/DISK_TOOLS.md s.1 rule 3:
a serial two attached disks report names neither, and the target's size and
first and last MiB are hashed when the plan is made and compared right before
writing). Both need two disks that report the same serial and size, which is
common with identical USB enclosures. Moved here by the maintainer on
2026-11-13.

### 1. Two blank look-alike disks have the same fingerprint

If the planned target is swapped for another blank disk with the same serial
and size between the plan and the write, the pre-write check cannot tell them
apart: both hash the same.

- Find something that differs between two such disks without writing to them
  (USB port path, bridge and device descriptors, SMART or VPD identity read
  through the bridge), and add it to what the plan records.
- Where nothing differs, say so on the confirmation screen.

### 2. Resuming a stopped clone onto a look-alike disk

A stopped clone or restore is resumed from its saved progress map. The map is
found by source, target path and target serial, so if the target is swapped
for a look-alike and the same copy is started again, it resumes onto the new
disk and skips the areas the map calls finished: the result is not a copy.

- Tie the saved progress to the target itself: either a marker the copy
  writes to the target, or a check of a sample of the areas the map calls
  finished against the source before resuming.
- When the check fails, never resume: offer "Start over", as for a damaged map.
- Tests: unit (swap between stop and resume) and a QEMU run with two disks
  that share a serial.

## B. Certificates from the helper

Since 0.5.0 a component certificate is revoked, and the 0.4.x certificate is
removed, by each user running `mokutil` on an installed Linux
([SECURE_BOOT.md](SECURE_BOOT.md) s.4). Moved here by the maintainer on
2026-11-15.

- A helper menu entry that does both from the stick: list what is enrolled,
  queue the removal of the 0.4.x certificate, queue a revocation that the
  release ships. The firmware's MokManager still asks for confirmation on the
  next start.
- Until then the old certificate stays enrolled until a user removes it
  (accepted for 0.5.0: documented, not enforced).

## C. Interface tests that depend on the runner

In the 0.5.0 release dry runs two interface tests failed once each on GitHub's
macOS runners and passed on a re-run of the same commit:

- `test_x_gui_scroll_window.py::test_wheel_burst_is_coalesced_smooth_and_cheap`
  measures timing and fails on a slow runner.
- `test_x_gui_window.py::test_selftest` with `--scale`: on a runner with a
  1024x768 screen the self-test reported the default scaling, not the requested
  one. The cause is not known; nothing in the app sets the scaling back.

Find the cause of the second, then make both skip (with the reason) where the
runner cannot meet their conditions, as `test_small_screens_cut_nothing` does.

## D. Vulnerability remediation

The last full scan (made on the 0.4.x `dist/`, 2026-10-27) left no critical or
high finding without a VEX decision, but 248 medium and 42 low findings open in
shipped components and 426 medium and 131 low in build tooling.

- Portable packages: python-build-standalone 20261026 -> 20261110 (CPython
  3.15.2 unchanged; expat 2.10.0, zlib 1.4, libX11 1.8.14). Done on
  `security/0.5.1-vulns`; all four packages build and verify.
- Re-locked on 2026-11-21: every beast-net package and build-image pin was
  already the newest in release/-updates/-security except the helper kernel,
  now 7.3.0-11.12 (was 7.3.0-10.10); `sbom/vex.kernel.openvex.json` regenerated.
  Scan after: no critical; build tooling medium 426 -> 80, low 131 -> 16;
  shipped medium 248 -> 178. Helper, unit (650), beast-net e2e (18) and
  Disk tools e2e (93) pass on the new kernel.
- Four new kernel CVEs with no Ubuntu fix yet, triaged in `sbom/vex.openvex.json`:
  CVE-2026-99231 (io_uring; the helper's init now turns io_uring off) and
  CVE-2026-99284 (skb_zerocopy; its callers are not shipped) not affected;
  CVE-2026-99288 (TCP) and CVE-2026-99311 (UDF) affected. Before the release:
  take the first Ubuntu 26.10 kernel that fixes the last two, if there is one.
- CI: generate the SBOM for the CI `dist/` instead of `--no-sbom`
  (`.github/workflows/ci.yml` TODO).
