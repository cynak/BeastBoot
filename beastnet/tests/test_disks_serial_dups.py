"""Two disks that report the same serial (many USB bridges report a fixed iSerial such as
"0123456789ABCDEF" or all zeros): the serial names neither, neither can be written while
both are attached, and a look-alike that takes the planned target's place is noticed
(docs/DISK_TOOLS.md s.1 rule 3)."""

# ruff: noqa: F811  (the env fixture of test_disks_copy.py is imported and used as an argument)
import copy as pycopy
import os

import pytest

from beastnet import errors as E
from beastnet.disks import copy as C
from beastnet.errors import BeastNetError
from test_disks_copy import env, mk  # noqa: F401  (env is a fixture)

GENERIC = "0123456789ABCDEF"


def _same_serial(env, *ids):
    for d in env.inv.disks:
        if d.id in ids:
            d.serial, d.wwn = GENERIC, ""   # USB bridges: no WWN either


@pytest.mark.parametrize("target", [GENERIC, "sdb"])
def test_a_target_with_a_shared_serial_is_refused(env, target):
    _same_serial(env, "sdb", "sde")
    with pytest.raises(BeastNetError) as ei:
        mk(env, target=target, confirm=GENERIC)
    assert ei.value.code == E.DISK_REFUSED and "two disks report the serial" in ei.value.text


def test_a_shared_serial_names_no_disk(env):
    _same_serial(env, "sda", "sde")
    assert env.inv.serial_shared(GENERIC) and not env.inv.serial_shared("TGT123456")
    assert env.inv.disk(GENERIC) is None
    assert env.inv.disk("sda").id == "sda" and env.inv.disk("sde").id == "sde"


def test_a_source_named_by_a_shared_serial_is_refused(env):
    _same_serial(env, "sda", "sde")
    with pytest.raises(BeastNetError) as ei:
        C.plan(env.ctx, env.inv, "clone", GENERIC, "TGT123456", hooks=env.hooks,
               mapfile_dir=str(env.tmp / "data" / "maps"))
    assert ei.value.code == E.DISK_REFUSED and "two disks report the serial" in ei.value.text
    # by device name it can still be read
    assert C.plan(env.ctx, env.inv, "clone", "sda", "TGT123456", hooks=env.hooks,
                  mapfile_dir=str(env.tmp / "data" / "maps")).target_disk_id == "sdb"


def test_a_look_alike_plugged_in_after_the_plan_stops_the_write(env):
    """A second disk with the target's serial appears between plan and write."""
    p = mk(env, confirm="123456")
    other = pycopy.deepcopy(env.inv)
    next(d for d in other.disks if d.id == "sde").serial = "TGT123456"
    env.rescan_inv = other
    with pytest.raises(BeastNetError) as ei:
        C._reidentify(env.ctx, p, env.hooks)
    assert ei.value.code == E.DISK_REFUSED and "nothing was written" in ei.value.text


def test_another_disk_with_the_same_serial_and_size_is_noticed(env):
    """The planned target is unplugged and another bridge with the same serial and an
    equal-size disk takes its kernel name before the copy starts."""
    _same_serial(env, "sdb")
    p = mk(env, target=GENERIC, confirm=GENERIC[-6:])
    assert p.target_fingerprint
    assert C._reidentify(env.ctx, p, env.hooks).id == "sdb"      # unchanged: accepted
    with open(env.files["sdb"], "r+b") as f:                     # the other disk's first sector
        f.write(b"another disk")
    with pytest.raises(BeastNetError) as ei:
        C._reidentify(env.ctx, p, env.hooks)
    assert ei.value.code == E.DISK_CHANGED and "nothing was written" in ei.value.text


def test_fingerprint_reads_both_ends_and_the_size(tmp_path):
    a = tmp_path / "a"
    a.write_bytes(b"\0" * (3 << 20))
    base = C._fingerprint(str(a))
    with open(a, "r+b") as f:
        f.seek((3 << 20) - 1)
        f.write(b"x")
    tail = C._fingerprint(str(a))
    a.write_bytes(b"\0" * (4 << 20))
    assert len({base, tail, C._fingerprint(str(a))}) == 3
    assert C._fingerprint(str(tmp_path / "missing")) == ""


# ---- 0.5.1: blank look-alikes (same serial, size and contents) -------------------------

def _lookalike(env, monkeypatch, ids):
    """sdb and its look-alike report GENERIC, no WWN, and are both blank; ``ids`` maps a
    disk path to what Hooks.identify reads for it (a dict changed in place = a swap)."""
    _same_serial(env, "sdb")
    next(d for d in env.inv.disks if d.id == "sdb").transport = C.Transport.USB
    with open(env.files["sdb"], "wb") as f:
        f.write(b"\0" * C.FINGERPRINT_SPAN * 4)
    env.hooks.identify = lambda ctx, d: dict(ids)
    return mk(env, target=GENERIC, confirm=GENERIC[-6:])


def _refused_before_writing(env, p, monkeypatch):
    before = open(env.files["sdb"], "rb").read()
    with pytest.raises(BeastNetError) as ei:
        C.run(env.ctx, p, hooks=env.hooks)
    assert ei.value.code == E.DISK_CHANGED and "nothing was written" in ei.value.text
    assert open(env.files["sdb"], "rb").read() == before
    assert not [c for c in env.calls if c[0] == "writable"]
    assert not env.log.exists()                                   # ddrescue never ran
    return ei.value


@pytest.mark.parametrize("key,new,how", [
    ("drive.serial", "WD-OTHER2", "another drive"),               # the drive behind the bridge
    ("attach.usb", "port=2-1 bus=2 dev=9", "unplugged or reconnected"),  # re-plugged, same port
    ("attach.diskseq", "12", "unplugged or reconnected"),
])
def test_a_blank_look_alike_swapped_between_plan_and_write_is_noticed(env, monkeypatch, key, new, how):
    ids = {"drive.serial": "WD-ABC1", "attach.usb": "port=2-1 bus=2 dev=5", "attach.diskseq": "7"}
    p = _lookalike(env, monkeypatch, ids)
    assert p.target_ids == ids and p.target_distinct and C.LOOKALIKE_NOTE not in p.notes
    assert C._reidentify(env.ctx, p, env.hooks).id == "sdb"      # nothing changed: accepted
    ids[key] = new                                                # same serial, size, contents
    assert C._fingerprint(env.files["sdb"]) == p.target_fingerprint
    e = _refused_before_writing(env, p, monkeypatch)
    assert how in e.text and key in e.text


def test_an_identity_that_can_no_longer_be_read_stops_the_write(env, monkeypatch):
    ids = {"drive.serial": "WD-ABC1"}
    p = _lookalike(env, monkeypatch, ids)
    ids.clear()
    _refused_before_writing(env, p, monkeypatch)


def test_nothing_that_tells_the_target_apart_is_said_on_the_plan(env, monkeypatch):
    p = _lookalike(env, monkeypatch, {"attach.usb": "port=2-1 bus=2 dev=5", "drive.vpd80": "ab"})
    assert not p.target_distinct and C.LOOKALIKE_NOTE in p.notes
    # a SATA disk with its own WWN is told apart by it
    assert mk(env, target="TGT923456", confirm="923456").target_distinct


def test_the_confirmation_screen_says_so(env, monkeypatch):
    from beastnet import diskflow
    seen = []
    screens = diskflow.DiskScreens.__new__(diskflow.DiskScreens)
    screens.ui = type("UI", (), {"form": lambda self, t, text, *a, **k: seen.append(text) or None})()
    disk = next(d for d in env.inv.disks if d.id == "sdb")
    assert screens.confirm(C.CopyKind.CLONE, "sda", disk, lookalike=True) is None
    assert screens.confirm(C.CopyKind.CLONE, "sda", disk) is None
    assert C.LOOKALIKE_NOTE in seen[0] and C.LOOKALIKE_NOTE not in seen[1]


# ---- swap between stop and resume --------------------------------------------------------

def _stopped_copy(env, monkeypatch):
    monkeypatch.setenv("STUB_DELAY", "0.05")
    p = mk(env, confirm="123456")
    work = C._work_map(env.ctx, p)
    # stop once ddrescue has finished part of the disk, not after a number of polls: on a slow
    # runner the stub may not have copied anything yet after 40 polls (0.4 s)
    r = C.run(env.ctx, p, should_stop=lambda: C.mapfile_state(work, p.size)[0] > 0, hooks=env.hooks)
    assert r.resumable and 0 < r.bytes < p.size
    monkeypatch.setenv("STUB_DELAY", "0")
    return p


@pytest.mark.parametrize("other", [b"\0", b"used"])   # a blank look-alike, or one with data
def test_a_look_alike_swapped_in_after_a_stop_is_never_resumed(env, monkeypatch, other):
    _stopped_copy(env, monkeypatch)
    with open(env.files["sdb"], "wb") as f:                       # the other disk, same serial and size
        f.write((other * C.FINGERPRINT_SPAN)[:C.FINGERPRINT_SPAN] * 4)
    before = open(env.files["sdb"], "rb").read()
    env.calls.clear()
    p = mk(env, confirm="123456")                                 # the same copy, started again
    with pytest.raises(C.ResumeMismatch) as ei:
        C.run(env.ctx, p, hooks=env.hooks)
    assert isinstance(ei.value, C.MapfileUntrusted)               # the screens offer "Start over"
    assert "does not match the target" in ei.value.text and "Start the copy over" in ei.value.hint
    assert open(env.files["sdb"], "rb").read() == before
    assert not [c for c in env.calls if c[0] == "writable"]
    p.restart = True                                              # "Start over"
    r = C.run(env.ctx, p, hooks=env.hooks)
    assert r.ok and open(env.files["sdb"], "rb").read() == open(env.files["sda"], "rb").read()
    assert os.path.exists(p.mapfile + ".untrusted")
    assert any("could not be used for this disk" in x for x in r.notes)


def test_the_same_disk_resumes(env, monkeypatch):
    _stopped_copy(env, monkeypatch)
    r = C.run(env.ctx, mk(env, confirm="123456"), hooks=env.hooks)
    assert r.ok and open(env.files["sdb"], "rb").read() == open(env.files["sda"], "rb").read()
    assert not any("started over" in x for x in r.notes)


def test_finished_areas_of_only_zeros_prove_nothing(tmp_path):
    src, dst = tmp_path / "s", tmp_path / "d"
    src.write_bytes(b"\0" * (1 << 20))
    dst.write_bytes(b"\0" * (1 << 20))
    p = C.DiskCopyPlan(kind=C.CopyKind.CLONE, source=str(src), target=str(dst), size=1 << 20, mapfile="m")
    text = "0x0 +\n0x0 0x80000 +\n0x80000 0x80000 ?\n"
    fd = os.open(dst, os.O_RDONLY)
    try:
        assert "only zeros" in C._resume_mismatch(p, text, fd)
        src.write_bytes(b"\0" * 0x70000 + b"x" * 0x90000)
        dst.write_bytes(src.read_bytes()[:0x80000] + b"\0" * 0x80000)   # unfinished part differs: fine
        assert C._resume_mismatch(p, text, fd) == ""
        assert C._resume_mismatch(p, "0x0 +\n0x0 0x100000 ?\n", fd) == ""   # nothing finished yet
    finally:
        os.close(fd)


def test_resume_samples_lie_in_finished_blocks(tmp_path):
    blocks = [(0, 0x10000, "+"), (0x10000, 0x10000, "-"), (0x20000, 0x1000, "+"), (0x21000, 0xDF000, "+")]
    s = C._resume_samples(blocks)
    assert s[0] == (0, C.RESUME_SAMPLE) and len(s) <= C.RESUME_SAMPLES + 1
    assert all(not (0x10000 <= o < 0x20000) for o, _n in s)        # never a bad area
    assert s[-1][0] + s[-1][1] == 0x100000                          # the last finished bytes
    assert all(n > 0 and (o + n <= 0x10000 or o >= 0x20000) for o, n in s)   # none crosses into it
