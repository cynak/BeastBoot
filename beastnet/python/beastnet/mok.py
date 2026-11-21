"""BeastBoot's certificates on this computer (docs/SECURE_BOOT.md section 4).

Lists what shim reports as enrolled (MokListRT, MokListXRT) and asks
MokManager, through mokutil, for one of two changes, each confirmed by the
user in MokManager after a reboot with a one-time password:

- **remove the old certificate**: the self-signed certificate that BeastBoot
  0.4.x and older signed with (``mokutil --delete``, MokDel). A certificate is
  offered only when it is in MokList and either its SHA-256 is on the release's
  list (build/trust/beastboot/mok.json ``remove``) or it has exactly the form
  0.4.x's build/keygen.sh gave it (self-issued, ``CA:FALSE``, a subject that is
  only ``CN=beast-boot Secure Boot ...`` or ``CN=beast-booter Secure Boot ...``). The stick's own CA certificate, a
  certificate built into shim, and one that signed a file of this stick are
  never offered.
- **add this release's revocations**: the leaf certificates the release ships
  in build/trust/beastboot/revoked/ (``mokutil --mokx --import``, MokXNew), so
  that every build signed with them is refused on this computer. A leaf that
  signed a file of this stick, or the stick's CA, is never requested: the
  stick would lock itself out.

Each request is planned against a fresh reading of the lists, refused while an
earlier request still waits for MokManager, read back from its EFI variable
and cancelled unless it holds exactly the requested certificates
(trust.MokRequests). Nothing touches the firmware's db/dbx.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field

from .errors import TRUST, BeastNetError
from .paths import Paths
from .trust import (PENDING, SHA256_GUID, X509_GUID, Cert, CertFields, MokRequests, Request,
                    check_password, der_cert_fields, parse_esl, sha1_text, shim_vendor_entries)

MOK_DIR = "/usr/share/beastnet/trust/beastboot"
ENROLL_CER = "ENROLL_THIS_KEY_IN_MOKMANAGER.cer"
SHIM_ON_ESP = ("EFI", "BOOT", "BOOTX64.EFI")
# The files on the stick that are signed with a BeastBoot leaf (docs/SECURE_BOOT.md s.1).
SIGNED_ON_ESP = (("EFI", "BOOT", "grubx64.efi"), ("beast-net", "vmlinuz"), ("beast-booter", "wimboot"))
COMPONENTS = ("grub", "kernel", "wimboot")
# 0.1.0 - 0.4.x build/keygen.sh: "CN = $BB_KEY_CN", default "beast-boot Secure Boot key (local)",
# release builds "beast-boot Secure Boot release key"; self-signed, CA:FALSE. Under the project's
# old name it was "beast-booter ...": the 0.4.0 and 0.4.1 releases shipped
# "CN=beast-booter Secure Boot release key" (SHA-256 294bd966..., in mok.json "remove").
OLD_SUBJECT_RE = re.compile(r"CN=beast-boot(?:er)? Secure Boot (?:[^,+=\\]|\\.)*")

TITLE = "BeastBoot certificates on this computer"
DELETE_OLD, REVOKE = "delete-old", "revoke"
STEP_LABEL = {DELETE_OLD: "Remove BeastBoot's old certificate (0.4.x and older)",
              REVOKE: "Add the revocations of this release"}
STEP_VAR = {DELETE_OLD: "MokDel", REVOKE: "MokXNew"}

UNAVAILABLE, AVAILABLE = "unavailable", "available"


def _err(text: str, hint: str = "") -> BeastNetError:
    return BeastNetError(TRUST, text, hint)


# -- the release's list (build/trust/beastboot/mok.json) ----------------------------

@dataclass
class Revocation:
    cert: Cert
    component: str
    why: str


@dataclass
class ReleaseList:
    dir: str
    remove: dict[str, str]  # SHA-256 of an old certificate -> what it was
    revoke: list[Revocation]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_release_list(d: str) -> ReleaseList:
    """Read mok.json and check every file against it. Any difference (missing,
    changed or extra file, a CA among the revocations) refuses."""
    hint = ("The helper on this stick is damaged or was changed. Write the stick again "
            "with the BeastBoot installer.")
    try:
        with open(os.path.join(d, "mok.json"), encoding="utf-8") as f:
            m = json.load(f)
    except (OSError, ValueError) as e:
        raise _err(f"cannot read {d}/mok.json ({e.__class__.__name__}): refused", hint) from None
    try:
        if m.get("schema") != 1:
            raise ValueError("unknown mok.json schema")
        files = m["files"]
        if not isinstance(files, dict):
            raise ValueError("files is not an object")
        found = set()
        for dirpath, _dirs, names in os.walk(d):
            for n in names:
                rel = os.path.relpath(os.path.join(dirpath, n), d).replace(os.sep, "/")
                if rel != "mok.json":
                    found.add(rel)
        if found != set(files):
            raise ValueError(f"files differ from mok.json: {', '.join(sorted(found ^ set(files)))}")
        remove = {}
        for e in m["remove"]:
            sha = str(e["sha256"]).lower()
            if not re.fullmatch(r"[0-9a-f]{64}", sha):
                raise ValueError(f"bad SHA-256 {sha!r} in remove")
            remove[sha] = str(e.get("what") or "an old BeastBoot certificate")
        revoke = []
        for e in m["revoke"]:
            rel, sha = e["file"], str(e["sha256"]).lower()
            if rel != f"revoked/{sha}.der" or files.get(rel) != sha:
                raise ValueError(f"{rel}: not named after its SHA-256, or not in files")
            p = os.path.join(d, rel)
            if os.path.islink(p):
                raise ValueError(f"{rel} is a symlink")
            with open(p, "rb") as f:
                der = f.read()
            if _sha256(der) != sha:
                raise ValueError(f"{rel} does not match its SHA-256 in mok.json")
            try:
                fl = der_cert_fields(der)
            except ValueError as ex:
                raise ValueError(f"{rel}: {ex}") from None
            if fl.ca:
                raise ValueError(f"{rel} is a CA certificate: only signing (leaf) certificates are revoked")
            if e.get("component") not in COMPONENTS:
                raise ValueError(f"{rel}: component must be one of {', '.join(COMPONENTS)}")
            if sha in remove:
                raise ValueError(f"{rel} is in both remove and revoke")
            revoke.append(Revocation(Cert(rel, p, der, fl.subject, fl.not_after), e["component"],
                                     str(e.get("why") or "")))
        if len({r.cert.sha256 for r in revoke}) != len(revoke):
            raise ValueError("duplicate revocations")
    except (KeyError, TypeError, ValueError, OSError, AttributeError) as e:
        raise _err(f"the certificate list in {d} does not match mok.json ({e}): refused", hint) from None
    return ReleaseList(d, remove, revoke)


# -- what is enrolled ---------------------------------------------------------------

@dataclass
class Entry:
    """One X.509 entry of MokListRT or MokListXRT."""
    der: bytes
    fields: CertFields | None  # None: not a certificate this code can read
    label: str = ""

    @property
    def sha256(self) -> str:
        return _sha256(self.der)

    @property
    def subject(self) -> str:
        return self.fields.subject if self.fields else "(unreadable certificate)"


def looks_old(f: CertFields | None) -> bool:
    """The form 0.4.x and older gave its certificate (OLD_SUBJECT_RE)."""
    return bool(f and f.self_issued and not f.ca and OLD_SUBJECT_RE.fullmatch(f.subject))


def _x509(blob: bytes | None, what: str) -> tuple[list[Entry], int]:
    """The X.509 entries of a runtime list, and how many hash entries it has."""
    try:
        items = parse_esl(blob or b"")
    except ValueError as e:
        raise _err(f"{what} is malformed ({e})") from None
    out, hashes = [], 0
    for t, data in items:
        if t == X509_GUID:
            try:
                fl = der_cert_fields(data)
            except ValueError:
                fl = None
            out.append(Entry(data, fl))
        elif t == SHA256_GUID:
            hashes += 1
    return out, hashes


@dataclass
class Status:
    release: ReleaseList
    state: str
    problem: str = ""
    secure_boot: bool | None = None
    enrolled: list[Entry] = field(default_factory=list)  # MokListRT (with shim's own)
    revoked: list[Entry] = field(default_factory=list)  # MokListXRT
    revoked_hashes: int = 0
    pending: list[str] = field(default_factory=list)
    drive_ca: str = ""  # SHA-256 of the stick's ENROLL_THIS_KEY_IN_MOKMANAGER.cer
    to_delete: list[Entry] = field(default_factory=list)
    to_revoke: list[Revocation] = field(default_factory=list)
    blocked: list[tuple[str, str]] = field(default_factory=list)  # (subject, why not requested)

    def can(self, step: str) -> bool:
        if self.state != AVAILABLE or self.pending:
            return False
        return bool(self.to_delete if step == DELETE_OLD else self.to_revoke)

    def event_words(self) -> list[str]:
        sb = "unknown" if self.secure_boot is None else str(int(self.secure_boot))
        return [f"state={self.state}", f"sb={sb}", f"enrolled={len(self.enrolled)}",
                f"old={len(self.to_delete)}", f"revoke={len(self.to_revoke)}/{len(self.release.revoke)}",
                f"blocked={len(self.blocked)}", f"pending={','.join(self.pending) or 'none'}"]


class MokCerts(MokRequests):
    event = "mok"
    screen = TITLE

    def __init__(self, paths: Paths, *, mok_dir: str | None = None, **kw) -> None:
        super().__init__(paths, **kw)
        self.mok_dir = mok_dir or os.path.join(paths.root, MOK_DIR.lstrip("/"))

    # -- reading ------------------------------------------------------------------
    def _drive(self) -> tuple[str, list[tuple[str, bytes]]]:
        """SHA-256 of the stick's CA certificate, and the stick's signed files."""
        try:
            with open(os.path.join(self.paths.esp, ENROLL_CER), "rb") as f:
                ca = _sha256(f.read())
        except OSError:
            ca = ""
        signed = []
        for parts in SIGNED_ON_ESP:
            p = os.path.join(self.paths.esp, *parts)
            try:
                with open(p, "rb") as f:
                    signed.append(("/".join(parts), f.read(64 << 20)))
            except FileNotFoundError:
                continue
            except OSError as e:
                raise _err(f"cannot read the stick's {'/'.join(parts)}: {e.strerror}",
                           "Nothing is requested while the stick's own files cannot be checked.") from None
        return ca, signed

    def status(self) -> Status:
        rel = load_release_list(self.mok_dir)
        problem = self._unavailable()
        if not problem:
            mok = self.vars.read_list("MokListRT")
            if mok is None:
                problem = ("shim published no MokListRT, so what is enrolled cannot be read: the "
                           "helper was probably not started through shim. Start the computer from "
                           "the stick's UEFI entry.")
        if problem:
            st = Status(rel, UNAVAILABLE, problem=problem)
            self._report(st)
            return st
        enrolled, _ = _x509(mok, "MokListRT")
        revoked, n_hashes = _x509(self.vars.read_list("MokListXRT"), "MokListXRT")
        ca, signed = self._drive()
        if not signed:
            st = Status(rel, UNAVAILABLE, problem=(
                "The stick's signed files (EFI/BOOT/grubx64.efi ...) are not on its EFI partition "
                f"({self.paths.esp}), so the helper cannot check that a change leaves the stick "
                "working. Nothing can be requested."))
            self._report(st)
            return st
        built_in = shim_vendor_entries(os.path.join(self.paths.esp, *SHIM_ON_ESP))
        st = Status(rel, AVAILABLE, secure_boot=self.vars.secure_boot(), enrolled=enrolled,
                    revoked=revoked, revoked_hashes=n_hashes, pending=self.pending(), drive_ca=ca)

        def keeps_stick(der: bytes, sha: str) -> str:
            """'' if removing or revoking it leaves the stick working, else why not."""
            if ca and sha == ca:
                return "it is this stick's own CA certificate"
            for name, data in signed:
                if der in data:
                    return f"this stick's {name} is signed with it"
            return ""

        for e in enrolled:
            sha = e.sha256
            if sha in built_in:
                e.label = "built into this stick's shim (not in MokList)"
            elif ca and sha == ca:
                e.label = "BeastBoot CA: the certificate of this stick"
            elif sha in rel.remove or looks_old(e.fields):
                why = keeps_stick(e.der, sha)
                if why:
                    e.label = "old BeastBoot certificate, kept: " + why
                    st.blocked.append((e.subject, why))
                else:
                    e.label = (rel.remove[sha] + " (on this release's list)" if sha in rel.remove else
                               "old BeastBoot certificate (0.4.x and older, or a drive you built)")
                    st.to_delete.append(e)
            elif e.fields and OLD_SUBJECT_RE.match(e.fields.subject):
                e.label = "a BeastBoot certificate of another form: left alone"
            else:
                e.label = "not BeastBoot's: left alone"
        in_mokx = {e.sha256 for e in revoked}
        ours = {r.cert.sha256: r for r in rel.revoke}
        for e in revoked:
            if e.sha256 in ours:
                e.label = f"revoked by BeastBoot ({ours[e.sha256].component})"
        for r in rel.revoke:
            if r.cert.sha256 in in_mokx:
                continue
            why = keeps_stick(r.cert.der, r.cert.sha256)
            if why:
                st.blocked.append((r.cert.subject, why))
            else:
                st.to_revoke.append(r)
        self._report(st)
        return st

    def _report(self, st: Status) -> None:
        self.reporter.emit("mok", *st.event_words())

    # -- requesting ---------------------------------------------------------------
    def plan(self, st: Status, step: str) -> Request:
        """The request for ``step``, or a refusal that explains why not now."""
        if st.state == UNAVAILABLE:
            raise _err("the Secure Boot certificate lists cannot be read here", st.problem)
        if st.pending:
            raise _err(f"a request is already waiting for MokManager ({', '.join(st.pending)})",
                       "Reboot first: MokManager opens before the menu. Confirm or cancel the "
                       f"request there, then open \"{TITLE}\" again.")
        if step == DELETE_OLD:
            if not st.to_delete:
                raise _err("no old BeastBoot certificate is enrolled on this computer: nothing to remove")
            certs = [Cert(f"MokListRT entry {e.sha256[:16]}", "", e.der, e.subject,
                          e.fields.not_after if e.fields else "") for e in st.to_delete]
            return Request(DELETE_OLD, certs, [], "MokListRT of this computer", var=STEP_VAR[DELETE_OLD])
        if step == REVOKE:
            if not st.to_revoke:
                raise _err("this release's revocations are already in MokListX, or it ships none")
            return Request(REVOKE, [r.cert for r in st.to_revoke], [],
                           "this release (build/trust/beastboot)", var=STEP_VAR[REVOKE])
        raise ValueError(f"unknown step {step!r}")

    def request(self, step: str, password: str, again: str | None = None) -> Request:
        """Check the state again, then ask mokutil for ``step`` with a one-time
        password, and verify the request it wrote. Raises BeastNetError(TRUST)."""
        problem = check_password(password, password if again is None else again)
        if problem:
            raise _err(f"the one-time password is not usable: {problem}")
        req = self.plan(self.status(), step)
        if step != DELETE_OLD or self.dry_run:
            return self._submit(req, password)
        # mokutil --delete reads the certificate from a file: write the entries shim
        # reported, exactly (the request is checked against these bytes afterwards).
        os.makedirs(self.paths.run, exist_ok=True)
        written = []
        try:
            for i, c in enumerate(req.certs):
                c.path = os.path.join(self.paths.run, f"mok-delete-{os.getpid()}-{i}.der")
                fd = os.open(c.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                written.append(c.path)
                with os.fdopen(fd, "wb") as f:
                    f.write(c.der)
            return self._submit(req, password)
        finally:
            for p in written:
                try:
                    os.unlink(p)
                except OSError:
                    pass


# -- texts for the screens ----------------------------------------------------------

def _cert_lines(i: int, subject: str, der: bytes, extra: str = "") -> list[str]:
    lines = [f"{i}. {subject}"]
    if extra:
        lines.append(f"   {extra}")
    return lines + [f"   SHA-256 {_sha256(der)}", f"   SHA-1   {sha1_text(hashlib.sha1(der).hexdigest())}"]


def state_text(st: Status) -> str:
    """A short summary for the helper's screen."""
    if st.state == UNAVAILABLE:
        return st.problem
    mine = [e for e in st.enrolled if not e.label.startswith("built into")]
    lines = [f"{len(mine)} certificate(s) enrolled in MokList, {len(st.revoked)} certificate(s) and "
             f"{st.revoked_hashes} hash(es) in MokListX."]
    if st.to_delete:
        lines.append(f"BeastBoot's old certificate is enrolled ({len(st.to_delete)}): drives of "
                     "BeastBoot 0.4.x and older still start here with Secure Boot on. You can "
                     "remove it; this stick keeps working.")
    else:
        lines.append("BeastBoot's old certificate (0.4.x and older) is not enrolled here.")
    total = len(st.release.revoke)
    if not total:
        lines.append("This release ships no revocations.")
    elif st.to_revoke:
        lines.append(f"{len(st.to_revoke)} of this release's {total} revocation(s) are not in "
                     "MokListX yet.")
    else:
        lines.append(f"This release's {total} revocation(s) are in MokListX"
                     + (" (or cannot be requested, see below)." if st.blocked else "."))
    for subject, why in st.blocked:
        lines.append(f"Not requested: {subject}: {why}.")
    if st.pending:
        lines.append("Waiting for MokManager: " + ", ".join(f"{n} ({PENDING[n]})" for n in st.pending)
                     + ". Reboot to confirm or cancel it in MokManager.")
    if st.secure_boot is False:
        lines.append("Secure Boot is off on this computer, so nothing is checked now. These lists "
                     "matter once Secure Boot is on; you can still change them.")
    return "\n".join(lines)


def list_text(st: Status) -> str:
    """Every certificate shim reports, with what it is."""
    if st.state == UNAVAILABLE:
        return st.problem
    lines = ["MokList (trusted; shim's built-in certificate is listed too):", ""]
    for i, e in enumerate(st.enrolled, 1):
        lines += _cert_lines(i, e.subject, e.der, e.label)
    lines += ["", "MokListX (refused):", ""]
    for i, e in enumerate(st.revoked, 1):
        lines += _cert_lines(i, e.subject, e.der, e.label)
    if not st.revoked:
        lines.append("no certificates")
    lines.append(f"and {st.revoked_hashes} binary hash(es).")
    return "\n".join(lines)


def request_text(req: Request, st: Status) -> str:
    """What will be requested, with the fingerprints MokManager shows."""
    if req.step == DELETE_OLD:
        head = ("These certificates will be removed from MokList. Drives signed with them "
                "(BeastBoot 0.4.x and older) then no longer start on this computer with Secure "
                "Boot on; this stick keeps working:")
        notes = {e.sha256: e.label for e in st.to_delete}
    else:
        head = ("These certificates will be added to MokListX. Every build signed with them is "
                "then refused on this computer, whatever drive it is on; this stick keeps working:")
        notes = {r.cert.sha256: f"{r.component}: {r.why}" if r.why else r.component for r in st.to_revoke}
    lines = [head, ""]
    for i, c in enumerate(req.certs, 1):
        lines += _cert_lines(i, c.subject, c.der, notes.get(c.sha256, ""))
    lines += ["", "In MokManager, \"View key\" shows each key's Subject and SHA-1 fingerprint: they "
              "must be the ones above."]
    if req.step == DELETE_OLD:
        lines.append("Only certificates in the form BeastBoot 0.4.x and older made, or on this "
                     "release's list, are offered. If you still start an old drive here (also one "
                     "you built yourself), choose Back.")
    else:
        lines.append("Entries in MokListX can only make shim refuse programs, never trust them.")
    return "\n".join(lines)


def next_text(req: Request) -> str:
    """What to do after a request."""
    return "\n".join([
        f"The request is stored ({req.var}). It takes effect only after you confirm it:",
        "",
        "1. Reboot and start from this stick again (or from any shim-based system on this computer).",
        "2. A blue \"Perform MOK management\" screen appears: press a key within 10 seconds.",
        f"3. Choose \"{req.manager_item}\", then \"View key\": the Subject and the SHA-1 fingerprint "
        "must match the ones shown before. Then choose \"Continue\" and \"Yes\".",
        "4. Type the one-time password you just chose.",
        "5. Choose \"Reboot\".",
        "",
        "If the blue screen times out or you choose \"Continue boot\", nothing changes. Open this "
        "screen again: it shows whether the request still waits.",
    ])


ABOUT = """\
This screen shows the Secure Boot certificates shim reports for this \
computer: MokList (trusted) and MokListX (refused). They belong to the \
computer, not to the stick.

Remove BeastBoot's old certificate: BeastBoot 0.4.x and older signed \
everything with one certificate, which you enrolled then. Since 0.5.0 you \
enroll the BeastBoot CA instead. While the old certificate stays enrolled, \
every 0.4.x and older build, with its known problems, still starts here \
with Secure Boot on. Removing it changes nothing for this stick.

Add the revocations of this release: when one signed part of BeastBoot (GRUB, \
the helper's kernel, the Windows loader) must not start any more, a release \
ships the certificate it was signed with. In MokListX it shuts out every \
build signed with it, on any drive; the other parts keep working.

Each change is only a request: MokManager asks you to confirm it after a \
reboot, with a one-time password you choose here. Nothing else is changed, \
and the firmware's own key databases are not touched."""
