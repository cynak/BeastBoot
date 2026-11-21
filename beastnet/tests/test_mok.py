"""'BeastBoot certificates on this computer' (beastnet.mok, docs/SECURE_BOOT.md s.4).

The fake UEFI machine of test_trust (an efivarfs folder, a stub mokutil) plus a
fake ESP. The certificates are throwaway ones made with openssl in the shapes
build/keygen.sh makes: 0.4.x (self-signed, CA:FALSE), the 0.5.0 CA, its leaves."""

import json
import os
import shutil
import subprocess

import pytest

from beastnet import mok, trust
from beastnet.errors import BeastNetError
from beastnet.flow import Interactive
from test_trust import DEBIAN_CA, PW, Machine, context, entries
from test_ui import ScriptedUI, pick

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_LIST = os.path.join(os.path.dirname(os.path.dirname(HERE)), "build", "trust", "beastboot")


# -- certificates ------------------------------------------------------------------

def _ossl(cwd, *args):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def _self_signed(d, name, subj, ext):
    _ossl(d, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
          "-keyout", f"{name}.key", "-out", f"{name}.pem", "-days", "30", "-subj", subj,
          *[a for e in ext for a in ("-addext", e)])
    _ossl(d, "x509", "-in", f"{name}.pem", "-outform", "DER", "-out", f"{name}.der")
    return (d / f"{name}.der").read_bytes()


def _leaf(d, name, subj):
    _ossl(d, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
          "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", subj)
    (d / f"{name}.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                   "extendedKeyUsage=codeSigning\n")
    _ossl(d, "x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "30",
          "-extfile", f"{name}.ext", "-outform", "DER", "-out", f"{name}.der")
    return (d / f"{name}.der").read_bytes()


class Certs:
    def __init__(self, d):
        leaf_ext = ["basicConstraints=critical,CA:FALSE", "keyUsage=critical,digitalSignature",
                    "extendedKeyUsage=codeSigning"]
        self.old = _self_signed(d, "old", "/CN=beast-boot Secure Boot release key", leaf_ext)
        self.old_local = _self_signed(d, "oldl", "/CN=beast-boot Secure Boot key (local)", leaf_ext)
        self.old_er = _self_signed(d, "olde", "/CN=beast-booter Secure Boot release key", leaf_ext)
        self.old_er_local = _self_signed(d, "oldel", "/CN=beast-booter Secure Boot key (local)", leaf_ext)
        self.other_form = _self_signed(d, "of", "/OU=x/CN=beast-boot Secure Boot key", leaf_ext)
        self.ca = _self_signed(d, "ca", "/CN=beast-boot Secure Boot CA (local)",
                               ["basicConstraints=critical,CA:TRUE,pathlen:0",
                                "keyUsage=critical,keyCertSign"])
        self.grub = _leaf(d, "grub", "/OU=grub/CN=beast-boot grub signer")
        self.wimboot = _leaf(d, "wim", "/OU=wimboot/CN=beast-boot wimboot signer")
        self.foreign = _self_signed(d, "foreign", "/CN=Someone Else Secure Boot", leaf_ext)


@pytest.fixture(scope="session")
def c(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("openssl is needed to make throwaway certificates")
    return Certs(tmp_path_factory.mktemp("mokcerts"))


def sha(der):
    return trust.Cert("", "", der, "").sha256


class MokMachine(Machine):
    def __init__(self, tmp_path, monkeypatch, certs):
        super().__init__(tmp_path, monkeypatch)
        self.c = certs
        self.mok_dir = self.root / mok.MOK_DIR.lstrip("/")
        self.release()
        esp = self.root / "mnt/esp"
        (esp / "EFI/BOOT").mkdir(parents=True)
        (esp / mok.ENROLL_CER).write_bytes(certs.ca)
        # the stick's GRUB, signed with the grub leaf (the signature embeds it)
        (esp / "EFI/BOOT/grubx64.efi").write_bytes(b"MZ" + b"\0" * 100 + certs.grub + b"\0" * 10)

    def release(self, remove=(), revoke=()):
        if self.mok_dir.exists():
            shutil.rmtree(self.mok_dir)
        (self.mok_dir / "revoked").mkdir(parents=True)
        files, rv = {}, []
        for comp, der in revoke:
            rel = f"revoked/{sha(der)}.der"
            (self.mok_dir / rel).write_bytes(der)
            files[rel] = sha(der)
            rv.append({"file": rel, "sha256": sha(der), "component": comp, "why": "test"})
        m = {"schema": 1, "remove": [{"sha256": sha(d), "what": "release certificate of 0.4.x"} for d in remove],
             "revoke": rv, "files": files}
        (self.mok_dir / "mok.json").write_text(json.dumps(m))

    def mok_lists(self, mok_certs=(), mokx_certs=()):
        blob = trust.make_esl(trust.X509_GUID, DEBIAN_CA)
        for d in mok_certs:
            blob += trust.make_esl(trust.X509_GUID, d)
        self.put("MokListRT", blob, attrs=6)
        x = trust.make_esl(trust.SHA256_GUID, b"\x11" * 32)
        for d in mokx_certs:
            x += trust.make_esl(trust.X509_GUID, d)
        self.put("MokListXRT", x, attrs=6)

    def mok_tool(self, **kw):
        from beastnet.system import Runner
        kw.setdefault("runner", Runner())
        return mok.MokCerts(self.paths, reporter=self.rep, **kw)


@pytest.fixture
def mm(tmp_path, monkeypatch, c):
    return MokMachine(tmp_path, monkeypatch, c)


# -- formats -------------------------------------------------------------------------

def test_cert_fields(c):
    old = trust.der_cert_fields(c.old)
    assert (old.subject, old.self_issued, old.ca) == ("CN=beast-boot Secure Boot release key", True, False)
    ca = trust.der_cert_fields(c.ca)
    assert ca.ca and ca.self_issued
    leaf = trust.der_cert_fields(c.wimboot)
    assert not leaf.ca and not leaf.self_issued and leaf.issuer == ca.subject
    assert mok.looks_old(old) and mok.looks_old(trust.der_cert_fields(c.old_local))
    assert not mok.looks_old(ca) and not mok.looks_old(leaf)
    # 0.4.0 and 0.4.1 were released under the old name beast-booter
    assert mok.looks_old(trust.der_cert_fields(c.old_er)) and mok.looks_old(trust.der_cert_fields(c.old_er_local))
    assert not mok.looks_old(trust.der_cert_fields(c.other_form))
    assert not mok.looks_old(trust.der_cert_fields(c.foreign))


def test_repo_release_list_loads():
    rel = mok.load_release_list(REPO_LIST)
    assert isinstance(rel.remove, dict) and isinstance(rel.revoke, list)


@pytest.mark.parametrize("tamper", ["changed", "extra", "ca", "name", "component"])
def test_tampered_release_list_refused(mm, c, tamper):
    mm.release(revoke=[("wimboot", c.wimboot)])
    d = mm.mok_dir
    j = json.loads((d / "mok.json").read_text())
    rel = j["revoke"][0]["file"]
    if tamper == "changed":
        (d / rel).write_bytes(c.grub)
    elif tamper == "extra":
        (d / "revoked/evil.der").write_bytes(c.old)
    elif tamper == "ca":  # a CA among the revocations would shut out everything
        mm.release(revoke=[("wimboot", c.ca)])
    elif tamper == "name":
        j["revoke"][0]["sha256"] = sha(c.grub)
        (d / "mok.json").write_text(json.dumps(j))
    else:
        j["revoke"][0]["component"] = "everything"
        (d / "mok.json").write_text(json.dumps(j))
    mm.mok_lists()
    with pytest.raises(BeastNetError) as e:
        mm.mok_tool().status()
    assert e.value.code == "trust" and "refused" in e.value.text
    assert mm.calls() == []


# -- listing -------------------------------------------------------------------------

def test_list_labels_every_entry(mm, c):
    mm.mok_lists(mok_certs=[c.ca, c.old, c.other_form, c.foreign], mokx_certs=[c.wimboot])
    mm.release(revoke=[("wimboot", c.wimboot)])
    st = mm.mok_tool().status()
    labels = {e.sha256: e.label for e in st.enrolled}
    assert labels[sha(c.ca)].startswith("BeastBoot CA")
    assert labels[sha(c.old)].startswith("old BeastBoot certificate")
    assert labels[sha(c.other_form)].endswith("left alone")
    assert labels[sha(c.foreign)] == "not BeastBoot's: left alone"
    assert [e.sha256 for e in st.to_delete] == [sha(c.old)]
    assert st.to_revoke == [] and st.revoked[0].label == "revoked by BeastBoot (wimboot)"
    text = mok.list_text(st)
    assert "CN=beast-boot Secure Boot release key" in text and sha(c.old) in text
    assert "CN=Someone Else Secure Boot" in text and "1 binary hash" in text
    assert "BeastBoot's old certificate is enrolled (1)" in mok.state_text(st)
    assert any(ln.startswith("BEASTNET: mok state=available sb=1 enrolled=5 old=1 revoke=0/1")
               for ln in mm.rep.lines)


def test_listed_sha_offered_even_without_the_old_form(mm, c):
    mm.release(remove=[c.foreign])
    mm.mok_lists(mok_certs=[c.ca, c.foreign])
    st = mm.mok_tool().status()
    assert [e.sha256 for e in st.to_delete] == [sha(c.foreign)]
    assert "on this release's list" in st.to_delete[0].label


# -- queue a removal -----------------------------------------------------------------

def test_queue_delete_of_old_certificate(mm, c):
    mm.mok_lists(mok_certs=[c.ca, c.old, c.old_local])
    tool = mm.mok_tool()
    req = tool.request(mok.DELETE_OLD, PW)
    assert req.var == "MokDel" and req.manager_item == "Delete MOK"
    assert entries(mm.var("MokDel")) == sorted([(trust.X509_GUID, c.old), (trust.X509_GUID, c.old_local)])
    assert mm.var("MokDelAuth")
    (call,) = [a for a in mm.calls() if a != ["--generate-hash"]]
    assert "--delete" in call and "--mokx" not in call
    assert not [f for f in os.listdir(mm.paths.run) if f.startswith(("mok-delete", "mok-password"))]
    assert mm.var("MokNew") is None and mm.var("MokXNew") is None
    # now pending: nothing more is offered or requested
    st = tool.status()
    assert st.pending == ["MokDel"] and not st.can(mok.DELETE_OLD)
    with pytest.raises(BeastNetError) as e:
        tool.request(mok.DELETE_OLD, PW)
    assert "already waiting" in e.value.text


def test_never_deletes_the_sticks_own_certificates(mm, c):
    # an old-form certificate that signed this stick's GRUB is kept (and the CA)
    (mm.root / "mnt/esp/EFI/BOOT/grubx64.efi").write_bytes(b"MZ" + c.old)
    mm.release(remove=[c.ca])
    mm.mok_lists(mok_certs=[c.ca, c.old])
    st = mm.mok_tool().status()
    assert st.to_delete == []
    assert any("signed with it" in why for _s, why in st.blocked)
    with pytest.raises(BeastNetError):
        mm.mok_tool().request(mok.DELETE_OLD, PW)
    assert mm.calls() == [] and mm.var("MokDel") is None


def test_not_enrolled(mm, c):
    mm.mok_lists(mok_certs=[c.ca])
    st = mm.mok_tool().status()
    assert not st.can(mok.DELETE_OLD) and not st.can(mok.REVOKE)
    assert "is not enrolled here" in mok.state_text(st)
    assert "ships no revocations" in mok.state_text(st)
    with pytest.raises(BeastNetError) as e:
        mm.mok_tool().request(mok.DELETE_OLD, PW)
    assert "nothing to remove" in e.value.text
    assert mm.calls() == []


def test_unexpected_request_content_is_cancelled(mm, c, monkeypatch):
    mm.mok_lists(mok_certs=[c.ca, c.old])
    monkeypatch.setenv("STUB_MOKUTIL_EXTRA", "1")
    with pytest.raises(BeastNetError) as e:
        mm.mok_tool().request(mok.DELETE_OLD, PW)
    assert "request cancelled" in e.value.text
    assert mm.var("MokDel") is None and mm.var("MokDelAuth") is None


# -- queue a revocation ----------------------------------------------------------------

def test_queue_revocation(mm, c):
    mm.release(revoke=[("wimboot", c.wimboot)])
    mm.mok_lists(mok_certs=[c.ca])
    st = mm.mok_tool().status()
    assert st.can(mok.REVOKE) and not st.can(mok.DELETE_OLD)
    req = mm.mok_tool().request(mok.REVOKE, PW)
    assert req.var == "MokXNew" and req.manager_item == "Enroll MOKX"
    assert entries(mm.var("MokXNew")) == [(trust.X509_GUID, c.wimboot)]
    (call,) = [a for a in mm.calls() if a != ["--generate-hash"]]
    assert call[:1] == ["--mokx"] and "--import" in call
    # once shim reports it in MokListX it is done
    os.unlink(mm.efivars / f"MokXNew-{trust.SHIM_GUID}")
    os.unlink(mm.efivars / f"MokXAuth-{trust.SHIM_GUID}")
    mm.mok_lists(mok_certs=[c.ca], mokx_certs=[c.wimboot])
    assert not mm.mok_tool().status().can(mok.REVOKE)


def test_revocation_that_would_lock_out_the_stick_is_refused(mm, c):
    mm.release(revoke=[("grub", c.grub), ("wimboot", c.wimboot)])
    mm.mok_lists(mok_certs=[c.ca])
    st = mm.mok_tool().status()
    assert [r.cert.sha256 for r in st.to_revoke] == [sha(c.wimboot)]
    assert st.blocked == [(trust.der_cert_fields(c.grub).subject,
                           "this stick's EFI/BOOT/grubx64.efi is signed with it")]
    mm.mok_tool().request(mok.REVOKE, PW)
    assert entries(mm.var("MokXNew")) == [(trust.X509_GUID, c.wimboot)]


# -- Secure Boot off, unavailable ------------------------------------------------------

def test_secure_boot_off_still_works_and_says_so(mm, c):
    mm.secure_boot(False)
    mm.mok_lists(mok_certs=[c.ca, c.old])
    st = mm.mok_tool().status()
    assert st.secure_boot is False and "Secure Boot is off" in mok.state_text(st)
    mm.mok_tool().request(mok.DELETE_OLD, PW)
    assert entries(mm.var("MokDel")) == [(trust.X509_GUID, c.old)]


@pytest.mark.parametrize("why", ["bios", "no-shim", "no-esp"])
def test_unavailable_requests_nothing(mm, c, why):
    mm.mok_lists(mok_certs=[c.ca, c.old])
    if why == "bios":
        shutil.rmtree(mm.sys / "firmware")
    elif why == "no-shim":
        os.unlink(mm.efivars / f"MokListRT-{trust.SHIM_GUID}")
    else:
        shutil.rmtree(mm.root / "mnt/esp/EFI")
    st = mm.mok_tool().status()
    assert st.state == mok.UNAVAILABLE and not st.can(mok.DELETE_OLD)
    assert {"bios": "BIOS", "no-shim": "MokListRT", "no-esp": "signed files"}[why] in st.problem
    with pytest.raises(BeastNetError):
        mm.mok_tool().request(mok.DELETE_OLD, PW)
    assert mm.calls() == []


# -- the screens -------------------------------------------------------------------------

def test_flow_from_more_menu_queues_delete(mm, c):
    ctx, notes = context(mm)
    mm.mok_lists(mok_certs=[c.ca, c.old])
    ui = ScriptedUI([
        pick(mok.TITLE),  # More
        pick("Show every enrolled certificate"),
        pick("Back"),  # the list
        pick("Remove BeastBoot's old certificate"),
        pick("Continue"),  # fingerprints
        {"pw": PW, "again": PW},
        pick("Back"),  # requested
        pick("Back"),  # status again, pending
    ])
    Interactive(ctx, ui).more_menu()
    menus = [s for s in ui.shown if s[0] == "menu"]
    status = menus[1]
    assert status[1] == mok.TITLE and "old certificate is enrolled" in status[2]["text"]
    assert sha(c.old) in "".join(s[2]["text"] for s in menus if "text" in s[2])
    assert any(s[1] == "Requested: reboot to confirm" and "Delete MOK" in s[2]["text"] for s in menus)
    labels = [i.label for i in menus[-1][2]["items"]]
    assert "Reboot now to confirm it in MokManager" in labels
    assert not any(lb.startswith("Remove") for lb in labels)
    assert entries(mm.var("MokDel")) == [(trust.X509_GUID, c.old)]
    assert ui.subtitle == "beast-net: download an ISO from a link", "mode restored"


@pytest.mark.parametrize("where", ["fingerprints", "password"])
def test_flow_user_cancels(mm, c, where):
    ctx, _ = context(mm)
    mm.release(revoke=[("wimboot", c.wimboot)])
    mm.mok_lists(mok_certs=[c.ca, c.old])
    answers = [pick("Add the revocations"), pick("Back") if where == "fingerprints" else pick("Continue")]
    if where == "password":
        answers.append(None)  # the password form cancelled
    answers.append(pick("Back"))  # status again
    ui = ScriptedUI(answers)
    Interactive(ctx, ui).mok_certs()
    assert mm.calls() == []
    assert all(mm.var(n) is None for n in trust.PENDING)
    assert all(mm.var(n) is None for n in ("MokAuth", "MokXAuth", "MokDelAuth"))
