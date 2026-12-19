#!/usr/bin/env python3
"""macOS exec confinement (sandbox-exec / Seatbelt) for the python broker.

Profile generation, path quoting and the per-platform dispatch are pure code and run everywhere;
the one test that actually execs under sandbox-exec is darwin-only (on the Mac: `pytest -m darwin`).

Run:  python3 -m pytest -q test/test_seatbelt.py
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("CAPDEL_HOME", tempfile.mkdtemp(prefix="capdel-seatbelt-"))  # never ~/.capdel
import capdel  # noqa: E402  (env must be set first)

SANDBOX_EXEC = "/usr/bin/sandbox-exec"
GOLDEN_ROOT = "/capdel-seatbelt-root"  # no symlinked components: realpath is the identity everywhere
GOLDEN = """(version 1)
(deny default)
(allow process-exec)
(allow process-fork)
(allow process-info* (target same-sandbox))
(allow signal (target same-sandbox))
(allow system-mac-syscall (mac-policy-name "vnguard"))
(allow system-mac-syscall (require-all (mac-policy-name "Sandbox") (mac-syscall-number 67)))
(allow system-fsctl (fsctl-command FSIOC_CAS_BSDFLAGS))
(allow system-socket (require-all (socket-domain AF_SYSTEM) (socket-protocol 2)))
(allow ipc-posix-shm)
(allow ipc-posix-sem)
(allow iokit-open (iokit-registry-entry-class "RootDomainUserClient"))
(allow mach-lookup (global-name "com.apple.system.opendirectoryd.libinfo") (global-name "com.apple.system.opendirectoryd.membership") (global-name "com.apple.bsd.dirhelper") (global-name "com.apple.SecurityServer") (global-name "com.apple.trustd.agent") (global-name "com.apple.ocspd") (global-name "com.apple.networkd") (global-name "com.apple.SystemConfiguration.DNSConfiguration") (global-name "com.apple.SystemConfiguration.configd"))
(allow sysctl-read (sysctl-name-prefix "hw.") (sysctl-name-prefix "machdep.") (sysctl-name-prefix "vm.") (sysctl-name-prefix "kern.proc.pgrp.") (sysctl-name-prefix "kern.proc.pid.") (sysctl-name-prefix "net.routetable.") (sysctl-name "kern.argmax") (sysctl-name "kern.bootargs") (sysctl-name "kern.hostname") (sysctl-name "kern.maxfiles") (sysctl-name "kern.maxfilesperproc") (sysctl-name "kern.maxproc") (sysctl-name "kern.ngroups") (sysctl-name "kern.osproductversion") (sysctl-name "kern.osrelease") (sysctl-name "kern.ostype") (sysctl-name "kern.osvariant_status") (sysctl-name "kern.osversion") (sysctl-name "kern.secure_kernel") (sysctl-name "kern.sysv.semmns") (sysctl-name "kern.tcsm_available") (sysctl-name "kern.tcsm_enable") (sysctl-name "kern.usrstack64") (sysctl-name "kern.version") (sysctl-name "kern.willshutdown") (sysctl-name "security.mac.lockdown_mode_state") (sysctl-name "sysctl.proc_cputype"))
(allow sysctl-write (sysctl-name "kern.tcsm_enable") (sysctl-name "kern.grade_cputype"))
(allow network*)
(allow file-read* file-write* file-map-executable file-test-existence (subpath "/capdel-seatbelt-root"))
(allow file-read* file-map-executable file-test-existence (subpath "/usr"))
(allow file-read* file-map-executable file-test-existence (subpath "/bin"))
(allow file-read* file-map-executable file-test-existence (subpath "/sbin"))
(allow file-read* file-map-executable file-test-existence (subpath "/System/Library"))
(allow file-read* file-map-executable file-test-existence (subpath "/System/Cryptexes/App"))
(allow file-read* file-map-executable file-test-existence (subpath "/System/Cryptexes/OS"))
(allow file-read* file-map-executable file-test-existence (subpath "/System/Volumes/Preboot/Cryptexes/App/System"))
(allow file-read* file-map-executable file-test-existence (subpath "/System/Volumes/Preboot/Cryptexes/OS"))
(allow file-read* file-map-executable file-test-existence (subpath "/Library/Apple"))
(allow file-read* file-map-executable file-test-existence (subpath "/Library/Developer"))
(allow file-read* file-map-executable file-test-existence (subpath "/Library/Frameworks"))
(allow file-read* file-map-executable file-test-existence (subpath "/Library/Java"))
(allow file-read* file-map-executable file-test-existence (subpath "/Library/Python"))
(allow file-read* file-map-executable file-test-existence (subpath "/Library/Preferences"))
(allow file-read* file-map-executable file-test-existence (subpath "/opt/homebrew/bin"))
(allow file-read* file-map-executable file-test-existence (subpath "/opt/homebrew/sbin"))
(allow file-read* file-map-executable file-test-existence (subpath "/opt/homebrew/lib"))
(allow file-read* file-map-executable file-test-existence (subpath "/opt/homebrew/opt"))
(allow file-read* file-map-executable file-test-existence (subpath "/opt/homebrew/Cellar"))
(allow file-read* file-map-executable file-test-existence (subpath "/opt/homebrew/Frameworks"))
(allow file-read* file-map-executable file-test-existence (subpath "/opt/homebrew/share"))
(allow file-read* file-map-executable file-test-existence (subpath "/opt/homebrew/include"))
(allow file-read* file-map-executable file-test-existence (subpath "/opt/homebrew/etc"))
(allow file-read* file-map-executable file-test-existence (subpath "/private/etc"))
(allow file-read* file-map-executable file-test-existence (subpath "/private/var/db/timezone"))
(allow file-map-executable (subpath "/private/var/db/oah"))
(allow file-read* file-test-existence (literal "/"))
(allow file-read-metadata file-test-existence (literal "/etc") (literal "/tmp") (literal "/var") (literal "/System") (literal "/System/Volumes") (literal "/System/Volumes/Data"))
(allow file-read* file-test-existence file-write-data file-ioctl (literal "/dev/null") (literal "/dev/zero"))
(allow file-read* file-test-existence file-ioctl (literal "/dev/random") (literal "/dev/urandom"))
(allow file-read* file-test-existence file-write-data (subpath "/dev/fd"))
"""


class Str(str):
    """An SBPL string literal (as opposed to a bare symbol)."""


def parse_sbpl(text):
    """Tiny s-expression reader for the subset seatbelt_profile emits. Accepts exactly the two
    escapes the generator produces (\\\\ and \\") so anything else in a string fails the test."""
    tokens, i = [], 0
    while i < len(text):
        ch = text[i]
        if ch.isspace():
            i += 1
        elif ch in "()":
            tokens.append(ch); i += 1
        elif ch == '"':
            i += 1
            buf = []
            while text[i] != '"':
                if text[i] == "\\":
                    assert text[i + 1] in '\\"', f"generator emitted an escape SBPL may not know: {text[i:i + 2]!r}"
                    buf.append(text[i + 1]); i += 2
                else:
                    buf.append(text[i]); i += 1
            i += 1
            tokens.append(Str("".join(buf)))
        else:
            j = i
            while j < len(text) and not text[j].isspace() and text[j] not in "()":
                j += 1
            tokens.append(text[i:j]); i = j

    def form(k):
        out = []
        while tokens[k] != ")":
            if tokens[k] == "(":
                sub, k = form(k + 1)
                out.append(sub)
            else:
                out.append(tokens[k]); k += 1
        return out, k + 1

    forms, k = [], 0
    while k < len(tokens):
        f, k = form(k + 1) if tokens[k] == "(" else (([tokens[k]]), k + 1)
        forms.append(f)
    return forms


def paths(forms, kind):
    return [x[1] for f in forms for x in f[2:] if isinstance(x, list) and x[0] == kind]


def test_profile_is_deterministic_and_matches_golden():
    assert capdel.seatbelt_profile(GOLDEN_ROOT) == GOLDEN
    for root in ("/", "/Users/alice/proj", "/opt/homebrew/var/x", "/tmp/a/b/c"):
        assert capdel.seatbelt_profile(root) == capdel.seatbelt_profile(root)
    forms = parse_sbpl(capdel.seatbelt_profile(GOLDEN_ROOT))
    assert forms[0] == ["version", "1"] and forms[1] == ["deny", "default"]
    assert all(f[0] == "allow" and f[1] != "default" for f in forms[2:])
    assert paths(forms, "subpath").count(GOLDEN_ROOT) == 1 and "/" not in paths(forms, "subpath")
    # cwd_root is resolved: Seatbelt matches canonical paths (/tmp -> /private/tmp on macOS)
    deep = "/tmp/capdel-seatbelt-a/b"
    assert os.path.realpath(deep) in paths(parse_sbpl(capdel.seatbelt_profile(deep)), "subpath")
    # cwd_root's own ancestors (both path forms) get metadata only, sorted; nothing else does
    meta = parse_sbpl(capdel.seatbelt_profile("/Users/alice/proj"))[-4]
    assert meta[:3] == ["allow", "file-read-metadata", "file-test-existence"]
    assert [x[1] for x in meta[3:]] == ["/etc", "/tmp", "/var", "/System", "/System/Volumes", "/System/Volumes/Data",
                                       "/System/Volumes/Data/Users", "/System/Volumes/Data/Users/alice", "/Users", "/Users/alice"]


def test_profile_quotes_hostile_paths_without_breaking_out(tmp_path):
    hostile = str(tmp_path / 'we"ird\\(dir) (allow default) (subpath "/") ;"')
    benign = str(tmp_path / "benign")
    text = capdel.seatbelt_profile(hostile)
    assert '\\"' in text and "\\\\" in text
    forms, ref = parse_sbpl(text), parse_sbpl(capdel.seatbelt_profile(benign))
    assert len(forms) == len(ref), "hostile cwd_root injected or dropped a top-level form"
    assert all(f[0] in ("version", "deny", "allow") and f[:2] != ["allow", "default"] for f in forms)
    rw = [f for f in forms if "file-write*" in f]
    assert len(rw) == 1 and rw[0][-1] == ["subpath", Str(os.path.realpath(hostile))]
    subs = paths(forms, "subpath")
    assert subs.count(os.path.realpath(hostile)) == 1 and "/" not in subs
    # escaping is \\ and \" only — exactly a JSON string escaper, which is what sandbox-runtime
    # ships for SBPL strings (JSON.stringify)
    assert capdel._sbpl('a"b\\c') == json.dumps('a"b\\c')


def test_linux_path_is_unchanged(monkeypatch):
    monkeypatch.setattr(capdel.sys, "platform", "linux")
    c = {"cwd_root": "/tmp", "allow": [["ls"]], "deny_syscalls": ["getpid"]}
    cmd, preexec = capdel.confined_command(c, ["ls", "-l"], None)
    assert cmd == ["ls", "-l"] and callable(preexec)


def test_darwin_wraps_argv_in_sandbox_exec(monkeypatch, tmp_path):
    monkeypatch.setattr(capdel.sys, "platform", "darwin")
    c = {"cwd_root": str(tmp_path), "allow": [["ls"]]}
    cmd, preexec = capdel.confined_command(c, ["ls", "-l"], None)
    assert cmd == [SANDBOX_EXEC, "-p", capdel.seatbelt_profile(str(tmp_path)), "ls", "-l"] and preexec is None


def test_unsupported_platform_is_refused_not_run_unconfined(monkeypatch, tmp_path):
    monkeypatch.setattr(capdel.sys, "platform", "freebsd14")
    cap = {"constraints": {"allow": [["ls"]], "cwd_root": str(tmp_path)}}
    with pytest.raises(subprocess.SubprocessError, match="Linux.*macOS.*'freebsd14'"):
        capdel.exec_invoke(cap, {"argv": ["ls"]})


@pytest.mark.parametrize("extra", [{"cpu_quota_us": 50000}, {"memory_max_bytes": 1 << 20},
                                   {"disk_max_bps": 1 << 20}, {"deny_syscalls": ["getpid"]}])
def test_darwin_refuses_caps_it_cannot_enforce(monkeypatch, tmp_path, extra):
    c = {"allow": [["ls"]], "cwd_root": str(tmp_path), **extra}
    monkeypatch.setattr(capdel.sys, "platform", "darwin")
    with pytest.raises(capdel.Denied, match=next(iter(extra))):
        capdel.validate_constraints("exec", c)  # mint / attenuate / escalate
    with pytest.raises(capdel.Denied, match=next(iter(extra))):
        capdel.exec_invoke({"constraints": c}, {"argv": ["ls"]})  # a cap minted elsewhere
    capdel.validate_constraints("exec", {"allow": [["ls"]], "cwd_root": str(tmp_path), "deny_syscalls": []})
    monkeypatch.setattr(capdel.sys, "platform", "linux")
    capdel.validate_constraints("exec", c)  # the same cap stays mintable where cgroups/seccomp exist


@pytest.mark.darwin
@pytest.mark.integration
@pytest.mark.skipif(sys.platform != "darwin", reason="needs macOS sandbox-exec")
def test_sandbox_exec_confines_a_real_child(tmp_path):
    root, outside = tmp_path / "root", tmp_path / "outside"
    root.mkdir(); outside.mkdir()
    (outside / "secret.txt").write_text("TOP-SECRET-seatbelt\n")
    cap = {"constraints": {"allow": [["/bin/sh"]], "cwd_root": str(root)}}

    def sh(script):
        return capdel.exec_invoke(cap, {"argv": ["/bin/sh", "-c", script]})

    q = lambda p: "'" + str(p).replace("'", "'\\''") + "'"
    inside = sh(f"echo written > {q(root / 'f')} && cat {q(root / 'f')} && cat /etc/hosts > {q(root / 'hosts')}")
    assert inside["code"] == 0 and inside["stdout"] == "written\n" and (root / "f").read_text() == "written\n", inside
    assert (root / "hosts").read_text().startswith("#"), inside  # read-only system paths stay readable
    write_out = sh(f"echo leak > {q(outside / 'f')}")
    assert write_out["code"] != 0 and not (outside / "f").exists() and "not permitted" in write_out["stderr"].lower(), write_out
    read_out = sh(f"cat {q(outside / 'secret.txt')}")
    assert read_out["code"] != 0 and "TOP-SECRET" not in read_out["stdout"] + read_out["stderr"], read_out
    home = sh("ls -la ~ > " + q(root / "home") + " 2>&1; cat " + q(root / "home"))
    assert "not permitted" in home["stdout"].lower(), home
    devnull = sh("echo ok > /dev/null && echo devnull-ok")
    assert devnull["code"] == 0 and devnull["stdout"] == "devnull-ok\n", devnull
