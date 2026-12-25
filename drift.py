"""nixos-drift: what runs on this machine that its NixOS configuration doesn't explain.

It only reads and reports. It never stops, blocks or changes anything.
"""

import argparse
import fnmatch
import glob
import ipaddress
import json
import os
import subprocess
import sys
from dataclasses import dataclass, field

STORE = "/nix/store/"
EXPECTED = "/etc/nixos-drift/expected.json"
SELINUX_AUDIT = "/run/current-system/sw/bin/selinux-audit"
UNIT_TYPES = (".service", ".timer", ".socket", ".path")
AUTOSTART = (".config/systemd/user", ".local/share/systemd/user", ".config/autostart")
CRONTABS = ("/var/cron/tabs", "/var/spool/cron")
PF_KTHREAD = 0x00200000
# sudo and a hostile environment must not choose the programs this runs
ENV = {"PATH": "/run/current-system/sw/bin", "LC_ALL": "C"}


def shown(text):
    """Names come from whoever made the file. None may write to the terminal."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in str(text))


@dataclass(frozen=True)
class Finding:
    check: str
    subject: str  # stable, so that it can be ignored and compared between runs
    text: str

    @property
    def key(self):
        return shown(f"{self.check} {self.subject}")

    def __str__(self):
        return shown(f"{self.check}: {self.text}")


@dataclass
class Proc:
    pid: int
    exe: str
    cgroup: str = ""
    # the program has the path of a store file but is a different file, which
    # takes a mount namespace of its own
    fake: bool = False
    sockets: set = field(default_factory=set)


@dataclass
class Report:
    findings: list = field(default_factory=list)
    not_checked: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def store_path(path):
    """/nix/store/<hash>-<name>/bin/x -> /nix/store/<hash>-<name>"""
    return STORE + path[len(STORE) :].split("/", 1)[0] if path.startswith(STORE) else None


def unit_of(cgroup):
    """(in a user's session?, unit) of a cgroup path"""
    parts = [p for p in cgroup.split("/") if p.endswith((".service", ".scope"))]
    if "/user.slice/" in cgroup + "/":
        return True, parts[-1] if parts else "?"
    return False, parts[0] if parts else "?"


# ---- what the system says -------------------------------------------------


def run(*cmd):
    # the exit status is the caller's business: selinux-audit has findings at 1
    return subprocess.run(cmd, env=ENV | NIX_REMOTE, capture_output=True, text=True, timeout=120)


NIX_REMOTE = {"NIX_REMOTE": "daemon"}


def system_closure():
    """store paths of every generation that is still there, the booted one included"""
    roots = ["/run/current-system", "/run/booted-system"]
    roots += glob.glob("/nix/var/nix/profiles/system-*-link")
    r = run("nix-store", "--query", "--requisites", *[p for p in roots if os.path.exists(p)])
    if r.returncode or not r.stdout:
        raise RuntimeError(f"nix-store failed: {r.stderr.strip()[:200]}")
    return set(r.stdout.split())


def read(path):
    with open(path, errors="surrogateescape") as f:
        return f.read()


def read_procs(proc="/proc"):
    """(processes, how many could not be read)"""
    procs, hidden = [], 0
    for pid in filter(str.isdigit, os.listdir(proc)):
        d = f"{proc}/{pid}"
        try:
            # after the program's name, which may contain spaces and brackets
            if int(read(f"{d}/stat").rpartition(")")[2].split()[6]) & PF_KTHREAD:
                continue
            p = Proc(int(pid), os.readlink(f"{d}/exe"), read(f"{d}/cgroup").strip()[3:])
            if p.exe.startswith(STORE):
                a = os.stat(f"{d}/exe")
                try:
                    b = os.stat(p.exe)
                    p.fake = (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino)
                except FileNotFoundError:
                    p.fake = True
            for fd in os.listdir(f"{d}/fd"):
                try:
                    link = os.readlink(f"{d}/fd/{fd}")
                except FileNotFoundError:
                    continue
                if link.startswith("socket:["):
                    p.sockets.add(link[8:-1])
            procs.append(p)
        except PermissionError:
            hidden += 1
        except (FileNotFoundError, ProcessLookupError):
            continue  # it has ended
    return procs, hidden


def read_units():
    props = "Id,FragmentPath,DropInPaths,LoadState"
    r = run("systemctl", "show", "--property", props, *[f"*{t}" for t in UNIT_TYPES])
    if r.returncode:
        raise RuntimeError(f"systemctl failed: {r.stderr.strip()[:200]}")
    units = []
    for block in r.stdout.strip().split("\n\n"):
        u = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if u.get("LoadState") == "loaded":
            units.append((u["Id"], [u["FragmentPath"], *u.get("DropInPaths", "").split()]))
    return units


def read_listeners(table, v6):
    """[(address, port, socket inode)] of the TCP sockets that accept connections"""
    found = []
    for line in table.splitlines()[1:]:
        f = line.split()
        if f[3] != "0A":
            continue
        host, port = f[1].split(":")
        raw = bytes.fromhex(host)  # 32 bit words in the byte order of the machine
        raw = b"".join(raw[i : i + 4][::-1] for i in range(0, len(raw), 4)) if little() else raw
        ip = ipaddress.IPv6Address(raw) if v6 else ipaddress.IPv4Address(raw)
        found.append((getattr(ip, "ipv4_mapped", None) or ip, int(port, 16), f[9]))
    return found


def little():
    return sys.byteorder == "little"


# ---- the checks -----------------------------------------------------------


def check_programs(procs, closure):
    findings, foreign = {}, set()
    for p in procs:
        in_session, unit = unit_of(p.cgroup)
        if p.fake:
            why = "is another file than the one in the store, hidden by a mount"
        elif p.exe.startswith("/run/wrappers/"):
            continue  # setuid wrappers, made at boot in a directory only root can write
        elif not p.exe.startswith(STORE):
            why = "is not from the Nix store"
        elif store_path(p.exe) in closure:
            continue
        elif in_session:
            foreign.add(p.exe)  # nix shell, nix run, a user's own profile
            continue
        else:
            why = "is in the store but in no generation of this system"
        subject = f"{unit} {p.exe}"
        findings.setdefault(subject, (why, []))[1].append(p.pid)
    return [
        Finding("program", s, f"{s.split(' ', 1)[1]} {why} ({s.split(' ', 1)[0]}, pid {pids[0]}"
                + (f" and {len(pids) - 1} more)" if len(pids) > 1 else ")"))
        for s, (why, pids) in findings.items()
    ], foreign  # fmt: skip


def check_units(units, closure, realpath=os.path.realpath):
    """(findings, the names of the units that the configuration explains)"""
    findings, declared = [], set()
    for name, files in units:
        bad = []
        for path in files:
            # made at each boot by systemd's generators, from files in the store
            if path.startswith("/run/systemd/generator"):
                continue
            if path.startswith("/run/systemd/transient/"):
                bad.append((path, "was started by hand (systemd-run) and has no file"))
            elif not path:
                bad.append(("-", "has no file"))
            elif store_path(realpath(path)) not in closure:
                bad.append((path, f"comes from {path}, which is not part of this system"))
        findings += [Finding("unit", f"{name} {path}", f"{name} {why}") for path, why in bad]
        if not bad:
            declared.add(name)
    return findings, declared


def check_users(passwd, group, expected):
    findings = []
    for line in filter(None, passwd.splitlines()):
        name, _, uid = line.split(":")[:3]
        if name not in expected["users"]:
            findings.append(Finding("user", name, f"{name} (uid {uid}) is not declared"))
        elif uid == "0" and name != "root":
            findings.append(Finding("user", f"{name} uid 0", f"{name} has root's uid"))
    for line in filter(None, group.splitlines()):
        name, _, _, members = line.split(":")
        for m in sorted(set(filter(None, members.split(","))) - set(expected["groups"].get(name, []))):
            findings.append(Finding("group", f"{name} {m}", f"{m} is in {name}, which is not declared"))
    return findings


def check_ports(listeners, procs, declared):
    owners = {}
    for p in procs:
        for s in p.sockets:
            owners.setdefault(s, []).append(p)
    findings = {}
    for ip, port, inode in listeners:
        if ip.is_loopback:
            continue
        who = owners.get(inode, [])
        # pid 1 listens for socket units, and check_units looks at those
        if any(p.pid == 1 or (not unit_of(p.cgroup)[0] and unit_of(p.cgroup)[1] in declared) for p in who):
            continue
        p = who[0] if who else None
        by = f"{p.exe} ({unit_of(p.cgroup)[1]}, pid {p.pid})" if p else "the kernel or a hidden process"
        subject = f"tcp {port} {os.path.basename(p.exe) if p else '-'}"
        findings.setdefault(subject, Finding("port", subject, f"tcp {port} is opened by {by}, no declared service"))
    return list(findings.values())


def check_autostart(homes, crontabs=CRONTABS):
    """Only looks at names and links. The files belong to users and are never opened."""
    findings, seen = [], set()
    dirs = [(user, f"{home}/{d}") for user, home in homes for d in AUTOSTART]
    for user, top in dirs + [("cron", d) for d in crontabs]:
        for d, _, files in os.walk(top):
            for path in (os.path.join(d, f) for f in files):
                real = os.path.realpath(path)
                if real.startswith(STORE) or real == "/dev/null" or not os.path.lexists(real):
                    continue
                if real not in seen:
                    seen.add(real)
                    findings.append(Finding("autostart", real, f"{real} ({user}) is not from the Nix store"))
    return findings


def check_domains(audit):
    """the findings of nixos-selinux' own tool, if it is installed"""
    r = run(audit, "--json")
    if r.returncode not in (0, 1):
        raise RuntimeError(f"selinux-audit failed: {r.stderr.strip()[:200]}")
    return [
        Finding("domain", f"{f['unit']} {f['got']}", f"{f['unit']} runs in {f['got']}, not in {f['want']}")
        for f in parse_audit(r.stdout)
    ]


def parse_audit(text):
    return [
        {"unit": f["unit"], "got": f.get("domain", "?"), "want": f.get("predicted", "?")}
        for f in json.loads(text or "[]")
        if f.get("kind") == "MISMATCH"
    ]


# ---- putting it together --------------------------------------------------


def look(expected):
    """Everything there is to find. A check that can't run is named, not skipped."""
    rep = Report()

    def attempt(what, fn, default):
        try:
            return fn()
        except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as e:
            rep.not_checked.append(f"{what}: {e}")
            return default

    procs, hidden = read_procs()
    if hidden:
        rep.not_checked.append(f"{hidden} processes and their ports (needs root)")
    closure = attempt("programs and units", system_closure, None)
    declared = None
    if closure is not None:
        found, foreign = check_programs(procs, closure)
        rep.findings += found
        if foreign:
            rep.notes.append(
                f"{len(foreign)} programs in user sessions come from the store but not from this"
                " system, such as from `nix shell`"
            )
        units = attempt("units", read_units, None)
        if units is not None:
            found, declared = check_units(units, closure)
            rep.findings += found
    if declared is not None and not hidden:
        for f, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
            if os.path.exists(f):
                rep.findings += check_ports(read_listeners(read(f), v6), procs, declared)
    if expected is None:
        rep.not_checked.append("users and groups: this system has no list of the declared ones")
    else:
        rep.findings += check_users(read("/etc/passwd"), read("/etc/group"), expected)
    people = [line.split(":") for line in read("/etc/passwd").splitlines() if line]
    homes = [(p[0], p[5]) for p in people if p[2] == "0" or 1000 <= int(p[2]) < 60000]
    closed = [h for _, h in homes if os.path.isdir(h) and not os.access(h, os.R_OK | os.X_OK)]
    if closed:
        rep.not_checked.append(f"autostart entries of {len(closed)} users (needs root)")
    rep.findings += check_autostart(homes)
    if os.path.exists("/sys/fs/selinux/enforce") and os.path.exists(SELINUX_AUDIT):
        rep.findings += attempt("SELinux domains", lambda: check_domains(SELINUX_AUDIT), [])
    ignore = (expected or {}).get("ignore", [])
    kept = [f for f in rep.findings if not any(fnmatch.fnmatchcase(f.key, i) for i in ignore)]
    if len(kept) < len(rep.findings):
        rep.notes.append(f"{len(rep.findings) - len(kept)} ignored by the configuration")
    # an IPv4 and an IPv6 socket are one finding
    rep.findings = sorted({f.key: f for f in kept}.values(), key=lambda f: f.key)
    return rep


def log_changes(rep, state):
    """For the service: each finding is logged when it appears and when it is gone."""
    try:
        before = json.loads(read(state))
        assert isinstance(before, dict)
    except (OSError, ValueError, AssertionError):
        before = {}
    now = {f.key: str(f) for f in rep.findings}
    for key in now.keys() - before.keys():
        print(f"<4>new: {now[key]}")
    # what could not be looked at has not been solved
    gone = [] if rep.not_checked else before.keys() - now.keys()
    for key in gone:
        print(f"<6>gone: {shown(before[key])}")
    for n in rep.not_checked:
        print(f"<5>not checked: {shown(n)}")
    tmp = f"{state}.tmp"
    with open(tmp, "w") as f:
        json.dump(before | now if rep.not_checked else now, f)
    os.replace(tmp, state)


def main():
    ap = argparse.ArgumentParser(prog="nixos-drift", description=__doc__.strip().splitlines()[0])
    ap.add_argument("--json", action="store_true", help="print the findings as JSON")
    ap.add_argument("--expected", default=EXPECTED, help="declared users, groups and exceptions")
    ap.add_argument("--log-changes", metavar="FILE", help="print only what changed since the last run")
    args = ap.parse_args()
    expected = json.loads(read(args.expected)) if os.path.exists(args.expected) else None
    rep = look(expected)
    if args.log_changes:
        log_changes(rep, args.log_changes)
        return 0
    if args.json:
        findings = [{"check": f.check, "key": f.key, "text": shown(f.text)} for f in rep.findings]
        print(json.dumps({"findings": findings, "not_checked": rep.not_checked, "notes": rep.notes}, indent=2))
    else:
        for f in rep.findings:
            print(f)
        for n in rep.not_checked:
            print(f"not checked: {shown(n)}")
        for n in rep.notes:
            print(f"note: {n}")
        if not rep.findings:
            print("Nothing found." if not rep.not_checked else "Nothing found in what could be checked.")
    return 1 if rep.findings else 2 if rep.not_checked else 0


if __name__ == "__main__":
    sys.exit(main())
