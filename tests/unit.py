import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)) + d for d in ("", "/..")]
import drift  # noqa: E402

BASH = "/nix/store/aaa-bash/bin/bash"
OTHER = "/nix/store/zzz-miner/bin/miner"
CLOSURE = {"/nix/store/aaa-bash", "/nix/store/bbb-unit-web.service"}
WEB = "/system.slice/web.service"
SESSION = "/user.slice/user-1000.slice/user@1000.service/app.slice/term.scope"


def keys(findings):
    return sorted(f.key for f in findings)


class Programs(unittest.TestCase):
    def check(self, *procs):
        found, foreign = drift.check_programs([drift.Proc(*p) for p in procs], CLOSURE)
        return keys(found), foreign

    def test_from_the_system(self):
        self.assertEqual(self.check((2, BASH, WEB), (3, BASH, SESSION)), ([], set()))

    def test_outside_the_store_anywhere(self):
        found, _ = self.check((2, "/tmp/miner", WEB), (3, "/tmp/miner", SESSION), (4, "/tmp/miner", WEB))
        self.assertEqual(found, ["program term.scope /tmp/miner", "program web.service /tmp/miner"])

    def test_added_to_the_store_by_a_user(self):
        self.assertEqual(self.check((2, OTHER, WEB)), ([f"program web.service {OTHER}"], set()))
        self.assertEqual(self.check((2, OTHER, SESSION)), ([], {OTHER}))

    def test_a_mount_over_a_store_file(self):
        self.assertEqual(self.check((2, BASH, SESSION, True))[0], [f"program term.scope {BASH}"])

    def test_a_store_lookalike(self):
        self.assertEqual(len(self.check((2, "/nix/storefake/aaa-bash/bin/bash", WEB))[0]), 1)

    def test_wrappers(self):
        self.assertEqual(self.check((2, "/run/wrappers/wrappers.x/sudo", SESSION)), ([], set()))


class Units(unittest.TestCase):
    def check(self, *files):
        links = {"/etc/systemd/system/web.service": "/nix/store/bbb-unit-web.service/web.service"}
        return drift.check_units([("web.service", list(files))], CLOSURE, lambda p: links.get(p, p))

    def test_declared(self):
        for files in (["/etc/systemd/system/web.service"], ["/run/systemd/generator/web.service"]):
            self.assertEqual(self.check(*files), ([], {"web.service"}))

    def test_not_declared(self):
        for path in ("/run/systemd/system/web.service", "/run/systemd/transient/web.service", "",
                     "/nix/store/zzz-unit/web.service"):  # fmt: skip
            found, declared = self.check(path)
            self.assertEqual((len(found), declared), (1, set()), path)

    def test_a_drop_in_counts_too(self):
        found, declared = self.check(
            "/etc/systemd/system/web.service", "/etc/systemd/system.control/web.service.d/x.conf"
        )
        self.assertEqual((len(found), declared), (1, set()))


class Users(unittest.TestCase):
    EXPECTED = {"users": ["root", "alice"], "groups": {"wheel": ["alice"]}}

    def check(self, passwd, group=""):
        return keys(drift.check_users(passwd, group, self.EXPECTED))

    def test_users_and_groups(self):
        ok = "root:x:0:0::/root:/bin/sh\nalice:x:1000:100::/home/alice:/bin/sh\n"
        self.assertEqual(self.check(ok, "wheel:x:1:alice\nempty:x:2:\n"), [])
        self.assertEqual(self.check(ok + "eve:x:1001:100::/:/bin/sh\n", "wheel:x:1:alice,eve\n"),
                         ["group wheel eve", "user eve"])  # fmt: skip

    def test_a_second_root(self):
        self.assertEqual(self.check("alice:x:0:0::/:/bin/sh\n"), ["user alice uid 0"])


class Ports(unittest.TestCase):
    ROW = "   0: {} {} {} 00000000:00000000 00:00000000 00000000     0        0 {} 1\n"

    def table(self, *rows):
        return "header\n" + "".join(self.ROW.format(a, "00000000:0000", st, i) for a, st, i in rows)

    @unittest.skipUnless(sys.byteorder == "little", "the table is in the machine's byte order")
    def test_reading(self):
        t = self.table(("0100007F:1F90", "0A", 11), ("00000000:115C", "0A", 12), ("00000000:0016", "01", 13))
        got = [(str(ip), port, i) for ip, port, i in drift.read_listeners(t, False)]
        self.assertEqual(got, [("127.0.0.1", 8080, "11"), ("0.0.0.0", 4444, "12")])
        t = self.table(("00000000000000000000000001000000:0050", "0A", 1),
                       ("0000000000000000FFFF00000100007F:0051", "0A", 2),
                       ("00000000000000000000000000000000:0052", "0A", 3))  # fmt: skip
        got = [(str(ip), port) for ip, port, _ in drift.read_listeners(t, True)]
        self.assertEqual(got, [("::1", 80), ("127.0.0.1", 81), ("::", 82)])

    def check(self, address, *owners):
        ip = drift.ipaddress.ip_address(address)
        procs = [drift.Proc(pid, exe, cg, sockets={"9"}) for pid, exe, cg in owners]
        return keys(drift.check_ports([(ip, 4444, "9")], procs, {"web.service"}))

    def test_owners(self):
        self.assertEqual(self.check("0.0.0.0", (5, BASH, WEB)), [])
        self.assertEqual(self.check("0.0.0.0", (1, BASH, "/init.scope")), [])
        self.assertEqual(self.check("0.0.0.0", (5, BASH, "/system.slice/evil.service")), ["port tcp 4444 bash"])
        self.assertEqual(self.check("::", (5, BASH, "/user.slice/user-1.slice/web.service")), ["port tcp 4444 bash"])
        self.assertEqual(self.check("0.0.0.0"), ["port tcp 4444 -"])
        self.assertEqual(self.check("127.0.0.1", (5, BASH, SESSION)), [])


class Files(unittest.TestCase):
    def test_autostart(self):
        with tempfile.TemporaryDirectory() as home:
            d = f"{home}/.config/autostart"
            os.makedirs(d)
            os.makedirs(f"{home}/.config/systemd/user/default.target.wants")
            os.symlink(sys.executable if sys.executable.startswith(drift.STORE) else "/dev/null", f"{d}/fine")
            os.symlink("/dev/null", f"{d}/masked")
            os.symlink("/does/not/exist", f"{d}/broken")
            open(f"{d}/bad\n\x1b[2J.desktop", "w").close()
            open(f"{home}/.config/systemd/user/x.service", "w").close()
            os.symlink("../x.service", f"{home}/.config/systemd/user/default.target.wants/x.service")
            found = drift.check_autostart([("alice", home)], crontabs=())
        self.assertEqual(len(found), 2, found)
        for f in found:
            self.assertTrue(str(f).isprintable() and f.key.isprintable(), repr(str(f)))

    def test_only_mismatches_of_selinux_audit(self):
        text = json.dumps([{"kind": "INITRC", "unit": "a"}, {"kind": "MISMATCH", "unit": "b.service"}])
        self.assertEqual([f["unit"] for f in drift.parse_audit(text)], ["b.service"])


class Changes(unittest.TestCase):
    def log(self, state, *names, not_checked=()):
        rep = drift.Report([drift.Finding("user", n, f"{n} text") for n in names], list(not_checked))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            drift.log_changes(rep, state)
        return out.getvalue().splitlines()

    def test_each_finding_is_logged_once(self):
        with tempfile.TemporaryDirectory() as d:
            s = f"{d}/seen"
            self.assertEqual(self.log(s, "eve"), ["<4>new: user: eve text"])
            self.assertEqual(self.log(s, "eve"), [])
            # a check that could not run doesn't clear anything
            self.assertEqual(self.log(s, not_checked=["users"]), ["<5>not checked: users"])
            self.assertEqual(self.log(s), ["<6>gone: user: eve text"])
            with open(s, "w") as f:
                f.write("broken")
            self.assertEqual(self.log(s, "eve"), ["<4>new: user: eve text"])


if __name__ == "__main__":
    unittest.main()
