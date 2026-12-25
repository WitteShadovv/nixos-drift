{ pkgs, lib, ... }:
{
  name = "nixos-drift";

  nodes.machine = {
    imports = [ ../module.nix ];
    services.nixos-drift = {
      enable = true;
      interval = "1d"; # the test starts it itself
      ignore = [ "user accepted" ];
    };
    services.openssh.enable = true;
    networking.firewall.enable = false;
    users.users.alice.isNormalUser = true;
    environment.systemPackages = [ pkgs.python3 ];
    # stands for a service with a hole: it runs whatever is put into its folder
    systemd.services.web = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.StateDirectory = "web";
      script = ''
        while sleep 1; do
          for f in /var/lib/web/run-*; do
            [ -e "$f" ] || continue
            p=$(readlink "$f"); rm "$f"; "$p" -c 'sleep 1000; :' &
          done
        done
      '';
    };
  };

  testScript = ''
    import json

    BASH = "${lib.getExe pkgs.bash}"

    def look():
        status, out = machine.execute("nixos-drift --json 2>&1")
        print(out)
        rep = json.loads(out)
        assert status == (1 if rep["findings"] else 2 if rep["not_checked"] else 0), status
        return rep

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("sshd.service")
    machine.wait_for_unit("web.service")

    with subtest("a machine that is as declared has no findings"):
        machine.wait_until_succeeds("nixos-drift --json | tee /dev/stderr | grep -F '\"findings\": []'", timeout=60)
        rep = look()
        assert rep["findings"] == [] and rep["not_checked"] == [], rep

    with subtest("a user without root is told what is missing"):
        out = machine.fail("su alice -c 'nixos-drift'")
        assert "needs root" in out and "Nothing found in what could be checked" in out, out

    with subtest("plant one of each"):
        # a program that a declared service was made to run
        machine.succeed(f"cp -L {BASH} /var/lib/web/miner && ln -s /var/lib/web/miner /var/lib/web/run-1")
        # the same with a program that a normal user added to the store
        machine.succeed(f"cp -L {BASH} /tmp/tool && echo >> /tmp/tool && chmod 755 /tmp/tool")
        added = machine.succeed("su alice -c 'nix-store --add /tmp/tool'").strip()
        machine.succeed(f"ln -s {added} /var/lib/web/run-2")
        # a program that a user hides behind the path of a store file
        machine.succeed("cp -L /tmp/tool /home/alice/evil && chown alice /home/alice/evil")
        hide = f"mount --bind /home/alice/evil {BASH} && exec {BASH} -c 'sleep 1000; :'"
        machine.succeed(f"echo \"{hide}\" > /tmp/hide")
        machine.succeed("systemd-run --uid=alice --unit=hidden -p Type=exec -E PATH=$PATH unshare -Urm $(command -v dash || command -v sh) /tmp/hide")
        # a service with an open port
        python = machine.succeed("readlink -f $(command -v python3)").strip()
        machine.succeed(
            f"printf '[Service]\nExecStart={python} -m http.server 4444\n' > /run/systemd/system/evil.service"
            " && systemctl daemon-reload && systemctl start evil"
        )
        machine.wait_for_open_port(4444)
        # accounts
        machine.succeed("useradd mallory && useradd accepted && gpasswd -a alice wheel")
        # autostart, with a name that would clear the screen
        machine.succeed("su alice -c 'mkdir -p ~/.config/autostart && touch ~/.config/autostart/x$(printf \"\\033[2J\").desktop'")
        machine.wait_until_fails("ls /var/lib/web/run-*")

    want = {
        "program web.service /var/lib/web/miner",
        f"program web.service {added}",
        f"program hidden.service {BASH}",
        "unit hidden.service /run/systemd/transient/hidden.service",
        "unit evil.service /run/systemd/system/evil.service",
        "user mallory",
        "group wheel alice",
        "autostart /home/alice/.config/autostart/x\\x1b[2J.desktop",
    }

    with subtest("each one is found, and nothing else"):
        machine.wait_until_succeeds("pgrep -f 'sleep 1000' | wc -l | grep -qx '[3-9]'")
        keys = {f["key"] for f in look()["findings"]}
        port = {k for k in keys if k.startswith("port tcp 4444 ")}
        assert len(port) == 1, keys
        assert keys - port == want, (keys - port) ^ want

    with subtest("the service logs each finding once, and when it is gone"):
        def logged(what):
            return int(machine.succeed(f"journalctl -u nixos-drift.service | grep -c '{what}' || true"))

        machine.succeed("systemctl start nixos-drift.service")
        assert logged("not checked") == 0
        n = logged("new: ")
        assert n == len(want) + 1, n
        machine.succeed("systemctl start nixos-drift.service")
        assert logged("new: ") == n
        machine.succeed("userdel mallory && systemctl start nixos-drift.service")
        assert logged("gone: user: mallory") == 1 and logged("new: ") == n
  '';
}
