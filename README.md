# nixos-drift

Shows what runs on a NixOS machine that its configuration doesn't explain.
It only reads and reports. It never stops, blocks or changes anything.

This is a small prototype for an idea from
[the NixOS forum](https://discourse.nixos.org/t/nixsecops-what-if-nixos-could-actively-defend-itself/81946).
I wrote it with the help of LLM coding agents. Options and output can still change.

## Try it

```sh
sudo nix run github:WitteShadovv/nixos-drift
```

It also works without root. It then says what it couldn't check.

## Run it regularly

Add it to the flake of your system:

```nix
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  inputs.nixos-drift.url = "github:WitteShadovv/nixos-drift";

  outputs = { nixpkgs, nixos-drift, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [
        ./configuration.nix
        nixos-drift.nixosModules.default
        { services.nixos-drift.enable = true; }
      ];
    };
  };
}
```

It looks every 15 minutes. The journal gets one line when a finding appears
and one when it is gone:

```sh
journalctl -u nixos-drift
```

Accept a finding with its key from `nixos-drift --json`:

```nix
services.nixos-drift.ignore = [ "program docker-*.scope *" ];
```

## What it reports

| Check | Finding |
|---|---|
| `program` | A process whose program isn't from `/nix/store`. For services, also one that is in the store but in no generation of this system. |
| `unit` | A service, timer, socket or path unit, or a drop-in, that isn't part of this system |
| `user`, `group` | An account or group member that isn't declared. A second user with root's uid. |
| `port` | A TCP port open to other machines that no declared service has opened |
| `autostart` | A user unit, autostart entry or crontab that isn't from the store |
| `domain` | A service in the wrong SELinux domain, if [nixos-selinux](https://github.com/WitteShadovv/nixos-selinux) is installed |

The `user` and `group` checks need the module. It writes the declared names to
`/etc/nixos-drift/expected.json` at build time.

`nixos-drift` exits with 1 if it found something and with 2 if it found nothing
but couldn't check everything.

## What it can't see

- **An attacker with root.** They can stop it, change the list or rebuild the system.
  Send the journal to another machine if that matters to you.
- **Scripts.** A Python script in `/tmp` runs with Python from the store, so
  it looks fine.
- **Changes inside the store.** `nix store verify --all` finds those.
- **Things that happen between two runs.** A program that starts and ends in
  between isn't seen. Falco and auditd can do that.
- **Outgoing connections, UDP, kernel modules and firewall rules.** There is no
  check for them yet.

Programs in containers, Steam games and your own builds are reported, because
they aren't from the store. Add them to `ignore`.

## Tests

```sh
python3 -I tests/unit.py
nix build -L .#checks.x86_64-linux.vm
```

The VM test first makes sure that a clean machine has no findings. Then it
plants one of each except `domain` and expects exactly those.

## License

[MIT](LICENSE)
