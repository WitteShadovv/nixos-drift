{ config, lib, pkgs, ... }:
let
  cfg = config.services.nixos-drift;
in
{
  options.services.nixos-drift = {
    enable = lib.mkEnableOption "regular reports about what the configuration doesn't explain";
    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalExpression "pkgs.callPackage ./package.nix { }";
      description = "The nixos-drift package to use.";
    };
    interval = lib.mkOption {
      type = lib.types.str;
      default = "15min";
      description = "How often to look, as a systemd time span.";
    };
    ignore = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [
        "program docker-*.scope *"
        "port tcp 22000 syncthing"
      ];
      description = ''
        Findings you accept. `nixos-drift --json` shows the `key` of each one.
        `*` stands for any text.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];

    # what the configuration says, for the checks that can't read it from the store
    environment.etc."nixos-drift/expected.json".text = builtins.toJSON {
      users = lib.mapAttrsToList (_: u: u.name) config.users.users;
      groups = lib.mapAttrs' (_: g: lib.nameValuePair g.name g.members) config.users.groups;
      inherit (cfg) ignore;
    };

    systemd.services.nixos-drift = {
      description = "Look for what the NixOS configuration doesn't explain";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${lib.getExe cfg.package} --log-changes /var/lib/nixos-drift/seen.json";
        StateDirectory = "nixos-drift";
        StateDirectoryMode = "0700";
        # it reads every process and home, and changes nothing but its own state
        CapabilityBoundingSet = [ "CAP_SYS_PTRACE" "CAP_DAC_READ_SEARCH" ];
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = "read-only";
        PrivateDevices = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectControlGroups = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        MemoryDenyWriteExecute = true;
        LockPersonality = true;
        UMask = "0077";
        Nice = 10;
      };
    };
    systemd.timers.nixos-drift = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "2min";
        OnUnitActiveSec = cfg.interval;
      };
    };
  };
}
