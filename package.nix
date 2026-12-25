{ lib, python3, writeTextFile }:
writeTextFile {
  name = "nixos-drift";
  destination = "/bin/nixos-drift";
  executable = true;
  # -I: nothing from the environment or the current directory is loaded
  text = "#!${python3.interpreter} -I\n" + builtins.readFile ./drift.py;
  meta = {
    description = "Shows what runs on a NixOS machine that its configuration doesn't explain";
    license = lib.licenses.mit;
    mainProgram = "nixos-drift";
  };
}
