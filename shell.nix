{
  pkgs ? import <nixpkgs> {},
}:
let
  beamPackages = pkgs.beam29Packages;
in
pkgs.mkShell {
  packages = with pkgs; [
    beamPackages.elixir_1_20
    cmake
    gnumake
    pkg-config
    boost
    libevent
    lz4
    openssl
  ] ++ lib.optionals stdenv.hostPlatform.isLinux [
    inotify-tools
  ];

  shellHook = ''
    export MIX_HOME="$PWD/.nix-mix"
    export HEX_HOME="$PWD/.nix-hex"
    mkdir -p "$MIX_HOME" "$HEX_HOME"
    export PATH="$MIX_HOME/bin:$HEX_HOME/bin:$PATH"

    export ERL_AFLAGS="-kernel shell_history enabled"
  '';
}
