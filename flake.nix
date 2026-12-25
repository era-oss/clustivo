{
  description = "Clustivo — local-first, cross-platform native Kubernetes Desktop IDE built in Rust and Rune";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs supportedSystems (system: f system);
      cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);
      version = cargoToml.workspace.package.version;
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          inherit (pkgs) lib stdenv;

          linuxGuiBuildInputs = lib.optionals stdenv.isLinux (with pkgs; [
            fontconfig
            libxkbcommon
            wayland
            xorg.libX11
            xorg.libxcb
            vulkan-loader
            libGL
          ]);

          linuxGuiRuntimeLibs = lib.makeLibraryPath linuxGuiBuildInputs;

          commonMeta = {
            homepage = "https://github.com/era-oss/clustivo";
            license = lib.licenses.gpl3Only;
            platforms = lib.platforms.unix;
          };

          cargoLockCfg = {
            lockFile = ./Cargo.lock;
            # Cargo.lock pins `anomalyco/rune` at immutable rev fe9b5cfd5409a32d66958d3ecad4645197ae2c75.
            allowBuiltinFetchGit = true;
          };

          clustivo = pkgs.rustPlatform.buildRustPackage {
            pname = "clustivo";
            inherit version;
            src = lib.cleanSource self;
            cargoLock = cargoLockCfg;
            cargoBuildFlags = [ "-p" "clustivo-gui" ];
            cargoTestFlags = [ "-p" "clustivo-gui" "--no-default-features" "--lib" ];
            nativeBuildInputs = with pkgs; [ pkg-config cmake perl ]
              ++ lib.optionals stdenv.isLinux [ makeWrapper ];
            buildInputs = linuxGuiBuildInputs;

            postInstall = lib.optionalString stdenv.isLinux ''
              wrapProgram "$out/bin/clustivo" \
                --prefix LD_LIBRARY_PATH : "${linuxGuiRuntimeLibs}"
              install -Dm644 packaging/linux/dev.clustivo.app.desktop \
                "$out/share/applications/dev.clustivo.app.desktop"
              install -Dm644 packaging/linux/dev.clustivo.app.metainfo.xml \
                "$out/share/metainfo/dev.clustivo.app.metainfo.xml"
              install -Dm644 assets/clustivo.svg \
                "$out/share/icons/hicolor/scalable/apps/dev.clustivo.app.svg"
              install -Dm644 LICENSE \
                "$out/share/licenses/clustivo/LICENSE"
            '';

            meta = commonMeta // {
              description = "Local-first native GPU Kubernetes Desktop IDE (Rust + Rune)";
              mainProgram = "clustivo";
            };
          };
        in
        {
          default = clustivo;
          inherit clustivo;
        });

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.clustivo}/bin/clustivo";
        };
      });

      devShells = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          inherit (pkgs) lib stdenv;
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              cargo
              rustc
              clippy
              rustfmt
              pkg-config
              cmake
              perl
              cargo-nextest
              cargo-deny
              cargo-audit
              taplo
              typos
              shellcheck
              helm
              k3d
              kubectl
            ] ++ lib.optionals stdenv.isLinux (with pkgs; [
              fontconfig
              libxkbcommon
              wayland
              xorg.libX11
              xorg.libxcb
              vulkan-loader
              libGL
              xvfb-run
            ]);

            LD_LIBRARY_PATH = lib.optionalString stdenv.isLinux (lib.makeLibraryPath (with pkgs; [
              fontconfig
              libxkbcommon
              wayland
              xorg.libX11
              xorg.libxcb
              vulkan-loader
              libGL
            ]));
          };
        });
    };
}
