import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib
import unittest

import yaml


REPO = Path(__file__).resolve().parents[2]


class CargoConfigTests(unittest.TestCase):
    def test_snap_tools_use_project_feed_and_locked_dependencies(self):
        snap = yaml.safe_load((REPO / "snap/snapcraft.yaml").read_text())
        part = snap["parts"]["rust-toolchain"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project with spaces"
            config = project / ".cargo/config.toml"
            config.parent.mkdir(parents=True)
            shutil.copy(REPO / ".cargo/config.toml", config)
            calls = root / "cargo-calls"
            env = dict(os.environ, HOME=str(root / "home"), CRAFT_PROJECT_DIR=str(project),
                       CARGO_CALLS=str(calls))
            for entry in part["build-environment"]:
                env.update({key: value for key, value in entry.items() if key != "PATH"})
            result = subprocess.run(
                ["bash", "-euc", 'curl() { :; }\n'
                 'cargo() { printf "%s\\0" "$@" >> "$CARGO_CALLS"; '
                 'printf "\\n" >> "$CARGO_CALLS"; }\n' + part["override-build"]],
                cwd=root, env=env, text=True, capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            tools = {}
            for call in calls.read_text().splitlines():
                args = call.rstrip("\0").split("\0")
                self.assertIn("--config", args)
                index = args.index("--config")
                self.assertEqual(Path(args[index + 1]), config)
                args = args[:index] + args[index + 2:]
                tools[args[1]] = args
            self.assertEqual(tools, {
                "bindgen-cli": ["install", "bindgen-cli", "--version", "=0.72.1", "--locked"],
                "cbindgen": ["install", "cbindgen", "--version", "=0.29.2", "--locked"],
            })

    def run_installer(self, os_name, arch, relative=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project with spaces"
            ci = project / "ci"
            ci.mkdir(parents=True)
            shutil.copy(REPO / "ci/install-build-deps.sh", ci)
            config = project / ".cargo/config.toml"
            config.parent.mkdir()
            shutil.copy(REPO / ".cargo/config.toml", config)
            home = root / "home"
            (home / ".cargo/bin").mkdir(parents=True)
            (home / ".cargo/bin/rustup").touch()
            log = root / "cargo-calls"
            installer = ci / "install-build-deps.sh"
            source = installer.relative_to(root) if relative else installer
            env = dict(os.environ, HOME=str(home), CARGO_HOME=str(home / ".cargo"),
                       OS=os_name, ARCH=arch, DISABLE_FOR_CODEQL="1",
                       CARGO_CALLS=str(log))
            result = subprocess.run(
                ["bash", "-c", 'set -e\n'
                 'rustup() { :; }\n'
                 'cargo() { printf "%s\\0" "$@" >> "$CARGO_CALLS"; '
                 'printf "\\n" >> "$CARGO_CALLS"; }\n'
                 'source "$1"\n', "test", str(source)],
                cwd=root, env=env, text=True, capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            calls = log.read_text().splitlines() if log.exists() else []
            tools = []
            for call in calls:
                args = call.rstrip("\0").split("\0")
                self.assertIn("--config", args)
                index = args.index("--config")
                path = Path(args[index + 1])
                if not path.is_absolute():
                    path = root / path
                self.assertEqual(path.resolve(), config)
                self.assertEqual(tomllib.loads(path.read_text())["source"]["crates-io"],
                                 {"replace-with": "iotedge_PublicPackages"})
                tools.append(args[:index] + args[index + 2:])
            target_config = home / ".cargo/config.toml"
            if os_name.startswith(("debian:", "ubuntu:")) and arch != "amd64":
                linker = "arm-linux-gnueabihf-gcc" if arch == "arm32v7" else "aarch64-linux-gnu-gcc"
                self.assertIn(f'linker = "{linker}"', target_config.read_text())
            return tools

    def test_all_tools_use_project_config_from_outside_the_project(self):
        for relative in (False, True):
            with self.subTest(relative=relative):
                self.assertEqual(self.run_installer("ubuntu:22.04", "amd64", relative), [
                    ["install", "bindgen-cli", "--version", "=0.72.1", "--locked"],
                    ["install", "cbindgen", "--version", "=0.29.2", "--locked"],
                    ["install", "cargo-tarpaulin", "--version", "=0.35.4", "--locked"],
                ])

    def test_other_targets_keep_tool_selection_and_cross_linkers(self):
        targets = [(os_name, arch)
                   for os_name in ("debian:12", "ubuntu:24.04")
                   for arch in ("amd64", "arm32v7", "aarch64")]
        targets += [("platform:el8", "amd64"), ("platform:el9", "amd64")]
        for os_name, arch in targets:
            with self.subTest(os=os_name, arch=arch):
                self.assertEqual(self.run_installer(os_name, arch), [
                    ["install", "bindgen-cli", "--version", "=0.72.1", "--locked"],
                    ["install", "cbindgen", "--version", "=0.29.2", "--locked"],
                ])

    def test_azurelinux_still_skips_cargo_tool_installation(self):
        for arch in ("amd64", "aarch64"):
            with self.subTest(arch=arch):
                self.assertEqual(self.run_installer("azurelinux:3", arch), [])

    def test_dist_vendors_from_project_config_and_preserves_offline_config(self):
        recipe = (REPO / "Makefile").read_text().split(
            "\t# `cargo vendor` for offline builds\n", 1
        )[1].split("\n\t# Generate THIRD-PARTY-NOTICES", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project with spaces"
            config = project / ".cargo/config.toml"
            config.parent.mkdir(parents=True)
            shutil.copy(REPO / ".cargo/config.toml", config)
            staged = root / "staged"
            staged.mkdir()
            makefile = root / "Makefile"
            makefile.write_text("dist:\n" + recipe.replace(
                "/tmp/aziot-identity-service-$(PACKAGE_VERSION)", str(staged)
            ))
            cargo = root / "cargo.py"
            cargo.write_text(
                "import json, os, sys\n"
                "from pathlib import Path\n"
                "Path(os.environ['CARGO_CALLS']).write_text(json.dumps("
                "{'args': sys.argv[1:], 'cwd': os.getcwd()}))\n"
                "Path('vendor').mkdir()\n"
            )
            calls = root / "cargo-calls"
            result = subprocess.run(
                ["make", "--no-print-directory", "-f", str(makefile), "dist",
                 f"CARGO=python3 {cargo}"],
                cwd=project, env=dict(os.environ, CARGO_CALLS=str(calls)),
                text=True, capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            call = json.loads(calls.read_text())
            self.assertEqual(Path(call["cwd"]), staged)
            self.assertIn("--respect-source-config", call["args"])
            self.assertIn("vendor", call["args"])
            config_index = call["args"].index("--config")
            self.assertEqual(Path(call["args"][config_index + 1]), config)
            self.assertEqual(tomllib.loads((staged / ".cargo/config.toml").read_text()), {
                "source": {
                    "crates-io": {"replace-with": "vendored-sources"},
                    "vendored-sources": {"directory": "vendor"},
                },
            })
            self.assertEqual(config.read_text(), (REPO / ".cargo/config.toml").read_text())

    def test_azurelinux_tool_sources_use_project_config_when_vendoring(self):
        script = (REPO / "ci/package.sh").read_text()
        for name, variable in (("cbindgen", "CBINDGEN_VERSION"), ("rust-bindgen", "BINDGEN_VERSION")):
            with self.subTest(tool=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                project = root / "src"
                config = project / ".cargo/config.toml"
                config.parent.mkdir(parents=True)
                shutil.copy(REPO / ".cargo/config.toml", config)
                (project / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "stable"\n')
                staged = root / f"{name}-fixture"
                staged.mkdir()
                block = f'pushd "/tmp/{name}-${variable}"'
                recipe = block + script.split(block, 1)[1].split("        popd", 1)[0]
                recipe = recipe.replace("/tmp/", str(root) + "/").replace("/src", str(project))
                calls = root / "cargo-calls"
                result = subprocess.run(
                    ["bash", "-euc", 'cargo() { printf "%s\\0" "$@" > "$CARGO_CALLS"; }\n'
                     + recipe],
                    env=dict(os.environ, **{variable: "fixture"}, CARGO_CALLS=str(calls)),
                    text=True, capture_output=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                args = calls.read_text().rstrip("\0").split("\0")
                self.assertIn("--respect-source-config", args)
                self.assertEqual(Path(args[args.index("--config") + 1]), config)
                self.assertEqual(tomllib.loads((staged / ".cargo/config.toml").read_text()), {
                    "source": {
                        "crates-io": {"replace-with": "vendored-sources"},
                        "vendored-sources": {"directory": "vendor"},
                    },
                })


if __name__ == "__main__":
    unittest.main()
