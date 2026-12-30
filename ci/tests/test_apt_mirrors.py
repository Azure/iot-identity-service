import os
from pathlib import Path
import subprocess
import tempfile
import unittest


CI = Path(__file__).resolve().parents[1]
MIRRORS = {
    "UBUNTU_ARCHIVE_URI": "http://ubuntu.example/ubuntu",
    "UBUNTU_PORTS_URI": "http://ports.example/ubuntu-ports",
    "DEBIAN_ARCHIVE_URI": "http://debian.example/debian",
    "DEBIAN_SECURITY_URI": "http://debian.example/debian-security",
}


class AptMirrorTests(unittest.TestCase):
    def test_azurelinux_uses_native_ubuntu_mirrors(self):
        for arch in ("amd64", "aarch64"):
            for overrides in ({}, MIRRORS):
                with self.subTest(arch=arch, mirrors=bool(overrides)):
                    self.run_installer("azurelinux:3", "jammy", arch, overrides)

    def test_installer_uses_mirrors_before_apt_for_each_package_target(self):
        for os_name, suite in (("debian:12", "bookworm"), ("ubuntu:22.04", "jammy"),
                               ("ubuntu:24.04", "noble")):
            for arch in ("amd64", "arm32v7", "aarch64"):
                for overrides in ({}, MIRRORS):
                    with self.subTest(os=os_name, arch=arch, mirrors=bool(overrides)):
                        self.run_installer(os_name, suite, arch, overrides)

    def run_installer(self, os_name, suite, arch, overrides):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apt = root / "apt"
            sources = apt / "sources.list.d"
            sources.mkdir(parents=True)
            if os_name.startswith("debian"):
                (sources / "debian.sources").write_text(
                    f"Types: deb\nURIs: http://deb.debian.org/debian\nSuites: {suite} {suite}-updates\n"
                    "Components: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n\n"
                    f"Types: deb\nURIs: http://deb.debian.org/debian-security\nSuites: {suite}-security\n"
                    "Components: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n"
                )
            elif suite == "jammy":
                native_ports = os_name == "azurelinux:3" and arch == "aarch64"
                archive = ("http://ports.ubuntu.com/ubuntu-ports/" if native_ports
                           else "http://archive.ubuntu.com/ubuntu/")
                security = archive if native_ports else "http://security.ubuntu.com/ubuntu/"
                (apt / "sources.list").write_text(
                    f"deb {archive} {suite} main universe\n"
                    f"deb {security} {suite}-security main universe\n"
                )
            else:
                (sources / "ubuntu.sources").write_text(
                    "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\n"
                    f"Suites: {suite} {suite}-updates\nComponents: main universe\n"
                    "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n\n"
                    "Types: deb\nURIs: http://security.ubuntu.com/ubuntu/\n"
                    f"Suites: {suite}-security\nComponents: main universe\n"
                    "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n"
                )
            installer = root / "install-build-deps.sh"
            installer.write_text((CI / installer.name).read_text().replace("/etc/apt", str(apt)))
            (root / "configure-apt-mirrors.sh").write_text(
                (CI / "configure-apt-mirrors.sh").read_text().replace("/etc/apt", str(apt))
            )
            snapshot = root / "snapshot"
            env = {k: v for k, v in os.environ.items() if k not in MIRRORS}
            env.update(overrides, OS=os_name, ARCH=arch, SNAPSHOT=str(snapshot), APT=str(apt))
            result = subprocess.run(
                ["bash", "-c", 'set -e\n'
                 'apt-get() { if [ "$1" = update ]; then cp -r "$APT" "$SNAPSHOT"; '
                 'if [ "$OS" = azurelinux:3 ]; then exit 0; fi; fi; }\n'
                 'dpkg() { :; }\n'
                 'git() { exit 0; }\n'
                 'source "$1"\n', "test", str(installer)],
                env=env, text=True, capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(snapshot.is_dir(), result.stdout)
            text = "\n".join(p.read_text() for p in snapshot.rglob("*") if p.is_file())
            self.assertIn(suite + "-security", text)
            if overrides:
                self.assertNotIn("deb.debian.org", text)
                self.assertNotIn("archive.ubuntu.com", text)
                self.assertNotIn("security.ubuntu.com", text)
                self.assertNotIn("ports.ubuntu.com", text)
                if os_name.startswith("debian"):
                    self.assertIn("http://debian.example/debian/", text)
                    self.assertIn("http://debian.example/debian-security/", text)
                elif os_name == "azurelinux:3" and arch == "aarch64":
                    self.assertIn("http://ports.example/ubuntu-ports/", text)
                else:
                    self.assertIn("http://ubuntu.example/ubuntu/", text)
            else:
                self.assertNotIn(".example", text)
            if os_name.startswith("ubuntu") and arch != "amd64":
                alias = "armhf" if arch == "arm32v7" else "arm64"
                port_file = "ports.list" if suite == "jammy" else "ubuntu.ports.sources"
                port_text = (snapshot / "sources.list.d" / port_file).read_text()
                host = "ports.example" if overrides else "ports.ubuntu.com"
                self.assertIn(f"http://{host}/ubuntu-ports/", port_text)
                self.assertNotIn("archive.ubuntu.com", port_text)
                self.assertNotIn("ubuntu.example", port_text)
                self.assertIn(alias, port_text)
                self.assertIn("amd64", text)

    def test_invalid_mirror_fails_before_apt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "apt-called"
            installer = root / "install-build-deps.sh"
            installer.write_text(
                (CI / installer.name).read_text().replace("/etc/apt", str(root / "apt"))
            )
            (root / "configure-apt-mirrors.sh").write_text(
                (CI / "configure-apt-mirrors.sh").read_text().replace("/etc/apt", str(root / "apt"))
            )
            for os_name, arch, name in (
                ("debian:12", "amd64", "DEBIAN_ARCHIVE_URI"),
                ("azurelinux:3", "amd64", "UBUNTU_ARCHIVE_URI"),
                ("azurelinux:3", "aarch64", "UBUNTU_PORTS_URI"),
            ):
                with self.subTest(os=os_name, arch=arch):
                    env = dict(os.environ, OS=os_name, ARCH=arch, LOG=str(log))
                    env[name] = "file:///invalid"
                    result = subprocess.run(
                        ["bash", "-c", 'set -e\napt-get() { touch "$LOG"; exit 0; }\nsource "$1"',
                         "test", str(installer)],
                        env=env, text=True, capture_output=True,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("must be an HTTP or HTTPS repository URI", result.stderr)
                    self.assertFalse(log.exists())

    def test_https_mirrors_require_a_ca_bundle_before_sources_are_changed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apt = root / "apt"
            apt.mkdir()
            sources = apt / "sources.list"
            original = "deb http://deb.debian.org/debian bookworm main\n"
            sources.write_text(original)
            bundle = root / "ca-certificates.crt"
            helper = root / "configure-apt-mirrors.sh"
            helper.write_text((CI / helper.name).read_text().replace(
                "/etc/ssl/certs/ca-certificates.crt", str(bundle)
            ))
            env = {key: value for key, value in os.environ.items() if key not in MIRRORS}
            for name in MIRRORS:
                for content in (None, "", "not a PEM certificate\n",
                                "-----BEGIN CERTIFICATE-----\nfixture\n"):
                    with self.subTest(mirror=name, bundle=content):
                        if bundle.exists():
                            bundle.unlink()
                        if content is not None:
                            bundle.write_text(content)
                        result = subprocess.run(
                            ["sh", str(helper), str(apt)],
                            env=dict(env, **{name: "https://mirror.example/repository"}),
                            text=True, capture_output=True,
                        )
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(name + " uses HTTPS", result.stderr)
                        self.assertIn("before APT bootstrap", result.stderr)
                        self.assertEqual(sources.read_text(), original)

    def test_https_mirror_accepts_a_provisioned_pem_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apt = root / "apt"
            apt.mkdir()
            sources = apt / "sources.list"
            sources.write_text("deb http://deb.debian.org/debian bookworm main\n")
            bundle = root / "ca-certificates.crt"
            # The preflight checks PEM presence; APT validates certificate contents and trust.
            bundle.write_text("-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n")
            helper = root / "configure-apt-mirrors.sh"
            helper.write_text((CI / helper.name).read_text().replace(
                "/etc/ssl/certs/ca-certificates.crt", str(bundle)
            ))
            env = {key: value for key, value in os.environ.items() if key not in MIRRORS}
            result = subprocess.run(
                ["sh", str(helper), str(apt)],
                env=dict(env, DEBIAN_ARCHIVE_URI="https://mirror.example/debian"),
                text=True, capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("https://mirror.example/debian/", sources.read_text())

    def test_http_and_unset_mirrors_do_not_require_a_ca_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apt = root / "apt"
            apt.mkdir()
            sources = apt / "sources.list"
            original = "deb http://deb.debian.org/debian bookworm main\n"
            helper = root / "configure-apt-mirrors.sh"
            helper.write_text((CI / helper.name).read_text().replace(
                "/etc/ssl/certs/ca-certificates.crt", str(root / "absent-ca-bundle")
            ))
            env = {key: value for key, value in os.environ.items() if key not in MIRRORS}
            for overrides, expected in (
                ({}, original),
                ({"DEBIAN_ARCHIVE_URI": "http://mirror.example/debian"},
                 "deb http://mirror.example/debian/ bookworm main\n"),
            ):
                with self.subTest(overrides=overrides):
                    sources.write_text(original)
                    result = subprocess.run(
                        ["sh", str(helper), str(apt)], env=dict(env, **overrides),
                        text=True, capture_output=True,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(sources.read_text(), expected)


if __name__ == "__main__":
    unittest.main()
