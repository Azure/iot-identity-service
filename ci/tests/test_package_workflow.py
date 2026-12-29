from itertools import product
from pathlib import Path
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]


class PackageWorkflowTests(unittest.TestCase):
    def test_debian_package_matrix(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/packages.yaml").read_text())
        matrix = workflow["jobs"]["packages"]["strategy"]["matrix"]
        axes = ("container_os", "arch", "os")
        debian_rows = []
        for values in product(*(matrix[axis] for axis in axes)):
            row = dict(zip(axes, values))
            if any(
                all(row.get(key) == value for key, value in rule.items())
                for rule in matrix.get("exclude", [])
            ):
                continue
            debian_rows.append(row)
        # Any Debian include entries are separate from the base matrix in this workflow.
        debian_rows.extend(matrix.get("include", []))
        for image, architectures in (
            ("debian:12-slim", ("amd64", "aarch64", "arm32v7")),
            ("debian:13-slim", ("amd64", "aarch64")),
        ):
            with self.subTest(image=image):
                self.assertCountEqual(
                    [(row["arch"], row["os"]) for row in debian_rows if row["container_os"] == image],
                    [(arch, "") for arch in architectures],
                )
