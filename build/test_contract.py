"""Negative controls for project and release-state checks."""
from copy import deepcopy
from pathlib import Path
import subprocess
import tempfile
import unittest
from contract import PACKAGE, URL, verify_ignores, verify_manifest, verify_readme, verify_release


class ContractTests(unittest.TestCase):
    def test_manifest_rejects_missing_orphan_and_invalid_classifications(self):
        manifest = {"schemaVersion": 1, "packages": {PACKAGE: {"visibility": "public-product", "role": "primary"}}}
        props = {"PackageTags": "keelmatrix-public-product;keelmatrix-primary;dotnet",
                 "PackageProjectUrl": URL, "RepositoryUrl": URL, "RepositoryType": "git"}
        projects = {PACKAGE: props}
        verify_manifest(manifest, projects)
        for tags in ("keelmatrix-public-product", "keelmatrix-public-product;keelmatrix-primary;keelmatrix-primary",
                     "keelmatrix-internal-package;keelmatrix-primary", "keelmatrix-public-product;keelmatrix-secondary"):
            with self.subTest(tags=tags), self.assertRaises(ValueError):
                verify_manifest(manifest, {PACKAGE: dict(props, PackageTags=tags)})
        for changed in ({}, {PACKAGE: props, "Extra": props}, {PACKAGE: dict(props, PackageProjectUrl=URL + "/other")}):
            with self.subTest(projects=changed), self.assertRaises(ValueError):
                verify_manifest(manifest, changed)
        for role in ("primary", "secondary"):
            changed = deepcopy(manifest)
            changed["packages"][PACKAGE]["role"] = role
            target = {PACKAGE: dict(props, PackageTags=f"keelmatrix-public-product;keelmatrix-{role}")}
            if role == "primary":
                changed["packages"]["Extra"] = dict(changed["packages"][PACKAGE])
                target["Extra"] = props
            with self.assertRaises(ValueError):
                verify_manifest(changed, target)

    def test_ide_ignore_is_required(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "--quiet", str(root)], check=True)
            ignore = Path(".gitignore").read_text(encoding="utf-8")
            (root / ".gitignore").write_text(ignore, encoding="utf-8")
            verify_ignores(root)
            (root / ".gitignore").write_text(ignore.replace("**/Properties/launchSettings.json", ""), encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_ignores(root)

    def test_release_state(self):
        final = "# Changelog\n\n## [0.1.0] - 2026-11-30\n\n### Added\n\n- Decode owner SIDs.\n"
        verify_release("v0.1.0", "0.1.0", final)
        for bad in (
            final.replace("2026-11-30", "Planned"), final.replace("2026-11-30", "2026-11-31"),
            final.replace("0.1.0", "0.1.1"), final.replace("Added", "Fixed"),
            final.replace("Decode", "Now decode"), final.replace("Decode", "Corrected decoding of"),
        ):
            with self.subTest(changelog=bad), self.assertRaises(ValueError):
                verify_release("v0.1.0", "0.1.0", bad)
        with self.assertRaises(ValueError):
            verify_release("v0.1.1", "0.1.0", final)

    def test_each_readme_marker_blocks_a_release(self):
        good = f"## Install\n\ndotnet add package {PACKAGE} --version 0.1.0\n"
        verify_readme(good, "0.1.0", unreleased=False)
        for marker in ("> [!IMPORTANT]", "![Status: Unreleased](badge)", "## Installation (Coming Soon)"):
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                verify_readme(f"{marker}\n\n{good}", "0.1.0", unreleased=False)
        with self.assertRaises(ValueError):
            verify_readme(good, "0.1.1", unreleased=False)


if __name__ == "__main__":
    unittest.main()
