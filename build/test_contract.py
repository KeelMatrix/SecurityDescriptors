"""Negative controls for project and release-state checks."""
from copy import deepcopy
from datetime import date, timedelta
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

    def test_local_output_and_environment_ignores_are_required(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "--quiet", str(root)], check=True)
            ignore = Path(".gitignore").read_text(encoding="utf-8")
            (root / ".gitignore").write_text(ignore, encoding="utf-8")
            verify_ignores(root)
            for rule in ("**/Properties/launchSettings.json", "coverage/", "*.nupkg", "*.snupkg", ".env.*"):
                with self.subTest(rule=rule):
                    (root / ".gitignore").write_text(ignore.replace(f"{rule}\n", ""), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        verify_ignores(root)

    def test_release_state(self):
        preamble = "# Changelog\n\nThis file records user-visible package changes.\n\n## [Unreleased]\n\n"
        heading = "## [0.1.0] - 2026-11-30"
        entry = f"{heading}\n\n### Added\n\n- Decode owner SIDs.\n- Preserve raw fields\n  for inspection.\n"
        final = preamble + entry
        self.assertFalse(verify_release("0.1.0", final, tag="v0.1.0"))
        self.assertFalse(verify_release("0.1.0", final))
        self.assertFalse(verify_release("0.1.0", preamble + "### Changed\n\n- Future feature.\n\n" + entry,
                                        tag="v0.1.0"))
        planned = final.replace("2026-11-30", "Planned")
        self.assertTrue(verify_release("0.1.0", planned))
        future = (date.today() + timedelta(days=1)).isoformat()
        for bad in (
            planned, entry, preamble, final.replace("2026-11-30", "2026-11-31"),
            final.replace("2026-11-30", future), final.replace("0.1.0", "0.1.1"),
            final.replace("## [Unreleased]", ""), final.replace("This file records user-visible package changes.", ""),
            final + "\n" + entry, final.replace(heading, "#" + heading),
            final.replace("Added", "Fixed"), final + "\n### Changed\n\n- Revise the supported types.\n",
            final.replace("- Decode", "Decode"), final.replace("### Added", "### Added\n\n### Added"),
        ):
            with self.subTest(changelog=bad), self.assertRaises(ValueError):
                verify_release("0.1.0", bad, tag="v0.1.0")
        for wording in ("now", "no longer", "previously", "formerly", "used to", "fixed", "fixes", "corrected",
                        "resolved", "addressed", "this removes", "this fixes", "changed from",
                        "planned", "not yet published", "unreleased", "TBD", "no\n  longer"):
            with self.subTest(wording=wording), self.assertRaisesRegex(ValueError, "pre-release transition"):
                verify_release("0.1.0", final.replace("Decode", f"Decode {wording}"), tag="v0.1.0")
        for tag in ("", "0.1.0", "v0.1.1", "v0.1.0-rc"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                verify_release("0.1.0", final, tag=tag)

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
