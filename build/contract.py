"""Verify evaluated project metadata, release documents and the produced archives."""
import argparse
from datetime import date
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import xml.etree.ElementTree as ET
from zipfile import ZipFile

PACKAGE = "KeelMatrix.SecurityDescriptors"
PROJECT = f"src/{PACKAGE}/{PACKAGE}.csproj"
URL = "https://github.com/KeelMatrix/SecurityDescriptors"
FRAMEWORKS = ("net8.0", "netstandard2.0")
NOTICES = {"LICENSE", "PRIVACY.md", "SECURITY.md", "THIRD-PARTY-NOTICES.md"}
README_MARKERS = (
    r"(?im)^\s*>\s*\[!IMPORTANT\]",
    r"(?i)Status[-: ]+Unreleased",
    r"(?im)^##\s+Installation\s*\(Coming Soon\)",
)
IGNORE_PROBES = (
    ".vs/cache.db", ".vscode/settings.json", ".idea/index.xml", "src/samples/demo.csproj.user",
    "sample.suo", "src/samples/demo.userprefs", "tests/TestResults/attempt.trx", "runner.log",
    "src/samples/Properties/launchSettings.json",
    "artifacts/pre-brand/package.nupkg", "src/bin/product.dll", "src/obj/project.assets.json",
    "Example.nupkg", "packages/Example.nupkg", "Example.snupkg", "local-feed/Example.snupkg",
    "coverage/index.html", "tests/coverage/index.html", ".coverage.unit", "tests/results.coverage",
    "coverage.xml", "tests/results.coveragexml",
    "coverage.cobertura.xml", "tests/coverage.opencover.xml", "tests/coverage.json", "tests/lcov.info",
    ".env", ".env.local", ".env.production", "samples/.env.test.local", "samples/keelmatrix.telemetry.json",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def output(*command):
    return subprocess.check_output(command, text=True, encoding="utf-8").strip()


def version_from_source(props):
    version = props["PackageVersion"]
    require(re.fullmatch(r"\d+\.\d+\.\d+", version), "Expected a suffix-free package version")
    require(props["Version"] == version, "Version and PackageVersion disagree")
    require(props["AssemblyVersion"] == props["FileVersion"] == f"{version}.0", "Assembly versions disagree")
    return version


def verify_manifest(manifest, projects):
    require(set(manifest) == {"schemaVersion", "packages"} and type(manifest["schemaVersion"]) is int
            and manifest["schemaVersion"] == 1, "Invalid classification manifest")
    packages = manifest["packages"]
    require(set(packages) == set(projects), "Classification coverage differs from the packable package graph")
    primary_count = 0
    for package, props in projects.items():
        entry = packages[package]
        require(set(entry) == {"visibility", "role"}, f"Invalid classification fields for {package}")
        require(entry["visibility"] in {"public-product", "internal-package"}
                and entry["role"] in {"primary", "secondary"}, f"Invalid classification for {package}")
        sentinels = [tag for tag in re.split(r"[;\s]+", props["PackageTags"]) if tag.startswith("keelmatrix-")]
        require(sorted(sentinels) == sorted([f'keelmatrix-{entry["visibility"]}', f'keelmatrix-{entry["role"]}']),
                f"Missing, duplicate or contradictory classification tags for {package}")
        require(props["PackageProjectUrl"] == props["RepositoryUrl"] == URL and props["RepositoryType"] == "git",
                f"Incorrect source metadata for {package}")
        primary_count += entry["role"] == "primary" and entry["visibility"] == "public-product"
    require(primary_count == 1, "Expected one public primary package")


def unique_keys(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, f"Duplicate manifest key: {name}")
        result[name] = value
    return result


def verify_ignores(checkout):
    result = subprocess.run(["git", "check-ignore", "--no-index", "--", *IGNORE_PROBES], cwd=checkout,
                            text=True, stdout=subprocess.PIPE, check=False)
    require(result.returncode in (0, 1), f"git check-ignore exited with code {result.returncode}")
    visible = set(IGNORE_PROBES) - set(result.stdout.splitlines())
    require(not visible, f"Local files visible to Git: {', '.join(sorted(visible))}")


def verify_readme(text, version, *, unreleased):
    markers = [bool(re.search(marker, text)) for marker in README_MARKERS]
    require(all(markers) if unreleased else not any(markers), "README release-status markers disagree with release state")
    if not unreleased:
        require(re.search(r"(?m)^## Install\s*$", text), "Expected an Install heading")
    commands = re.findall(rf"(?m)^dotnet add package {re.escape(PACKAGE)} --version (\S+)$", text)
    require(commands == [version], "README install command disagrees with the package version")


def verify_release(version, changelog, *, tag=None):
    if tag is not None:
        require(tag == f"v{version}", "Tag and package version disagree")

    sections = re.split(r"(?m)^ {0,3}##[ \t]+", changelog.strip())
    require(len(sections) == 3, "Expected an Unreleased section followed by one first-version section")
    preamble, unreleased, target = sections
    title, _, purpose = preamble.strip().partition("\n\n")
    require(title == "# Changelog" and purpose and not re.search(r"(?m)^ {0,3}#", purpose),
            "Expected a Changelog title and purpose paragraph")
    require(unreleased.split("\n", 1)[0].rstrip() == "[Unreleased]",
            "Expected an Unreleased heading ahead of the first version")
    require(not re.search(r"(?m)^ {0,3}#{3,6}[ \t]+\[\d", unreleased),
            "Release version headings must be separate from Unreleased")

    heading, _, body = target.partition("\n")
    match = re.fullmatch(rf"\[{re.escape(version)}\] - (Planned|\d{{4}}-\d{{2}}-\d{{2}})", heading)
    require(match, "Expected the first package version with its planned label or release date")
    category, _, changes = body.strip().partition("\n")
    lines = [line for line in changes.splitlines() if line.strip()]
    require(category == "### Added" and lines and re.match(r"- \S", lines[0])
            and all(re.fullmatch(r"- \S.*| {2,}[^#\s].*", line) for line in lines),
            "First release needs one Added section with change bullets")
    if match[1] == "Planned":
        require(tag is None, "A planned changelog entry cannot be tagged")
        return True

    release_date = date.fromisoformat(match[1])
    require(release_date <= date.today(), "Changelog date is in the future")
    transition_words = (r"now|no longer|previously|formerly|used to|fixed|fixes|corrected|resolved|addressed|"
                        r"this removes|this fixes|changed from|planned|not yet published|unreleased|tbd")
    require(not re.search(rf"\b({transition_words})\b", " ".join(changes.split()), re.I),
            "Changelog contains pre-release transition wording")
    return False


def evaluated_projects():
    props = ("IsPackable,PackageId,Version,PackageVersion,PackageTags,PackageProjectUrl,RepositoryUrl,RepositoryType,"
             "TargetFrameworks,AssemblyVersion,FileVersion,Authors,PackageIcon,PackageReadmeFile,"
             "PackageLicenseExpression,IncludeSymbols,SymbolPackageFormat,Description")
    paths = output("git", "ls-files", "--cached", "--others", "--exclude-standard", "--", "*.csproj").splitlines()
    projects = {}
    for path in paths:
        values = json.loads(output("dotnet", "msbuild", path, "-nologo", f"-getProperty:{props}"))["Properties"]
        if values["IsPackable"].lower() != "true":
            continue
        require(values["PackageId"] not in projects, f"Duplicate packable package ID in {path}")
        require(path == PROJECT, f"Unexpected packable project: {path}")
        projects[values["PackageId"]] = values
    return projects


def read_nuspec(archive):
    root = ET.fromstring(archive.read(f"{PACKAGE}.nuspec"))
    for node in root.iter():
        node.tag = node.tag.split("}")[-1]
    return root.find("metadata")


def dependency_version():
    packages = ET.parse("Directory.Packages.props").findall("./ItemGroup/PackageVersion")
    return next(item.attrib["Version"] for item in packages if item.attrib["Include"] == "KeelMatrix.Telemetry")


def verify_package(archive, props, version, commit, pre_brand, *, symbols=False):
    entries = archive.namelist()
    require(len(entries) == len(set(entries)), "Archive contains duplicate names")
    infra = {"[Content_Types].xml", "_rels/.rels", f"{PACKAGE}.nuspec"}
    core = [name for name in entries if re.fullmatch(r"package/services/metadata/core-properties/[^/]+\.psmdcp", name)]
    require(len(core) == 1, "Expected one NuGet package core properties file")
    infra.update(core)

    extension = "pdb" if symbols else "dll"
    files = {f"lib/{tfm}/{PACKAGE}.{extension}" for tfm in FRAMEWORKS}
    if not symbols:
        files.update({f"lib/{tfm}/{PACKAGE}.xml" for tfm in FRAMEWORKS})
        files.update(NOTICES | {"README.md"})
        if not pre_brand:
            files.add("icon.png")
    require(set(entries) == files | infra, f"Unexpected archive entries: {sorted(set(entries) ^ (files | infra))}")

    nuspec = read_nuspec(archive)
    for name, expected in {"id": PACKAGE, "version": version,
                           "description": props["Description"], "projectUrl": URL}.items():
        require(nuspec.findtext(name) == expected, f"Nuspec {name} disagrees with evaluated metadata")
    if symbols:
        kinds = [node.get("name") for node in nuspec.findall("./packageTypes/packageType")]
        require(kinds == ["SymbolsPackage"], "Expected a NuGet symbol package")
    else:
        require(nuspec.findtext("authors") == props["Authors"], "Nuspec authors disagree with the project")
        require(nuspec.findtext("license") == "MIT" and nuspec.find("license").get("type") == "expression",
                "Expected MIT license expression")
        require(nuspec.findtext("readme") == "README.md", "Nuspec README path disagrees")
        require(nuspec.findtext("icon") == (None if pre_brand else "icon.png"), "Nuspec icon path disagrees")
    require(re.split(r"[;\s]+", nuspec.findtext("tags")) == re.split(r"[;\s]+", props["PackageTags"]),
            "Nuspec tags disagree with evaluated project")
    repository = nuspec.find("repository").attrib
    require(repository.get("url") == URL and repository.get("type") == "git" and repository.get("commit") == commit,
            "Nuspec repository identity disagrees with HEAD")

    groups = nuspec.findall("./dependencies/group")
    actual = {group.get("targetFramework"): [(dependency.get("id"), dependency.get("version"))
                                              for dependency in group.findall("dependency")] for group in groups}
    require(len(groups) == 2 and set(actual) == {"net8.0", ".NETStandard2.0"}, "Incorrect dependency groups")
    expected = [("KeelMatrix.Telemetry", dependency_version())]
    def normalize(deps):
        return [(package, re.sub(r"^\[([^,]+),\s*\1\]$", r"[\1]", version_range))
                for package, version_range in deps]
    require(all(normalize(deps) == expected for deps in actual.values()), "Incorrect runtime dependencies or ranges")

    if symbols:
        for file in files:
            pdb = archive.read(file)
            require(pdb.startswith(b"BSJB") and f"/{commit}/".encode() in pdb and b'"documents"' in pdb,
                    f"Missing portable SourceLink symbols for {file}")
        return

    readme = archive.read("README.md")
    require(readme == Path(PROJECT).with_name("README.md").read_bytes(), "Packed README differs from its source")
    verify_readme(readme.decode(), version, unreleased=False)
    for notice in NOTICES:
        require(archive.read(notice) == Path(notice).read_bytes(), f"Packed {notice} differs from its source")
    for tfm in FRAMEWORKS:
        xml = ET.fromstring(archive.read(f"lib/{tfm}/{PACKAGE}.xml"))
        require(xml.findtext("assembly/name") == PACKAGE and xml.find("members/member") is not None,
                f"Missing public XML documentation for {tfm}")
    if not pre_brand:
        icon = Path("icon.png").read_bytes()
        require(icon.startswith(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR")
                and struct.unpack(">II", icon[16:24]) == (512, 512) and len(icon) <= 200_000,
                "Repository icon must be a 512×512 PNG of at most 200 KB")
        require(hashlib.sha256(archive.read("icon.png")).digest() == hashlib.sha256(icon).digest(),
                "Packed icon is different from the repository file")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pre-brand", action="store_true")
    parser.add_argument("--tag")
    parser.add_argument("--packages", type=Path)
    args = parser.parse_args()
    require(not args.pre_brand or (not args.tag and not Path("icon.png").exists()),
            "Pre-brand validation applies only before the icon is available")
    projects = evaluated_projects()
    verify_manifest(json.loads(Path("keelmatrix.website.json").read_text(encoding="utf-8"), object_pairs_hook=unique_keys), projects)
    props = projects[PACKAGE]
    version = version_from_source(props)
    require(props["TargetFrameworks"].split(";") == list(FRAMEWORKS)
            and props["Authors"] == "KeelMatrix" and props["PackageIcon"] == "icon.png"
            and props["PackageReadmeFile"] == "README.md" and props["PackageLicenseExpression"] == "MIT"
            and props["IncludeSymbols"] == "true" and props["SymbolPackageFormat"] == "snupkg",
            "Unexpected target or pack metadata")
    verify_ignores(Path.cwd())
    root_readme = Path("README.md").read_text(encoding="utf-8")
    pack_readme = Path(PROJECT).with_name("README.md").read_text(encoding="utf-8")
    changelog = Path("CHANGELOG.md").read_text(encoding="utf-8")
    planned = verify_release(version, changelog, tag=args.tag)
    verify_readme(root_readme, version, unreleased=planned)
    verify_readme(pack_readme, version, unreleased=False)
    require(all(props["Description"] in readme.splitlines() for readme in (root_readme, pack_readme)),
            "README opening and package description disagree")
    if args.packages:
        commit = output("git", "rev-parse", "HEAD")
        archives = {f"{PACKAGE}.{version}.{ext}": ext == "snupkg" for ext in ("nupkg", "snupkg")}
        require({path.name for path in args.packages.iterdir()} == set(archives), "Package output set is incorrect")
        for name, symbols in archives.items():
            path = args.packages / name
            with ZipFile(path) as archive:
                verify_package(archive, props, version, commit, args.pre_brand, symbols=symbols)
            print(f"{name} SHA-256 {hashlib.sha256(path.read_bytes()).hexdigest()}")


if __name__ == "__main__":
    main()
