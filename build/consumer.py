"""Run the packed README example on each host with each actual package asset."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape, quoteattr
from zipfile import ZipFile
from contract import PACKAGE, dependency_version, output, require

VERIFY = """
var assembly = typeof(SecurityDescriptorReader).Assembly;
var target = System.Reflection.CustomAttributeExtensions.GetCustomAttribute<
    System.Runtime.Versioning.TargetFrameworkAttribute>(assembly)!.FrameworkName;
var info = System.Reflection.CustomAttributeExtensions.GetCustomAttribute<
    System.Reflection.AssemblyInformationalVersionAttribute>(assembly)!.InformationalVersion;
var fileVersion = System.Diagnostics.FileVersionInfo.GetVersionInfo(assembly.Location).FileVersion;
var actualProduct = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
    File.ReadAllBytes(assembly.Location)));
var telemetry = System.Reflection.Assembly.Load("KeelMatrix.Telemetry");
var actualTelemetry = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
    File.ReadAllBytes(telemetry.Location)));
var error = SecurityDescriptorReader.Read(bytes[..^1]).Error;

if (Environment.Version.ToString() != args[0] || target != args[1] || actualProduct != args[2] ||
    actualTelemetry != args[3] || info != args[4] || fileVersion != args[5] ||
    assembly.GetName().Version?.ToString() != args[5] ||
    result.Value.Owner?.ToString() != "S-1-5-18" || result.Value.Dacl.Presence != AclPresence.Absent ||
    error is not { Code: SecurityDescriptorReadErrorCode.TruncatedSid, ByteOffset: 20, AceIndex: null } ||
    Environment.GetEnvironmentVariable("KEELMATRIX_NO_TELEMETRY") != "1")
    throw new InvalidOperationException($"Consumer identity or behavior mismatch: {Environment.Version}, {target}.");

Console.WriteLine($"Host {Environment.Version}, asset {target}, package assembly SHA-256 {actualProduct}");
"""


def config(root, feed):
    document = ET.Element("configuration")
    sources = ET.SubElement(document, "packageSources")
    ET.SubElement(sources, "clear")
    mappings = ET.SubElement(document, "packageSourceMapping")
    for key, location, pattern in (
        ("candidate", str(feed), PACKAGE),
        ("nuget.org", "https://api.nuget.org/v3/index.json", "*"),
    ):
        ET.SubElement(sources, "add", key=key, value=location)
        ET.SubElement(ET.SubElement(mappings, "packageSource", key=key), "package", pattern=pattern)
    audit = ET.SubElement(document, "auditSources")
    ET.SubElement(audit, "clear")
    ET.SubElement(audit, "add", key="nuget.org", value="https://api.nuget.org/v3/index.json")
    ET.ElementTree(document).write(root / "NuGet.Config", encoding="utf-8", xml_declaration=True)


def project(path, asset, *, exe=False, references=""):
    path.write_text(f"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>{asset}</TargetFramework>
    <OutputType>{"Exe" if exe else "Library"}</OutputType>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <NuGetAuditMode>all</NuGetAuditMode>
  </PropertyGroup>
  <ItemGroup>{references}</ItemGroup>
</Project>
""", encoding="utf-8")


def run(root, environment, *args):
    process = subprocess.run(["dotnet", *args], cwd=root, env=environment, text=True, capture_output=True)
    print(process.stdout, end="", flush=True)
    if process.returncode:
        print(process.stderr, end="", file=sys.stderr)
        process.check_returncode()


def restore(root, environment):
    run(root, environment, "restore", "--configfile", str(root.parent / "NuGet.Config"))
    return json.loads((root / "obj/project.assets.json").read_text(encoding="utf-8"))


def runtime_assets(graph):
    target, = graph["targets"].values()
    return {
        library: [path for path in metadata.get("runtime", {}) if path.endswith(".dll")]
        for library, metadata in target.items()
    }


def asset_path(assets, prefix, framework):
    paths = [path for name, files in assets.items() if name.casefold().startswith(prefix.casefold() + "/")
             for path in files if path.startswith(f"lib/{framework}/")]
    require(len(paths) == 1, f"Expected one {prefix} {framework} runtime asset in the restored graph")
    return paths[0]


def digest(data):
    return hashlib.sha256(data).hexdigest().upper()


def main():
    feed = Path(sys.argv[1]).resolve()
    hosts = sys.argv[2:] or ["10.0.16", "11.0.1"]
    candidate, = feed.glob("*.nupkg")
    version = candidate.name.removeprefix(PACKAGE + ".").removesuffix(".nupkg")
    package_bytes = candidate.read_bytes()
    commit = output("git", "rev-parse", "HEAD")
    with ZipFile(candidate) as archive:
        example, = re.findall(r"(?ms)^\x60{3}csharp\n(.*?)^\x60{3}", archive.read("README.md").decode())
        product_hashes = {tfm: digest(archive.read(f"lib/{tfm}/{PACKAGE}.dll")) for tfm in ("net8.0", "netstandard2.0")}

    package_reference = f'<PackageReference Include="{PACKAGE}" Version="[{version}]" />'
    telemetry = dependency_version().strip("[]")
    with tempfile.TemporaryDirectory(prefix="securitydescriptors-consumer-") as scope:
        root = Path(scope).resolve()
        cache = root / "packages"
        env = dict(os.environ, NUGET_PACKAGES=str(cache), KEELMATRIX_NO_TELEMETRY="1",
                   DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_ROLL_FORWARD="LatestPatch")
        config(root, feed)
        shutil.copyfile("global.json", root / "global.json")

        # Use the runtime DLLs selected by a .NET Standard restore in a runnable host.
        # A modern restore of this package selects its net8.0 asset.
        selector = root / "standard"
        selector.mkdir()
        project(selector / "Selector.csproj", "netstandard2.0", references=package_reference)
        standard = runtime_assets(restore(selector, env))
        asset_path(standard, PACKAGE, "netstandard2.0")
        asset_path(standard, "KeelMatrix.Telemetry", "netstandard2.0")
        require(any(name.casefold().startswith("system.text.json/") for name in standard),
                "The .NET Standard restore did not resolve the Telemetry dependency graph")
        standard_refs = "\n".join(
            f'<Reference Include={quoteattr(Path(file).stem)}><HintPath>{escape(str(cache / library.casefold() / file))}</HintPath>'
            "<Private>true</Private></Reference>"
            for library, files in standard.items() for file in files
        )

        for host in hosts:
            major = host.split(".")[0]
            for tfm, target in (("net8.0", ".NETCoreApp,Version=v8.0"), ("netstandard2.0", ".NETStandard,Version=v2.0")):
                app = root / f"net{major}-{tfm}"
                app.mkdir()
                project(app / "Consumer.csproj", f"net{major}.0", exe=True,
                        references=package_reference if tfm == "net8.0" else standard_refs)
                (app / "Program.cs").write_text(example + VERIFY, encoding="utf-8")
                graph = runtime_assets(restore(app, env))
                if tfm == "net8.0":
                    asset_path(graph, PACKAGE, tfm)
                    asset_path(graph, "KeelMatrix.Telemetry", tfm)
                installed = cache / PACKAGE.lower() / version / candidate.name.lower()
                require(installed.read_bytes() == package_bytes, "Consumer restored different package bytes")
                telemetry_asset = cache / "keelmatrix.telemetry" / telemetry / "lib" / tfm / "KeelMatrix.Telemetry.dll"
                run(app, env, "run", "-c", "Release", "--no-restore", "--", host, target,
                    product_hashes[tfm], digest(telemetry_asset.read_bytes()), f"{version}+{commit}", f"{version}.0")


if __name__ == "__main__":
    main()
