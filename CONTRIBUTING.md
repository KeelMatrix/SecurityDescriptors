# Contributing

## Before you begin

Use the .NET SDK selected by `global.json`, the .NET 10 and 11 runtime patches listed in `build/validate.ps1`, PowerShell 7, and Python 3.9 or later. Use synthetic descriptors in issues and tests. Follow the private reporting instructions in [SECURITY.md](SECURITY.md) for vulnerabilities.

## Make changes

Keep the contract and tests aligned with [the supported format and limits](README.md#format-and-limits). The shipping project uses `PublicAPI.Shipped.txt` and `PublicAPI.Unshipped.txt` to check both target assets. For an intentional API addition, record the exact analyzer signature in `PublicAPI.Unshipped.txt`, update the XML documentation and user examples as applicable, and build both target frameworks. Move new signatures to `PublicAPI.Shipped.txt` when preparing the release that first ships them.

## Validate from the repository root

Set `KEELMATRIX_NO_TELEMETRY=1` and `DOTNET_CLI_TELEMETRY_OPTOUT=1` before running development commands. For a focused parser check, run `dotnet test --filter FullyQualifiedName~ReaderTests`.

- Before the root `icon.png` is available, run `pwsh -NoProfile -File build/validate.ps1 -PreBrand`. The validated archives go to `artifacts/pre-brand`.
- With the root icon in place, run `pwsh -NoProfile -File build/validate.ps1`. The validated archives go to `artifacts/packages`. Ordinary pack requires the icon.
- Before repeating either mode, move its previous output directory or remove it after saving any archives you need. The validator requires a fresh output directory. The clean consumer uses a disposable directory and a separate package cache. To use a different writable temporary root, set `TMPDIR` before running validation.

GitHub Actions runs branded validation on every push to `main`, including icon and release-finalization commits. For a hosted check before the root icon is available, run **Validate package** manually with `pre_brand` enabled. Manual runs use branded validation by default.

For release preparation, validate the finalized changelog and READMEs locally with `python build/contract.py --tag v0.1.0`. A tag is unnecessary for this check. The separate release workflow starts only on version tag pushes (`v*`), runs the same contract check and validates the actual packed README before publication.

## Submit a pull request

Describe the behavior change and the validation you ran. Include synthetic test coverage for any new format boundary and the package checks for changes to shipping content.
