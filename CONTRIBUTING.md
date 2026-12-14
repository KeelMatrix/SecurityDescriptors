# Contributing

Use synthetic descriptors in issues and tests. Security reports go through the private channels in [SECURITY.md](SECURITY.md).

Run focused tests with `dotnet test --filter FullyQualifiedName~ReaderTests`. Set `KEELMATRIX_NO_TELEMETRY=1` and `DOTNET_CLI_TELEMETRY_OPTOUT=1` before running development commands. The repository validation command is `pwsh -NoProfile -File build/validate.ps1`. It uses PowerShell 7, Python 3, and the patched .NET 10 and .NET 11 SDKs.

Check the documented behavior and both target assets when changing the binary format or the public API.
