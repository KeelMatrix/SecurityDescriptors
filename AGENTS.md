# Working in this repository

The portable library is in `src/KeelMatrix.SecurityDescriptors`. Start with the reader and decoder when changing the admitted binary format. The public API baseline sits beside the shipping project. Synthetic fixtures and behavioral tests are in `tests/KeelMatrix.SecurityDescriptors.Tests`. The package and consumer checks are in `build`.

Set `KEELMATRIX_NO_TELEMETRY=1` and `DOTNET_CLI_TELEMETRY_OPTOUT=1` for development and validation. Focus format changes with `dotnet test --filter FullyQualifiedName~ReaderTests`. Follow [CONTRIBUTING.md](CONTRIBUTING.md#validate-from-the-repository-root) for pre-icon and branded repository validation. Review both assets, package contents and the isolated consumer before proposing release changes.

Keep decoding slice-relative, bounded, and independent of caller memory. Preserve absent, null and present ACLs and retain unknown ACE bodies. When the public contract changes, update the API baseline, XML documentation, READMEs, affected policy documentation and tests together.
