# Changelog

## [0.1.0] - Planned

### Added

- Decode revision-1 self-relative Windows security descriptors into immutable owner, group, SACL and DACL records.
- Decode common and object allow, deny and audit entries. Preserve the original bodies of all entries, including opaque forms.
- Return stable, slice-relative errors for unsupported and malformed data. Bound reads by descriptor size and aggregate entry count.
- Include `net8.0` and `netstandard2.0` assets and best-effort opt-out usage telemetry after successful reads.
