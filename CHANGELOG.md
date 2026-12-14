# Changelog

This changelog records user-visible changes to KeelMatrix.SecurityDescriptors.

## [Unreleased]

## [0.1.0] - Planned

### Added

- Decode revision-1 self-relative Windows security descriptors into immutable owner, group, SACL and DACL records.
- Decode common and object allow, deny and audit entries, preserve opaque bodies, and require ACL revision 4 for recognized object-specific types, including object callbacks.
- Return stable, slice-relative errors for unsupported and malformed data. Bound reads by descriptor size and aggregate entry count.
- Ship `net8.0` and `netstandard2.0` assets with best-effort, opt-out usage telemetry through `KeelMatrix.Telemetry` 0.1.2 after complete successful reads.
