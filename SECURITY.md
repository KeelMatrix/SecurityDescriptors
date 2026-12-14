# Security policy

Report suspected vulnerabilities privately through [GitHub security advisories](https://github.com/KeelMatrix/SecurityDescriptors/security/advisories/new) or email **keelmatrix@gmail.com**. Include the package version, operating system and runtime, an explanation of the impact, and a minimal synthetic reproduction if possible. Remove real descriptors and identifiers before sharing examples.

We prioritize fixes for the latest released package line on supported patched .NET hosts. See the [README](README.md#compatibility) for the support matrix.

The reader handles bounded, caller-supplied slices. Invalid arguments throw, and unsupported or malformed data returns a typed error with a slice-relative location. The caller controls the origin of the bytes and must keep them unchanged during a read. Use the results for inspection. ACL presence, overlaps and opaque entries do not establish Windows acceptance or access rights. See the [privacy policy](PRIVACY.md) for usage telemetry.
