# Privacy policy

KeelMatrix.SecurityDescriptors reads security descriptors locally. A complete successful read can request separate activation and weekly heartbeat signals through KeelMatrix.Telemetry. Failed reads and assembly loading do not request signals. The shared client handles opt-out, identity, deduplication, retries and delivery. Delivery does not affect the read result.

When enabled, the shared client may send anonymous usage data over HTTPS and store per-user anonymous identity, delivery queue and deduplication data locally. The package supplies its product identifier and version context. It sends no descriptor bytes, SIDs, GUIDs, masks, names or parse errors.

Set `KEELMATRIX_NO_TELEMETRY=1` in the process environment before the first successful read to disable telemetry. The shared package also recognizes `DOTNET_CLI_TELEMETRY_OPTOUT`, `DO_NOT_TRACK` and repo-local opt-out settings. See the [released Telemetry privacy policy](https://github.com/KeelMatrix/Telemetry/blob/5b580fcbdb25c900a2d9d1aaee621ef4e89904c1/PRIVACY.md) for precedence, transmitted fields, delivery and retention.
