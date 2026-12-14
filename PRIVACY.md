# Privacy

KeelMatrix.SecurityDescriptors reads security descriptors locally. On the first complete successful read, the package creates one cached KeelMatrix.Telemetry client. Each complete successful read through either overload requests activation and heartbeat from that client. Assembly loading, invalid arguments, and empty, malformed or unsupported input that fails decoding make no requests. Telemetry availability and opt-out do not affect the read result.

The package supplies its product identifier and version context. It sends no descriptor bytes, SIDs, GUIDs, masks, names or parse errors. When enabled, the shared client may send anonymous usage data over HTTPS and store anonymous identity, queue and deduplication data locally. It owns signal cadence, opt-out, retries and delivery.

Set `KEELMATRIX_NO_TELEMETRY=1` in the process environment before the first successful read. For concurrent callers, set it before any call can succeed. The shared client checks process opt-out during construction and also supports repo-local settings. See the [KeelMatrix.Telemetry 0.1.2 privacy policy](https://github.com/KeelMatrix/Telemetry/blob/78786f1e612663d7376f9ea254940a4ff0e457be/PRIVACY.md) for configuration precedence, payload, delivery, storage and retention.
