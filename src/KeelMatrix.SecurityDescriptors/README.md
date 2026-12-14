# KeelMatrix.SecurityDescriptors

Decode self-relative Windows security descriptors into owner, group and ordered access-control records on .NET without Windows APIs.

## Install

```console
dotnet add package KeelMatrix.SecurityDescriptors --version 0.1.0
```

## Quick start

Pass the bytes your application already has. This synthetic descriptor has owner `S-1-5-18` and absent ACLs.

```csharp
using KeelMatrix.SecurityDescriptors;

byte[] bytes = {
    1, 0, 0, 128, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0
};
var result = SecurityDescriptorReader.Read(bytes);
Console.WriteLine(result.Value.Owner); // S-1-5-18
Console.WriteLine(result.Value.Dacl.Presence); // Absent
```

For real input, check `IsSuccess` before accessing `Value`. `Read(bytes, offset, count)` reads a slice with slice-relative data errors.

Each read defaults to 1,048,576 bytes and 4,096 entries across both ACLs. `SecurityDescriptorReadOptions` can lower those limits. Keep input bytes unchanged during the call. Use records for inspection and rely on your authorization system for access decisions.

A complete successful read requests best-effort usage telemetry. Set `KEELMATRIX_NO_TELEMETRY=1` before the first successful read to opt out.

- [Supported formats and error behavior](https://github.com/KeelMatrix/SecurityDescriptors#format-and-limits)
- [Runtime and platform support](https://github.com/KeelMatrix/SecurityDescriptors#compatibility)
- [Privacy policy](https://github.com/KeelMatrix/SecurityDescriptors/blob/main/PRIVACY.md)
- [Private vulnerability reporting](https://github.com/KeelMatrix/SecurityDescriptors/blob/main/SECURITY.md#reporting-a-vulnerability)
