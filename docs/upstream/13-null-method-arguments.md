# Gap 13: an empty Variant is refused as a null Method argument

**Status (2026-12-24):** present on our pinned v1.5.11. It has not been searched upstream yet; do that before posting. Elias posts it (O5).

**Patch:** [patches/v1.5.11/0012-null-method-arguments.patch](patches/v1.5.11/0012-null-method-arguments.patch). It is authored by Elias (O4) and is **carried** on our build.

## What the spec requires

OPC 10000-6 §5.1.9: a null value in a Variant may differ from a null value of a type that has one, and "applications shall not rely on this distinction". OPC 10000-6 §5.1.2, Table 1, gives the built-in types with a null value: String, DateTime, Guid, ByteString, XmlElement, NodeId, ExpandedNodeId, QualifiedName, LocalizedText, ExtensionObject, DataValue, Variant and DiagnosticInfo; and the default of all arrays is null.

## What goes wrong

The Call service answers Bad_InvalidArgument, with Bad_TypeMismatch for the argument, when a client sends a null argument as an empty Variant.

## The patch

`checkAdjustArguments` (src/server/ua_services_method.c) replaces an empty Variant before the type check, where the argument's DataType is not BaseDataType:

- a scalar argument whose DataType is, or derives from, String, DateTime, Guid, ByteString, XmlElement, NodeId, ExpandedNodeId, QualifiedName or LocalizedText gets a zeroed value;
- an argument whose ValueRank asks for an array (0 or more) gets an empty array of the type, also for structures.

Everything else is checked as before: numbers, Boolean, StatusCode, enumerations, structures, DataValue and DiagnosticInfo as scalars, BaseDataType, and the ValueRanks -2 and -3. Arrays of an abstract DataType that has no layout of its own (for example Number) are also unchanged. The values are static and are not freed; a callback sees what it sees when a client sends the typed null. The library's own callbacks only read their input.

## Tests

`tests/unit/test_library_patches.c`: a Method with a scalar and an array of each type, called with empty Variants and then with typed nulls; scalars without a null value are refused; the library's own Methods of the ServerConfiguration and the TrustList, GetMonitoredItems, ResendData and Acknowledge answer. Without the patch the first call fails.

## Draft issue

> **Call: an empty Variant is rejected where the argument has a null value**
>
> A client may send a null String, ByteString, NodeId or array argument as an empty Variant. OPC 10000-6 §5.1.9 says applications shall not rely on the difference to a typed null. `checkAdjustArguments` answers Bad_TypeMismatch.

## Draft pull request

> **fix(server): take an empty Variant for a null Method argument**
>
> Replaces an empty Variant by the null value of the argument's type (nullable scalars, arrays) before the type check. Scalars without a null value are still rejected.
