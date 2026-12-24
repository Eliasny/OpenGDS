# Gap 16: Browse lists nodes the session may not browse

**Status (2026-12-24):** found when the approval dialogs were to be hidden from sessions without their two Roles. The gap is present on our pinned v1.5.11. It has not been searched upstream yet; do that before posting. Elias posts it (O5).

**Patch:** [patches/v1.5.11/0014-access-control-browse-targets.patch](patches/v1.5.11/0014-access-control-browse-targets.patch). It is authored by Elias (O4) and is **carried** on our build.

## What the spec requires

OPC 10000-3 §8.55 (PermissionType): the Browse bit decides whether a Role may see the references to and from a node.

## What goes wrong

`Operation_Browse` (src/server/ua_services_view.c) asks `UA_AccessControl.allowBrowseNode` about the node that is browsed. `browseReferencTargetCallback` asks nothing about the targets it lists. A node a session is denied is therefore still listed under its parent and under its TypeDefinition, with its NodeId, BrowseName and DisplayName. `TranslateBrowsePathsToNodeIds` and the Read service already apply the callback.

## The fix

`browseReferencTargetCallback` asks `allowBrowseNode` for each target and leaves a refused one out. The default callback allows every node, so nothing changes for a server without its own.

OpenGDS refuses the dialogs of waiting approval requests to sessions without SecurityAdmin or RegistrationAuthorityAdmin (`gds_access.c`). `tests/unit/test_approval_audit.c` covers Browse, TranslateBrowsePathsToNodeIds and Read.

## Draft issue

> **Browse lists nodes that allowBrowseNode refuses**
>
> `UA_AccessControl.allowBrowseNode` is asked about the node that is browsed, but not about the targets listed in the result. A node a session is denied still appears among the references of its parent and of its TypeDefinition, with its NodeId, BrowseName and DisplayName, while TranslateBrowsePathsToNodeIds and Read leave it out or refuse it. The Browse permission of OPC 10000-3 §8.55 also covers the references that lead to a node.

## Draft pull request

> **fix(server): Browse lists no target the session may not browse**
>
> `browseReferencTargetCallback` asks `allowBrowseNode` for each target, after the reference and node class filters and before maxReferences, and leaves a refused one out. The admin session is not asked. The default callback allows every node, so a server without its own sees no change. A server with its own callback is now asked once more for every listed target.
>
> Tested in our server, whose callback refuses some nodes to some sessions: Browse from the parent and inverse from the TypeDefinition, TranslateBrowsePathsToNodeIds and Read, as sessions that may and may not see the nodes.
