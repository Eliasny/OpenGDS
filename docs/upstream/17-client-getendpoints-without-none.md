# A default client cannot ask a server without a None endpoint for its endpoints

**Status (2027-01-01):** not yet searched upstream. No patch. Seen on v1.5.11 with the carried patches.

## What happens

A server lists no endpoint with SecurityMode None and sets `securityPolicyNoneDiscoveryOnly`, which is also what [gap 2](02-secure-policies-none-discovery.md) proposes. `UA_Client_getEndpoints` with a client from `UA_ClientConfig_setDefault` fails with Bad_IdentityTokenRejected ("No suitable endpoint found"): the client picks an endpoint while it connects, before it sends the request.

## What it should do

GetEndpoints needs no endpoint of the server (the server answers it on a None channel). A client that only asks for the endpoints should open that channel and send the request.

## In OpenGDS

A client that first sets `endpoint.securityMode = None` and the None policy URI in its configuration gets the answer. `gdsadm` and the push engine do that when they check what a device presents (`src/client/gdsc_session.c`), and `sdk_client endpoints` does (`tests/sdk/sdk_client.c`).
