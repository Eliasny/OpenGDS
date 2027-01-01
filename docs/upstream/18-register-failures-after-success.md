# RegisterServer2 that succeeded is followed by failures in the log

**Status (2027-01-01):** not yet searched upstream. No patch. Seen on v1.5.11 with the carried patches.

## What happens

`UA_Server_registerDiscovery` and `UA_Server_deregisterDiscovery` with a client configuration for SignAndEncrypt log `RegisterServer2 succeeded` and then, for the same call, `Could not connect to the Discovery server with error BadInvalidState`, `RegisterServer2 failed with statuscode BadSecureChannelClosed` and `RegisterServer failed with statuscode ...`. The registration is there.

By the source (`src/server/ua_discovery.c`), `discoveryClientStateCallback` sends the request each time it is called with the channel open and a good status, also while the session is still being activated, and nothing notes that a request is out. The first answer closes the channel, and the rest fails.

## What it should do

Send one request for a call, and log the outcome once.

## In OpenGDS

`integration_sdk_pair` waits for the success line and ignores what follows.
