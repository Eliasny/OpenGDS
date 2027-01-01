# Gap 19: what a sender does with its own message limit

**Status (2027-01-01):** found when OpenGDS set the message limits of its server and clients. Seen on the pinned v1.5.11 with a server and a client of the library alone. It has not been searched upstream yet; do that before posting. Elias posts it (O5).

**Patch:** none, and nothing is carried. OpenGDS cuts large answers of its own (`docs/opengdsd.md`) so that they do not reach the limit.

## What the spec says

- OPC 10000-6 §7.1.2.3, Table 74 (Hello), MaxMessageSize is "The maximum size for any response Message.", and "the Server shall return an Error Message with a Bad_ResponseTooLarge error if a response Message exceeds this value". "If MessageChunks have already been sent the Server shall abort the Message as described in 6.7.3."
- §7.1.2.4, Table 75 (Acknowledge), MaxMessageSize: "If a request Message exceeds this value the Client shall report a Bad_RequestTooLarge error to the application."
- §6.7.3: "the sender shall send a final MessageChunk to the receiver that tells the receiver that an error occurred", and the receiver "shall ignore the Message but shall not close the SecureChannel."

## What the library does

- A sender checks the limits it was configured with (`adjustCheckMessageLimitsSym`, src/ua_securechannel.c), not the ones the peer announced, which are stored and not used. A server without limits of its own therefore sends a client more than the client said it takes; one with limits holds them against every client.
- When an answer passes the limit after chunks have gone out, no abort chunk is sent (`UA_MessageContext_abort` only frees the buffer). For a service answer the server then sends an Error message and closes the connection. For a Publish answer the result is ignored (src/server/ua_subscription.c): the connection stays, the client keeps the chunks it received, and they count against its limit, so a later answer of several chunks can make it close the SecureChannel.
- A client whose request passes its own limit returns Bad_ResponseTooLarge, not Bad_RequestTooLarge, and closes the SecureChannel.

## Draft issue

> **Message limits: the sender uses its own, and sends no abort chunk**
>
> `adjustCheckMessageLimitsSym` checks a message being sent against `localMaxMessageSize` and `localMaxChunkCount`; the peer's `remoteMaxMessageSize` and `remoteMaxChunkCount` are not looked at. When the check fails after chunks have been sent, no abort chunk (OPC 10000-6 §6.7.3) follows. A Publish response that passes the limit is then silently dropped while the client holds its chunks, which count against the client's own limit until it closes the SecureChannel. A client over its limit gets Bad_ResponseTooLarge for a request (§7.1.2.4 asks for Bad_RequestTooLarge).
