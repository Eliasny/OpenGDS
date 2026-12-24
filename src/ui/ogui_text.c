/* OpenGDS frontends, shared base - error texts and alarm priorities
 * (ogui_text.h). The table is checked against open62541's names in
 * tests/ui/test_ogui_core.c.
 * SPDX-License-Identifier: MPL-2.0 */
#include "ogui_text.h"

#include <stdio.h>
#include <string.h>

#include "common/banned.h"

typedef struct {
    uint32_t code;
    ogui_status_text t;
} entry;

/* Ordered by subject: connection, certificates, sign-in and rights, the
 * request itself, the server. Wording: what happened, then what to do. */
static const entry table[] = {
    /* connection */
    {0x80830000u, {"BadTcpEndpointUrlInvalid", "The address is not a valid OPC UA address.",
                   "Write it as opc.tcp://host:port."}},
    {0x80AC0000u, {"BadConnectionRejected", "The server refused the connection.",
                   "Check the address and that the server is running."}},
    {0x80AE0000u, {"BadConnectionClosed", "The connection to the server was closed.",
                   "Connect again. If it keeps closing, check the network."}},
    {0x80AD0000u, {"BadDisconnect", "The connection to the server ended.", "Connect again."}},
    {0x80860000u, {"BadSecureChannelClosed", "The secure connection to the server was closed.",
                   "Connect again."}},
    {0x808A0000u, {"BadNotConnected", "Not connected to the server.", "Connect first."}},
    {0x800D0000u, {"BadServerNotConnected", "Not connected to the server.", "Connect again."}},
    {0x800A0000u, {"BadTimeout", "The server did not answer in time.",
                   "Check the network and try again."}},
    {0x80050000u, {"BadCommunicationError", "The server could not be reached.",
                   "Check the address, the network and the firewall."}},
    {0x80820000u, {"BadTcpInternalError", "The network connection failed.",
                   "Check the address, the network and the firewall."}},
    {0x80550000u, {"BadSecurityPolicyRejected",
                   "The server offers no encryption this program accepts.",
                   "Turn on Basic256Sha256 or a newer security policy on the server."}},
    {0x80E60000u, {"BadSecurityModeInsufficient", "This needs an encrypted connection.",
                   "Connect with Sign and encrypt."}},
    /* certificates */
    {0x801A0000u, {"BadCertificateUntrusted", "The certificate is not trusted.",
                   "Check the certificate and add its issuer to the trust list if it is right."}},
    {0x80120000u, {"BadCertificateInvalid", "The certificate is damaged or not allowed here.",
                   "Look at the certificate and replace it."}},
    {0x80140000u, {"BadCertificateTimeInvalid", "The certificate has expired or is not valid yet.",
                   "Renew the certificate, and check the clocks of both computers."}},
    {0x801D0000u, {"BadCertificateRevoked", "The certificate has been revoked.",
                   "Request a new certificate."}},
    {0x801B0000u, {"BadCertificateRevocationUnknown", "The revocation list of the issuer is missing.",
                   "Add the issuer's current revocation list to the trust list."}},
    {0x80170000u, {"BadCertificateUriInvalid",
                   "The application URI in the certificate does not match the application.",
                   "Issue a certificate with the right application URI."}},
    {0x80160000u, {"BadCertificateHostNameInvalid",
                   "The host name in the certificate does not match the address.",
                   "Connect with the host name in the certificate, or issue a new certificate."}},
    {0x80180000u, {"BadCertificateUseNotAllowed", "The certificate may not be used for this.",
                   "Use a certificate issued for this purpose."}},
    {0x810D0000u, {"BadCertificateChainIncomplete", "The issuer of the certificate is missing.",
                   "Add the issuing CA certificates to the trust list."}},
    {0x80130000u, {"BadSecurityChecksFailed", "The security check of the connection failed.",
                   "Check that both sides trust each other's certificate."}},
    {0x80150000u, {"BadCertificateIssuerTimeInvalid",
                   "A CA certificate has expired or is not valid yet.",
                   "Use a CA certificate that is valid now."}},
    /* sign-in and rights */
    {0x80200000u, {"BadIdentityTokenInvalid", "This way of signing in is not offered here.",
                   "Sign in with a user name or a certificate that the server accepts."}},
    {0x80210000u, {"BadIdentityTokenRejected", "The user name or password is wrong.",
                   "Check them and sign in again."}},
    {0x801F0000u, {"BadUserAccessDenied", "Your user may not do this.",
                   "Ask a SecurityAdmin for the role that allows it."}},
    {0x80250000u, {"BadSessionIdInvalid", "The session has ended.", "Sign in again."}},
    {0x80260000u, {"BadSessionClosed", "The session has ended.", "Sign in again."}},
    {0x80560000u, {"BadTooManySessions", "The server has too many sessions open.",
                   "Close a session elsewhere, or try again later."}},
    /* the request */
    {0x80AB0000u, {"BadInvalidArgument", "The server refused a value in the request.",
                   "Check the values and try again."}},
    {0x803C0000u, {"BadOutOfRange", "A value is outside what the server allows.",
                   "Check the values and try again."}},
    {0x803B0000u, {"BadNotWritable", "It cannot be changed now.", "Try again in a minute."}},
    {0x803A0000u, {"BadNotReadable", "It cannot be read now.", "Try again in a minute."}},
    {0x80AF0000u, {"BadInvalidState", "This cannot be done in the current state.",
                   "Refresh the view and try again."}},
    {0x80E40000u, {"BadRequestNotAllowed", "The server does not allow this request.",
                   "The rules on the server refuse it; see the audit log."}},
    {0x800F0000u, {"BadNothingToDo", "There was nothing to do.", ""}},
    {0x81130000u, {"BadRequestNotComplete", "The request is not finished yet.",
                   "Wait for its approval, then try again."}},
    {0x803E0000u, {"BadNotFound", "It no longer exists on the server.", "Refresh the view."}},
    {0x80340000u, {"BadNodeIdUnknown", "It no longer exists on the server.", "Refresh the view."}},
    {0x803D0000u, {"BadNotSupported", "The server does not support this.",
                   "This server version or its configuration does not offer it."}},
    {0x80750000u, {"BadMethodInvalid", "The server does not offer this action.",
                   "This server version does not support it."}},
    {0x81150000u, {"BadAlreadyExists", "It exists already.", "Refresh the view."}},
    {0x809F0000u, {"BadEntryExists", "It exists already.", "Refresh the view."}},
    {0x806D0000u, {"BadTooManyMatches", "More than one entry matches.",
                   "A DiscoveryAdmin has to look at the records."}},
    {0x80CD0000u, {"BadDialogNotActive", "Someone has already answered this.",
                   "Refresh the view to see the answer."}},
    {0x80CF0000u, {"BadConditionBranchAlreadyAcked", "The alarm was already acknowledged.", ""}},
    {0x80990000u, {"BadConditionDisabled", "The alarm is disabled.", ""}},
    {0x809A0000u, {"BadEventIdUnknown", "The alarm has changed since it was shown.",
                   "Look at it again, then acknowledge."}},
    {0x80E80000u, {"BadTransactionPending", "Another change is being made on the server.",
                   "Wait until it is finished, then try again."}},
    {0x80B80000u, {"BadRequestTooLarge", "The request is too large for the server.",
                   "Send less at once."}},
    {0x80B90000u, {"BadResponseTooLarge", "The answer is too large.",
                   "Ask for less at once, for example with a filter."}},
    {0x80080000u, {"BadEncodingLimitsExceeded", "The message is larger than the server allows.",
                   "Send or ask for less at once."}},
    {0x80100000u, {"BadTooManyOperations", "The request has too many parts for the server.",
                   "Do it in smaller steps."}},
    /* the server */
    {0x80EE0000u, {"BadServerTooBusy", "The server is too busy.", "Try again in a moment."}},
    {0x80040000u, {"BadResourceUnavailable", "The server has run out of a resource.",
                   "Try again later, and check the server's log."}},
    {0x800E0000u, {"BadServerHalted", "The server has stopped.", "Start the server again."}},
    {0x800C0000u, {"BadShutdown", "The server is shutting down.", "Connect again when it is back."}},
    {0x80030000u, {"BadOutOfMemory", "Out of memory.", "Close other programs and try again."}},
    {0x80020000u, {"BadInternalError", "The server had an internal error.",
                   "Try again, and check the server's log."}},
};

ogui_status_text ogui_status_describe(uint32_t status) {
    uint32_t code = status & 0xFFFF0000u;
    if(code == 0) {
        ogui_status_text good = {"Good", "Done.", ""};
        return good;
    }
    for(size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++)
        if(table[i].code == code)
            return table[i].t;
    ogui_status_text unknown = {NULL,
                                (code & 0x40000000u) && !(code & 0x80000000u)
                                    ? "The server answered with a warning."
                                    : "The server refused the request.",
                                "See the code below, and the server's log."};
    return unknown;
}

void ogui_status_line(uint32_t status, const char *action, char *out, size_t outLen) {
    ogui_status_text t = ogui_status_describe(status);
    char code[32];
    if(t.name)
        (void)snprintf(code, sizeof(code), "%s", t.name);
    else
        (void)snprintf(code, sizeof(code), "0x%08X", (unsigned)status);
    (void)snprintf(out, outLen, "%s%s%s%s%s (%s)", action ? action : "", action ? " failed: " : "",
                   t.what, t.todo[0] ? " " : "", t.todo, code);
}

int ogui_priority_from_severity(uint16_t severity) {
    if(severity > 800)
        return 1;
    if(severity > 600)
        return 2;
    if(severity > 400)
        return 3;
    return 0;
}

const char *ogui_priority_name(int priority) {
    switch(priority) {
    case 1: return "Priority 1 alarm";
    case 2: return "Priority 2 alarm";
    case 3: return "Priority 3 alarm";
    default: return "Information";
    }
}
