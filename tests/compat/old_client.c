/* OpenGDS compatibility check: a client of open62541 1.3 or 1.4 signs in to
 * opengdsd, which sends its CA certificate after its own in the
 * OpenSecureChannel answer (OPC 10000-6 §6.7.2.3). Not part of the build: it
 * needs those versions of the library, built with OpenSSL:
 *   cc -std=c11 -o old_client old_client.c -I<prefix>/include \
 *      <prefix>/lib/libopen62541.a -lssl -lcrypto
 * Usage: old_client URL CERT_DER KEY_DER CA_DER CA_CRL APPLICATION_URI USER
 *        PASSWORD_FILE
 * Prints "connected" or the name of the status.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>

#include <stdio.h>
#include <string.h>

/* A file of at most 64 KiB */
static UA_ByteString load(const char *path) {
    UA_ByteString b = UA_BYTESTRING_NULL;
    FILE *f = fopen(path, "rb");
    if(!f || UA_ByteString_allocBuffer(&b, 65536) != UA_STATUSCODE_GOOD) {
        if(f)
            (void)fclose(f);
        return b;
    }
    b.length = fread(b.data, 1, b.length, f);
    (void)fclose(f);
    return b;
}

int main(int argc, char **argv) {
    if(argc != 9) {
        fprintf(stderr, "usage: %s URL CERT KEY CA CRL APPLICATION_URI USER PASSWORD_FILE\n",
                argv[0]);
        return 2;
    }
    UA_ByteString cert = load(argv[2]), key = load(argv[3]), ca = load(argv[4]),
                  crl = load(argv[5]), pw = load(argv[8]);
    char password[256];
    size_t n = pw.length < sizeof(password) - 1 ? pw.length : sizeof(password) - 1;
    if(!cert.length || !key.length || !ca.length || !crl.length || !n) {
        fprintf(stderr, "a file cannot be read\n");
        return 2;
    }
    memcpy(password, pw.data, n);
    password[n] = '\0';
    password[strcspn(password, "\r\n")] = '\0';

    UA_Client *c = UA_Client_new();
    if(!c)
        return 2;
    UA_ClientConfig *cc = UA_Client_getConfig(c);
    UA_StatusCode r = UA_ClientConfig_setDefaultEncryption(cc, cert, key, &ca, 1, &crl, 1);
    if(r == UA_STATUSCODE_GOOD) {
        cc->securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
        UA_String_clear(&cc->clientDescription.applicationUri);
        cc->clientDescription.applicationUri = UA_STRING_ALLOC(argv[6]);
        r = UA_Client_connectUsername(c, argv[1], argv[7], password);
    }
    printf("%s\n", r == UA_STATUSCODE_GOOD ? "connected" : UA_StatusCode_name(r));
    (void)UA_Client_disconnect(c);
    UA_Client_delete(c);
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
    UA_ByteString_clear(&ca);
    UA_ByteString_clear(&crl);
    UA_ByteString_clear(&pw);
    return r == UA_STATUSCODE_GOOD ? 0 : 1;
}
