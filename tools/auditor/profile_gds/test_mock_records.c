/* The mock GDS keeps one record for an ApplicationUri (OPC 10000-12 §6.5.6:
 * "RegisterApplication shall not create duplicate records").
 *   test_mock_records URL MOCK_CA_DIR
 * against mock_gds --user registrar:secret --break full, for run_mock_records.sh.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/nodeids_gds.h>

#include <stdio.h>
#include <string.h>

#include "common/limits.h"
#include "gds_target.h"
#include "test_ca.h"
#include "common/banned.h"

#define CHECK(cond)                                                   \
    do {                                                              \
        if(!(cond)) {                                                 \
            fprintf(stderr, "FAILED line %d: %s\n", __LINE__, #cond); \
            return 1;                                                 \
        }                                                             \
    } while(0)

#define URI "urn:opengds:test:one-record"

// NOLINTNEXTLINE(readability-function-cognitive-complexity): one linear script
int main(int argc, char **argv) {
    CHECK(argc == 3);
    static gds_target t; /* zeroed */
    t.url = argv[1];
    t.user = "registrar";
    t.appUri = "urn:opengds:auditor";
    memcpy(t.password, "secret", sizeof("secret"));

    /* a client certificate of the mock's CA, which the mock also presents */
    char path[GDS_MAX_PATH];
    testca_t ca;
    CHECK(testca_load_or_create(&ca, argv[2], "OpenGDS Auditor TEST CA") == GDS_OK);
    CHECK(testca_identity(&ca, argv[2], "registrar-app", "OpenGDS Auditor TEST registrar",
                          t.appUri, &t.cert, &t.key) == GDS_OK);
    testca_free(&ca);
    CHECK(gds_path(path, sizeof(path), "%s/ca.der", argv[2]) == GDS_OK);
    CHECK(gds_file_read(path, GDS_MAX_CERT_SIZE, &t.trust[0]) == GDS_OK);
    t.trustN = 1;
    CHECK(gds_path(path, sizeof(path), "%s/ca.crl", argv[2]) == GDS_OK);
    CHECK(gds_file_read(path, GDS_MAX_CRL_SIZE, &t.crls[0]) == GDS_OK);
    t.crlN = 1;

    UA_ApplicationRecordDataType rec;
    UA_LocalizedText name;
    UA_String url;
    gt_record(&rec, URI, UA_APPLICATIONTYPE_SERVER, &name, &url);
    UA_NodeId first = UA_NODEID_NULL, second = UA_NODEID_NULL;
    CHECK(gt_register_record(&t, &rec, &first) == UA_STATUSCODE_GOOD);
    CHECK(gt_register_record(&t, &rec, &second) == UA_STATUSCODE_BADENTRYEXISTS);
    CHECK(UA_NodeId_isNull(&second));

    /* once the record is gone the URI is free again */
    UA_Variant in;
    UA_Variant_setScalar(&in, &first, &UA_TYPES[UA_TYPES_NODEID]);
    size_t outN = 0;
    UA_Variant *out = NULL;
    CHECK(gt_call(&t, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, 1, &in, 0, &outN, &out) ==
          UA_STATUSCODE_GOOD);
    gt_free_out(out, outN);
    CHECK(gt_register_record(&t, &rec, &second) == UA_STATUSCODE_GOOD);

    UA_NodeId_clear(&first);
    UA_NodeId_clear(&second);
    gt_clear(&t);
    printf("ok: one record for an ApplicationUri\n");
    return 0;
}
