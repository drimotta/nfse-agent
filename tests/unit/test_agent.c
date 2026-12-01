/* SPDX-License-Identifier: GPL-3.0-only */
/* The API without a card: hosts, origins, pairing, the journal, and the
 * checks made before any dialog. tests/integration runs it with a token. */
#include "../../src/agent.h"
#include "../../src/journal.h"
#include "../../src/pairing.h"
#include "check.h"

#include <stdlib.h>
#include <unistd.h>

int check_failures = 0;

#define ORIGIN "https://cascalho.example"
static const char *origins[] = {ORIGIN, "https://staging.cascalho.example"};
static char store[256], journal[256], ui_log[256];
static agent_config cfg;

static void setup(void) {
    snprintf(store, sizeof store, "/tmp/nfse-agent-test-%d", getpid());
    snprintf(journal, sizeof journal, "/tmp/nfse-agent-test-%d.journal", getpid());
    snprintf(ui_log, sizeof ui_log, "/tmp/nfse-agent-test-%d.ui", getpid());
    char cmd[1024];
    snprintf(cmd, sizeof cmd, "rm -rf %s %s %s", store, journal, ui_log);
    CHECK(system(cmd) == 0);
    cfg = (agent_config){.origins = origins, .origin_count = 2, .pairing_store = store, .journal_dir = journal,
                         .module = "/nonexistent.so", .port = AGENT_PORT, .messages = messages_for(NULL)};
    unsetenv("NFSE_AGENT_FAKE_UI");
    setenv("NFSE_AGENT_FAKE_UI_LOG", ui_log, 1);
}

static int dialogs_shown(void) {
    return access(ui_log, F_OK) == 0;
}

typedef struct {
    agent_response r;
    cJSON *json;
} result;

static result call_with(const char *method, const char *path, const agent_header *headers, size_t n,
                        const char *body) {
    agent_request req = {method, path, headers, n, body, body ? strlen(body) : 0};
    result out = {0};
    agent_handle(&cfg, &req, &out.r);
    out.json = out.r.body ? cJSON_Parse(out.r.body) : NULL;
    return out;
}

static result call(const char *method, const char *path, const char *origin, const char *token,
                   const char *body) {
    char auth[128];
    agent_header h[4];
    size_t n = 0;
    h[n++] = (agent_header){"Host", "127.0.0.1:1917"};
    if (origin) h[n++] = (agent_header){"Origin", origin};
    if (token) {
        snprintf(auth, sizeof auth, "Bearer %s", token);
        h[n++] = (agent_header){"Authorization", auth};
    }
    return call_with(method, path, h, n, body);
}

static void done(result *r) {
    agent_response_free(&r->r);
    cJSON_Delete(r->json);
}

static const char *error_code(const result *r) {
    return cJSON_GetStringValue(cJSON_GetObjectItem(cJSON_GetObjectItem(r->json, "error"), "code"));
}

static void paired_token(char *token) {
    CHECK(pairing_create(store, ORIGIN, token) == 0);
}

static void only_the_loopback_host_is_served(void) {
    setup();
    agent_header evil[] = {{"Host", "evil.example:1917"}, {"Origin", ORIGIN}};
    result r = call_with("GET", "/v1/status", evil, 2, NULL);
    CHECK(r.r.status == 403);
    done(&r);
    agent_header none[] = {{"Origin", ORIGIN}};
    r = call_with("GET", "/v1/status", none, 1, NULL);
    CHECK(r.r.status == 403);
    done(&r);
    agent_header local[] = {{"host", "localhost:1917"}, {"origin", ORIGIN}};
    r = call_with("GET", "/v1/status", local, 2, NULL);
    CHECK(r.r.status == 200);
    done(&r);
}

static void other_origins_are_refused_without_cors_headers(void) {
    setup();
    result r = call("GET", "/v1/status", "https://evil.example", NULL, NULL);
    CHECK(r.r.status == 403);
    CHECK(agent_response_header(&r.r, "Access-Control-Allow-Origin") == NULL);
    done(&r);
    r = call("GET", "/v1/status", NULL, NULL, NULL);
    CHECK(r.r.status == 403);
    done(&r);
}

static void preflight_allows_the_origin_and_the_private_network(void) {
    setup();
    agent_header h[] = {{"Host", "127.0.0.1:1917"},
                        {"Origin", ORIGIN},
                        {"Access-Control-Request-Method", "POST"},
                        {"Access-Control-Request-Private-Network", "true"}};
    result r = call_with("OPTIONS", "/v1/issue", h, 4, NULL);
    CHECK(r.r.status == 204);
    CHECK_STR(agent_response_header(&r.r, "Access-Control-Allow-Origin"), ORIGIN);
    CHECK_STR(agent_response_header(&r.r, "Access-Control-Allow-Private-Network"), "true");
    CHECK_STR(agent_response_header(&r.r, "Access-Control-Allow-Headers"), "Authorization, Content-Type");
    CHECK_STR(agent_response_header(&r.r, "Vary"), "Origin");
    done(&r);
}

static void status_says_whether_the_origin_is_paired(void) {
    setup();
    result r = call("GET", "/v1/status", ORIGIN, NULL, NULL);
    CHECK(r.r.status == 200);
    CHECK(cJSON_IsFalse(cJSON_GetObjectItem(r.json, "paired")));
    CHECK_STR(cJSON_GetStringValue(cJSON_GetObjectItem(r.json, "version")), AGENT_VERSION);
    CHECK(cJSON_GetStringValue(cJSON_GetObjectItem(r.json, "nfse")) != NULL);
    CHECK_STR(agent_response_header(&r.r, "Access-Control-Allow-Origin"), ORIGIN);
    done(&r);
}

static void pairing_needs_the_user_to_allow_it(void) {
    setup();
    setenv("NFSE_AGENT_FAKE_UI", "confirm=no", 1);
    result r = call("POST", "/v1/pair", ORIGIN, NULL, "{}");
    CHECK(r.r.status == 409);
    CHECK_STR(error_code(&r), "cancelled");
    done(&r);

    setenv("NFSE_AGENT_FAKE_UI", "confirm=yes", 1);
    r = call("POST", "/v1/pair", ORIGIN, NULL, "{}");
    CHECK(r.r.status == 200);
    const char *token = cJSON_GetStringValue(cJSON_GetObjectItem(r.json, "token"));
    CHECK(token && pairing_check(store, ORIGIN, token));
    CHECK(!pairing_check(store, "https://staging.cascalho.example", token));
    result s = call("GET", "/v1/status", ORIGIN, token, NULL);
    CHECK(cJSON_IsTrue(cJSON_GetObjectItem(s.json, "paired")));
    done(&s);
    done(&r);
}

static void card_endpoints_need_the_pairing_token(void) {
    setup();
    const char *paths[][2] = {{"GET", "/v1/certificates"}, {"POST", "/v1/login"},  {"POST", "/v1/issue"},
                              {"POST", "/v1/settle"},      {"GET", "/v1/journal"}, {"DELETE", "/v1/journal/x"},
                              {"POST", "/v1/municipal_rate"}, {"POST", "/v1/municipal_codes"}};
    for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
        result r = call(paths[i][0], paths[i][1], ORIGIN, NULL, "{}");
        CHECK(r.r.status == 401);
        CHECK_STR(error_code(&r), "unpaired");
        done(&r);
        r = call(paths[i][0], paths[i][1], ORIGIN, "0123", "{}");
        CHECK(r.r.status == 401);
        done(&r);
    }
}

static void unknown_paths_and_methods(void) {
    setup();
    result r = call("GET", "/v2/anything", ORIGIN, NULL, NULL);
    CHECK(r.r.status == 404);
    done(&r);
    r = call("DELETE", "/v1/status", ORIGIN, NULL, NULL);
    CHECK(r.r.status == 405);
    done(&r);
}

static void a_missing_module_is_a_token_error(void) {
    setup();
    char token[PAIRING_TOKEN_LEN + 1];
    paired_token(token);
    result r = call("GET", "/v1/certificates", ORIGIN, token, NULL);
    CHECK(r.r.status == 502);
    CHECK_STR(error_code(&r), "token");
    done(&r);
}

static void bad_bodies_are_refused_before_any_dialog(void) {
    setup();
    char token[PAIRING_TOKEN_LEN + 1];
    paired_token(token);
    setenv("NFSE_AGENT_FAKE_UI", "pick=0;pin=1234", 1);
    const char *cases[][2] = {
        {"/v1/login", "not json"},
        {"/v1/login", "{}"},
        {"/v1/issue", "{\"environment\":\"staging\"}"},
        {"/v1/issue", "{\"environment\":\"staging\",\"unsigned_xml\":\"<DPS/>\"}"},
        {"/v1/settle", "{}"},
        {"/v1/municipal_rate", "{}"},
        {"/v1/municipal_codes", "{}"},
        {"/v1/municipal_codes", "{\"environment\":\"staging\",\"municipality\":\"3106200\",\"c_trib_nac\":\"01.01.01\","
                                "\"date\":\"2026-12-01\"}"},
        {"/v1/municipal_rate", "{\"environment\":\"staging\",\"municipality\":\"3106200\",\"c_trib_nac\":\"010101\","
                               "\"c_trib_mun\":\"1\",\"date\":\"2026-12-01\"}"},
        {"/v1/municipal_rate", "{\"environment\":\"staging\",\"municipality\":\"3106200\",\"c_trib_nac\":\"010101\","
                               "\"c_trib_mun\":\"001\",\"date\":\"01/12/2026\"}"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        result r = call("POST", cases[i][0], ORIGIN, token, cases[i][1]);
        CHECK(r.r.status == 400);
        CHECK_STR(error_code(&r), "input");
        done(&r);
    }
    CHECK(!dialogs_shown());
}

static void put_entry(const char *id, const char *origin, const char *status) {
    cJSON *e = cJSON_CreateObject();
    cJSON_AddStringToObject(e, "dps_id", id);
    cJSON_AddStringToObject(e, "origin", origin);
    cJSON_AddStringToObject(e, "environment", "staging");
    cJSON_AddStringToObject(e, "cnpj", "12345678000195");
    cJSON_AddStringToObject(e, "status", status);
    cJSON_AddStringToObject(e, "signed_xml", "<DPS>signed</DPS>");
    if (strcmp(status, "authorized") == 0) {
        cJSON_AddStringToObject(e, "chave_acesso", "K1");
        cJSON_AddStringToObject(e, "nfse_xml", "<NFSe>K1</NFSe>");
    }
    CHECK(journal_put(journal, e) == 0);
    cJSON_Delete(e);
}

#define ID1 "DPS310620021234567800019502026000001130120000"
#define ID2 "DPS310620021234567800019502026000001130120001"

static void the_journal_shows_each_origin_its_own_entries(void) {
    setup();
    char token[PAIRING_TOKEN_LEN + 1];
    paired_token(token);
    put_entry(ID1, ORIGIN, "unknown");
    put_entry(ID2, "https://staging.cascalho.example", "unknown");
    result r = call("GET", "/v1/journal", ORIGIN, token, NULL);
    CHECK(r.r.status == 200);
    cJSON *entries = cJSON_GetObjectItem(r.json, "entries");
    CHECK(cJSON_GetArraySize(entries) == 1);
    CHECK_STR(cJSON_GetStringValue(cJSON_GetObjectItem(cJSON_GetArrayItem(entries, 0), "dps_id")), ID1);
    CHECK_STR(cJSON_GetStringValue(cJSON_GetObjectItem(cJSON_GetArrayItem(entries, 0), "signed_xml")),
              "<DPS>signed</DPS>");
    done(&r);

    r = call("DELETE", "/v1/journal/" ID2, ORIGIN, token, NULL);
    CHECK(r.r.status == 404);
    done(&r);
    r = call("DELETE", "/v1/journal/" ID1, ORIGIN, token, NULL);
    CHECK(r.r.status == 204);
    done(&r);
    CHECK(journal_get(journal, ID1) == NULL);
    cJSON *other = journal_get(journal, ID2);
    CHECK(other != NULL);
    cJSON_Delete(other);
    r = call("DELETE", "/v1/journal/..%2Fpairings", ORIGIN, token, NULL);
    CHECK(r.r.status == 404);
    done(&r);
}

static void settling_an_authorized_entry_needs_no_card(void) {
    setup();
    char token[PAIRING_TOKEN_LEN + 1];
    paired_token(token);
    put_entry(ID1, ORIGIN, "authorized");
    result r = call("POST", "/v1/settle", ORIGIN, token, "{\"dps_id\":\"" ID1 "\"}");
    CHECK(r.r.status == 200);
    CHECK_STR(cJSON_GetStringValue(cJSON_GetObjectItem(r.json, "chave_acesso")), "K1");
    CHECK_STR(cJSON_GetStringValue(cJSON_GetObjectItem(r.json, "dps_id")), ID1);
    done(&r);
    CHECK(!dialogs_shown());

    r = call("POST", "/v1/settle", ORIGIN, token, "{\"dps_id\":\"" ID2 "\"}");
    CHECK(r.r.status == 404);
    CHECK_STR(error_code(&r), "not_found");
    done(&r);
}

int main(void) {
    RUN(only_the_loopback_host_is_served);
    RUN(other_origins_are_refused_without_cors_headers);
    RUN(preflight_allows_the_origin_and_the_private_network);
    RUN(status_says_whether_the_origin_is_paired);
    RUN(pairing_needs_the_user_to_allow_it);
    RUN(card_endpoints_need_the_pairing_token);
    RUN(unknown_paths_and_methods);
    RUN(a_missing_module_is_a_token_error);
    RUN(bad_bodies_are_refused_before_any_dialog);
    RUN(the_journal_shows_each_origin_its_own_entries);
    RUN(settling_an_authorized_entry_needs_no_card);
    setup();
    return check_failures ? 1 : 0;
}
