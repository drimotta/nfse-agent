/* SPDX-License-Identifier: GPL-3.0-only */
#define _DEFAULT_SOURCE
#include "agent.h"

#include "journal.h"
#include "nfse.h"
#include "pairing.h"
#include "ui.h"

#include "cJSON.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define MAX_CERTS 32
#define DETAIL_SIZE 2048

typedef struct {
    const agent_config *cfg;
    const agent_request *req;
    agent_response *resp;
    const char *origin; /* the allowed origin, or NULL */
} ctx;

const char *agent_request_header(const agent_request *req, const char *name) {
    for (size_t i = 0; i < req->header_count; i++)
        if (strcasecmp(req->headers[i].name, name) == 0) return req->headers[i].value;
    return NULL;
}

const char *agent_response_header(const agent_response *resp, const char *name) {
    for (size_t i = 0; i < resp->header_count; i++)
        if (strcasecmp(resp->headers[i].name, name) == 0) return resp->headers[i].value;
    return NULL;
}

void agent_response_free(agent_response *resp) {
    free(resp->body);
    resp->body = NULL;
}

static void header(ctx *c, const char *name, const char *value) {
    if (c->resp->header_count < AGENT_MAX_HEADERS) c->resp->headers[c->resp->header_count++] = (agent_header){name, value};
}

/* Sets the status and the body (taking it), with CORS headers for an
 * allowed origin. */
static void reply(ctx *c, int status, cJSON *body) {
    c->resp->status = status;
    if (c->origin) {
        header(c, "Access-Control-Allow-Origin", c->origin);
        header(c, "Vary", "Origin");
    }
    free(c->resp->body);
    c->resp->body = body ? cJSON_PrintUnformatted(body) : NULL;
    cJSON_Delete(body);
}

static cJSON *error_body(const char *code, const char *message) {
    cJSON *body = cJSON_CreateObject();
    cJSON *e = cJSON_AddObjectToObject(body, "error");
    cJSON_AddStringToObject(e, "code", code);
    cJSON_AddStringToObject(e, "message", message);
    return body;
}

static void error(ctx *c, int status, const char *code, const char *message) {
    reply(c, status, error_body(code, message));
}

/* The HTTP status of an nfse error code. */
static int status_for(int code) {
    switch (code) {
    case NFSE_ERR_INPUT: return 400;
    case NFSE_ERR_PIN:
    case NFSE_ERR_PIN_LOCKED:
    case NFSE_ERR_CERTIFICATE_MISMATCH: return 403;
    case NFSE_ERR_REJECTED: return 422;
    case NFSE_ERR_UNKNOWN_OUTCOME: return 504;
    case NFSE_ERR_INTERNAL: return 500;
    default: return 502; /* token, network */
    }
}

/* Forwards nfse's error body (taking it) with the matching status. */
static void nfse_error(ctx *c, int code, cJSON *response) {
    if (!response) response = error_body("internal", "no response from nfse");
    reply(c, status_for(code), response);
}

static cJSON *parsed(char *response) {
    cJSON *json = response ? cJSON_Parse(response) : NULL;
    nfse_free(response);
    return json;
}

/* Calls an nfse function with a JSON request; *code gets its status. */
static cJSON *nfse_call(int32_t (*f)(const char *, char **), const cJSON *request, int *code) {
    char *text = cJSON_PrintUnformatted(request);
    char *response = NULL;
    *code = f(text, &response);
    free(text);
    return parsed(response);
}

static cJSON *nfse_session_call(int32_t (*f)(nfse_session *, const char *, char **), nfse_session *s,
                                const cJSON *request, int *code) {
    char *text = cJSON_PrintUnformatted(request);
    char *response = NULL;
    *code = f(s, text, &response);
    free(text);
    return parsed(response);
}

/* Clears a secret. explicit_bzero is not on macOS; writing through a
 * volatile pointer keeps the compiler from dropping the stores. */
static void wipe(void *p, size_t n) {
    volatile unsigned char *b = p;
    while (n--) *b++ = 0;
}

static const char *str(const cJSON *object, const char *key) {
    return cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(object, key));
}

static int host_ok(const ctx *c) {
    const char *host = agent_request_header(c->req, "host");
    if (!host) return 0;
    char a[64], b[64];
    snprintf(a, sizeof a, "127.0.0.1:%d", c->cfg->port);
    snprintf(b, sizeof b, "localhost:%d", c->cfg->port);
    return strcmp(host, a) == 0 || strcmp(host, b) == 0;
}

static const char *allowed_origin(const agent_config *cfg, const agent_request *req) {
    const char *origin = agent_request_header(req, "origin");
    if (!origin) return NULL;
    for (size_t i = 0; i < cfg->origin_count; i++)
        if (strcmp(origin, cfg->origins[i]) == 0) return cfg->origins[i];
    return NULL;
}

static int paired(const ctx *c) {
    const char *auth = agent_request_header(c->req, "authorization");
    if (!auth || strncmp(auth, "Bearer ", 7) != 0) return 0;
    return pairing_check(c->cfg->pairing_store, c->origin, auth + 7);
}

static cJSON *parse_body(const ctx *c) {
    return c->req->body_len ? cJSON_ParseWithLength(c->req->body, c->req->body_len) : NULL;
}

static void preflight(ctx *c) {
    const char *pna = agent_request_header(c->req, "access-control-request-private-network");
    reply(c, 204, NULL);
    header(c, "Access-Control-Allow-Methods", "GET, POST, DELETE");
    header(c, "Access-Control-Allow-Headers", "Authorization, Content-Type");
    header(c, "Access-Control-Max-Age", "600");
    if (pna && strcasecmp(pna, "true") == 0) header(c, "Access-Control-Allow-Private-Network", "true");
}

static void status(ctx *c) {
    cJSON *body = cJSON_CreateObject();
    cJSON_AddStringToObject(body, "version", AGENT_VERSION);
    cJSON_AddStringToObject(body, "nfse", nfse_version());
    cJSON_AddBoolToObject(body, "paired", paired(c));
    reply(c, 200, body);
}

static void pair(ctx *c) {
    const messages *m = c->cfg->messages;
    char detail[DETAIL_SIZE];
    snprintf(detail, sizeof detail, m->pair_detail, c->origin);
    if (!ui_confirm(&m->words, m->pair_title, detail)) return error(c, 409, "cancelled", "the user said no");
    char token[PAIRING_TOKEN_LEN + 1];
    if (pairing_create(c->cfg->pairing_store, c->origin, token) != 0)
        return error(c, 500, "internal", "cannot save the pairing");
    cJSON *body = cJSON_CreateObject();
    cJSON_AddStringToObject(body, "token", token);
    reply(c, 200, body);
}

/* The usable certificates on every token: nfse leaves out the expired and
 * the not yet valid. */
static cJSON *usable_certificates(const agent_config *cfg, int *code) {
    cJSON *req = cJSON_CreateObject();
    cJSON_AddStringToObject(req, "module", cfg->module);
    cJSON_AddBoolToObject(req, "usable_only", 1);
    cJSON *resp = nfse_call(nfse_list_certificates, req, code);
    cJSON_Delete(req);
    return resp;
}

static void certificates(ctx *c) {
    int code;
    cJSON *resp = usable_certificates(c->cfg, &code);
    if (code != NFSE_OK) return nfse_error(c, code, resp);
    cJSON *list = cJSON_CreateArray();
    cJSON *cert;
    cJSON_ArrayForEach(cert, cJSON_GetObjectItem(resp, "certificates")) {
        cJSON *item = cJSON_CreateObject();
        static const char *const keys[][2] = {{"token_label", "token"}, {"id", "id"},       {"label", "label"},
                                              {"holder", "holder"},     {"cnpj", "cnpj"},   {"cpf", "cpf"},
                                              {"not_after", "not_after"}};
        for (size_t i = 0; i < sizeof keys / sizeof keys[0]; i++)
            cJSON_AddItemToObject(item, keys[i][1], cJSON_Duplicate(cJSON_GetObjectItem(cert, keys[i][0]), 0));
        cJSON_AddItemToArray(list, item);
    }
    cJSON_Delete(resp);
    cJSON *body = cJSON_CreateObject();
    cJSON_AddItemToObject(body, "certificates", list);
    reply(c, 200, body);
}

/* 12.345.678/0001-95 or 123.456.789-09; other text as it is. */
static void format_document(const char *digits, char *out, size_t size) {
    size_t n = digits ? strlen(digits) : 0;
    if (n == 14)
        snprintf(out, size, "%.2s.%.3s.%.3s/%.4s-%.2s", digits, digits + 2, digits + 5, digits + 8, digits + 12);
    else if (n == 11)
        snprintf(out, size, "%.3s.%.3s.%.3s-%.2s", digits, digits + 3, digits + 6, digits + 9);
    else
        snprintf(out, size, "%s", n ? digits : "");
}

/* Asks the user for a certificate and its PIN, with the one of `cnpj`
 * preselected, and opens a session on it. A certificate of another CNPJ
 * is refused by nfse. On failure or cancel, writes the response and
 * returns NULL. */
static nfse_session *open_with_user(ctx *c, const char *title, const char *detail, const char *cnpj) {
    int code;
    cJSON *list = usable_certificates(c->cfg, &code);
    if (code != NFSE_OK) {
        nfse_error(c, code, list);
        return NULL;
    }
    ui_cert certs[MAX_CERTS];
    char documents[MAX_CERTS][32], expiry[MAX_CERTS][11];
    const char *ids[MAX_CERTS];
    size_t n = 0, preselected = 0;
    int matched = 0;
    cJSON *cert;
    cJSON_ArrayForEach(cert, cJSON_GetObjectItem(list, "certificates")) {
        if (n == MAX_CERTS) break;
        const char *cnpj_of = str(cert, "cnpj");
        format_document(cnpj_of ? cnpj_of : str(cert, "cpf"), documents[n], sizeof documents[n]);
        snprintf(expiry[n], sizeof expiry[n], "%.10s", str(cert, "not_after") ? str(cert, "not_after") : "");
        const char *holder = str(cert, "holder");
        certs[n] = (ui_cert){str(cert, "token_label"), holder ? holder : str(cert, "label"), documents[n], expiry[n]};
        ids[n] = str(cert, "id");
        if (!matched && cnpj && cnpj_of && strcmp(cnpj, cnpj_of) == 0) {
            preselected = n;
            matched = 1;
        }
        n++;
    }
    if (n == 0) {
        cJSON_Delete(list);
        error(c, 502, "token", "no usable certificate (is the card inserted?)");
        return NULL;
    }
    size_t chosen = 0;
    char pin[128] = {0};
    const messages *m = c->cfg->messages;
    if (!ui_pick_certificate(&m->words, title, detail, certs, n, preselected, &chosen, pin, sizeof pin)) {
        cJSON_Delete(list);
        error(c, 409, "cancelled", "the user cancelled");
        return NULL;
    }
    cJSON *open = cJSON_CreateObject();
    cJSON_AddStringToObject(open, "module", c->cfg->module);
    cJSON_AddStringToObject(open, "pin", pin);
    wipe(pin, sizeof pin);
    cJSON_AddStringToObject(open, "token_label", certs[chosen].token);
    cJSON_AddStringToObject(open, "key_id", ids[chosen]);
    if (cnpj) cJSON_AddStringToObject(open, "cnpj", cnpj);
    char *text = cJSON_PrintUnformatted(open);
    /* The PIN is in the request: wipe every copy as soon as it is used. */
    wipe(cJSON_GetStringValue(cJSON_GetObjectItem(open, "pin")),
                   strlen(cJSON_GetStringValue(cJSON_GetObjectItem(open, "pin"))));
    cJSON_Delete(open);
    cJSON_Delete(list);
    nfse_session *s = NULL;
    char *response = NULL;
    code = nfse_session_open(text, &s, &response);
    wipe(text, strlen(text));
    free(text);
    cJSON *result = parsed(response);
    if (code != NFSE_OK) {
        nfse_error(c, code, result);
        return NULL;
    }
    cJSON_Delete(result);
    return s;
}

static void login(ctx *c) {
    cJSON *body = parse_body(c);
    const char *challenge = str(body, "challenge_b64");
    const char *cnpj = str(body, "cnpj");
    if (!challenge) {
        cJSON_Delete(body);
        return error(c, 400, "input", "challenge_b64 is required");
    }
    const messages *m = c->cfg->messages;
    char detail[DETAIL_SIZE];
    snprintf(detail, sizeof detail, m->login_detail, c->origin);
    nfse_session *s = open_with_user(c, m->login_title, detail, cnpj);
    if (!s) return cJSON_Delete(body);
    cJSON *req = cJSON_CreateObject();
    cJSON_AddStringToObject(req, "challenge_b64", challenge);
    int code;
    cJSON *resp = nfse_session_call(nfse_sign_challenge, s, req, &code);
    nfse_session_close(s);
    cJSON_Delete(req);
    cJSON_Delete(body);
    if (code != NFSE_OK) return nfse_error(c, code, resp);
    reply(c, 200, resp);
}

static cJSON *connection(const agent_config *cfg, const char *environment) {
    cJSON *req = cJSON_CreateObject();
    cJSON_AddStringToObject(req, "environment", environment);
    if (cfg->sefin_url) cJSON_AddStringToObject(req, "sefin_url", cfg->sefin_url);
    if (cfg->adn_url) cJSON_AddStringToObject(req, "adn_url", cfg->adn_url);
    if (cfg->ca_bundle) cJSON_AddStringToObject(req, "ca_bundle", cfg->ca_bundle);
    if (cfg->recovery_delays_ms) cJSON_AddItemToObject(req, "recovery_delays_ms", cJSON_Parse(cfg->recovery_delays_ms));
    return req;
}

/* The DANFSe, or NULL: a convenience, the NFS-e exists without it. */
static cJSON *danfse(const agent_config *cfg, nfse_session *s, const char *environment, const char *chave) {
    cJSON *req = connection(cfg, environment);
    cJSON_AddStringToObject(req, "chave_acesso", chave);
    int code;
    cJSON *resp = nfse_session_call(nfse_fetch_danfe, s, req, &code);
    cJSON_Delete(req);
    cJSON *pdf = code == NFSE_OK ? cJSON_DetachItemFromObject(resp, "pdf_b64") : NULL;
    cJSON_Delete(resp);
    return pdf;
}

static void set_string(cJSON *object, const char *key, const char *value) {
    cJSON_DeleteItemFromObject(object, key);
    if (value) cJSON_AddStringToObject(object, key, value);
}

/* What the page gets for a journal entry: authorized is 200, the rest
 * are errors that still carry the signed DPS. */
static void reply_entry(ctx *c, const cJSON *entry, cJSON *pdf) {
    const char *st = str(entry, "status");
    cJSON *body;
    int code = 200;
    if (strcmp(st, "authorized") == 0) {
        body = cJSON_CreateObject();
        cJSON_AddStringToObject(body, "chave_acesso", str(entry, "chave_acesso"));
        cJSON_AddStringToObject(body, "nfse_xml", str(entry, "nfse_xml"));
        if (pdf) cJSON_AddItemToObject(body, "pdf_b64", pdf);
        pdf = NULL;
    } else if (strcmp(st, "rejected") == 0) {
        body = error_body("rejected", "the RFB rejected the DPS");
        cJSON_AddItemToObject(body, "messages", cJSON_Duplicate(cJSON_GetObjectItem(entry, "messages"), 1));
        code = 422;
    } else {
        /* nfse's own error body, kept from the submission. */
        cJSON *saved = cJSON_GetObjectItem(entry, "error");
        body = saved ? cJSON_Duplicate(saved, 1)
                     : error_body("unknown_outcome", "look the DPS up before sending anything again");
        const char *ecode = str(cJSON_GetObjectItem(body, "error"), "code");
        code = ecode && strcmp(ecode, "unknown_outcome") != 0 ? 502 : 504;
    }
    cJSON_Delete(pdf);
    set_string(body, "dps_id", str(entry, "dps_id"));
    set_string(body, "signed_xml", str(entry, "signed_xml"));
    reply(c, code, body);
}

/* Submits the entry's signed DPS and records the outcome in the journal,
 * then answers the page. */
static void submit(ctx *c, nfse_session *s, cJSON *entry) {
    cJSON *req = connection(c->cfg, str(entry, "environment"));
    cJSON_AddStringToObject(req, "signed_xml", str(entry, "signed_xml"));
    cJSON_AddStringToObject(req, "dps_id", str(entry, "dps_id"));
    int code;
    cJSON *resp = nfse_session_call(nfse_submit, s, req, &code);
    cJSON_Delete(req);
    cJSON *pdf = NULL;
    cJSON_DeleteItemFromObject(entry, "error");
    if (code == NFSE_OK) {
        set_string(entry, "status", "authorized");
        set_string(entry, "chave_acesso", str(resp, "chave_acesso"));
        set_string(entry, "nfse_xml", str(resp, "nfse_xml"));
        pdf = danfse(c->cfg, s, str(entry, "environment"), str(resp, "chave_acesso"));
    } else if (code == NFSE_ERR_REJECTED) {
        set_string(entry, "status", "rejected");
        cJSON_AddItemToObject(entry, "messages", cJSON_Duplicate(cJSON_GetObjectItem(resp, "messages"), 1));
    } else {
        /* Whatever failed, the DPS may have reached the RFB: look it up
         * before anything else is sent. */
        set_string(entry, "status", "unknown");
        if (resp && cJSON_GetObjectItem(resp, "error"))
            cJSON_AddItemToObject(entry, "error", cJSON_Duplicate(resp, 1));
    }
    cJSON_Delete(resp);
    journal_put(c->cfg->journal_dir, entry);
    reply_entry(c, entry, pdf);
}

static const char *environment_name(const messages *m, const char *environment) {
    return strcmp(environment, "production") == 0 ? m->production : m->staging;
}

static void issue(ctx *c) {
    cJSON *body = parse_body(c);
    const char *xml = str(body, "unsigned_xml");
    const char *environment = str(body, "environment");
    if (!xml || !environment) {
        cJSON_Delete(body);
        return error(c, 400, "input", "unsigned_xml and environment are required");
    }
    /* What the user approves comes from the DPS itself, never from text the
     * page supplies; and only a DPS libnfse built can be read. */
    cJSON *req = cJSON_CreateObject();
    cJSON_AddStringToObject(req, "xml", xml);
    int code;
    cJSON *summary = nfse_call(nfse_dps_summary, req, &code);
    cJSON_Delete(req);
    if (code != NFSE_OK) {
        cJSON_Delete(body);
        return nfse_error(c, code, summary);
    }
    if (strcmp(environment, str(summary, "environment")) != 0) {
        cJSON_Delete(summary);
        cJSON_Delete(body);
        return error(c, 400, "input", "the DPS is for another environment");
    }
    const messages *m = c->cfg->messages;
    char taker[512], document[32], detail[DETAIL_SIZE];
    format_document(str(summary, "taker_document"), document, sizeof document);
    snprintf(taker, sizeof taker, document[0] ? "%s (%s)" : "%s%s", str(summary, "taker_name"), document);
    snprintf(detail, sizeof detail, m->issue_detail, str(summary, "n_dps"), str(summary, "serie"),
             environment_name(m, environment), taker, str(summary, "amount"), str(summary, "competence"),
             str(summary, "description") ? str(summary, "description") : "", c->origin);
    nfse_session *s = open_with_user(c, m->issue_title, detail, str(summary, "provider_document"));
    if (!s) {
        cJSON_Delete(summary);
        return cJSON_Delete(body);
    }
    req = cJSON_CreateObject();
    cJSON_AddStringToObject(req, "xml", xml);
    cJSON *signed_dps = nfse_session_call(nfse_sign_dps, s, req, &code);
    cJSON_Delete(req);
    if (code != NFSE_OK) {
        nfse_session_close(s);
        cJSON_Delete(summary);
        cJSON_Delete(body);
        return nfse_error(c, code, signed_dps);
    }
    /* Journaled before it is sent, so a crash cannot lose it. */
    cJSON *entry = cJSON_CreateObject();
    cJSON_AddStringToObject(entry, "dps_id", str(signed_dps, "id"));
    cJSON_AddStringToObject(entry, "origin", c->origin);
    cJSON_AddStringToObject(entry, "environment", environment);
    cJSON_AddStringToObject(entry, "cnpj", str(summary, "provider_document"));
    cJSON_AddStringToObject(entry, "status", "submitting");
    cJSON_AddStringToObject(entry, "signed_xml", str(signed_dps, "xml"));
    cJSON_Delete(signed_dps);
    cJSON_Delete(summary);
    cJSON_Delete(body);
    if (journal_put(c->cfg->journal_dir, entry) != 0) {
        nfse_session_close(s);
        cJSON_Delete(entry);
        return error(c, 500, "internal", "cannot write the journal, so nothing was sent");
    }
    submit(c, s, entry);
    nfse_session_close(s);
    cJSON_Delete(entry);
}

/* An entry of the requesting origin, or NULL. */
static cJSON *own_entry(const ctx *c, const char *dps_id) {
    cJSON *entry = journal_get(c->cfg->journal_dir, dps_id);
    const char *origin = str(entry, "origin");
    if (entry && (!origin || strcmp(origin, c->origin) != 0)) {
        cJSON_Delete(entry);
        return NULL;
    }
    return entry;
}

/* Settles a DPS whose outcome is not known: looks it up, and when the RFB
 * has no NFS-e for it, sends the same signed bytes again. Never a new DPS. */
static void settle(ctx *c) {
    cJSON *body = parse_body(c);
    const char *dps_id = str(body, "dps_id");
    if (!dps_id) {
        cJSON_Delete(body);
        return error(c, 400, "input", "dps_id is required");
    }
    cJSON *entry = own_entry(c, dps_id);
    cJSON_Delete(body);
    if (!entry) return error(c, 404, "not_found", "no such DPS in the journal");
    const char *st = str(entry, "status");
    if (strcmp(st, "authorized") == 0 || strcmp(st, "rejected") == 0) {
        reply_entry(c, entry, NULL);
        return cJSON_Delete(entry);
    }
    const messages *m = c->cfg->messages;
    char detail[DETAIL_SIZE];
    snprintf(detail, sizeof detail, m->settle_detail, str(entry, "dps_id"), c->origin);
    nfse_session *s = open_with_user(c, m->settle_title, detail, str(entry, "cnpj"));
    if (!s) return cJSON_Delete(entry);

    cJSON *req = connection(c->cfg, str(entry, "environment"));
    cJSON_AddStringToObject(req, "dps_id", str(entry, "dps_id"));
    int code;
    cJSON *found = nfse_session_call(nfse_lookup, s, req, &code);
    cJSON_Delete(req);
    const char *chave = str(found, "chave_acesso");
    if (code == NFSE_OK && chave) {
        req = connection(c->cfg, str(entry, "environment"));
        cJSON_AddStringToObject(req, "chave_acesso", chave);
        cJSON *nfse = nfse_session_call(nfse_fetch_nfse, s, req, &code);
        cJSON_Delete(req);
        if (code == NFSE_OK) {
            cJSON_DeleteItemFromObject(entry, "error");
            set_string(entry, "status", "authorized");
            set_string(entry, "chave_acesso", chave);
            set_string(entry, "nfse_xml", str(nfse, "xml"));
            journal_put(c->cfg->journal_dir, entry);
            reply_entry(c, entry, danfse(c->cfg, s, str(entry, "environment"), chave));
        } else {
            nfse_error(c, code, cJSON_Duplicate(nfse, 1));
        }
        cJSON_Delete(nfse);
    } else if (code == NFSE_OK) {
        /* The RFB has no NFS-e for it: send the same signed bytes again.
         * The DPS id is in them, so the RFB can never issue it twice. */
        submit(c, s, entry);
    } else {
        nfse_error(c, code, cJSON_Duplicate(found, 1));
    }
    cJSON_Delete(found);
    nfse_session_close(s);
    cJSON_Delete(entry);
}

static int all_digits(const char *text, size_t n) {
    if (!text || strlen(text) != n) return 0;
    for (size_t i = 0; i < n; i++)
        if (text[i] < '0' || text[i] > '9') return 0;
    return 1;
}

static int iso_date(const char *text) {
    if (!text || strlen(text) != 10 || text[4] != '-' || text[7] != '-') return 0;
    for (size_t i = 0; i < 10; i++)
        if (i != 4 && i != 7 && (text[i] < '0' || text[i] > '9')) return 0;
    return 1;
}

/* Whether a municipality has a service code (cTribNac + cTribMun) on a
 * date, and its ISSQN rate: ADN's municipal parameters, which answer only
 * over mutual TLS, hence the card. Nothing is signed. */
static void municipal_rate(ctx *c) {
    cJSON *body = parse_body(c);
    const char *environment = str(body, "environment"), *municipality = str(body, "municipality");
    const char *nac = str(body, "c_trib_nac"), *mun = str(body, "c_trib_mun"), *date = str(body, "date");
    if (!environment || (strcmp(environment, "staging") != 0 && strcmp(environment, "production") != 0) ||
        !all_digits(municipality, 7) || !all_digits(nac, 6) || !all_digits(mun, 3) || !iso_date(date)) {
        cJSON_Delete(body);
        return error(c, 400, "input",
                     "environment, a 7-digit municipality, a 6-digit c_trib_nac, a 3-digit c_trib_mun and a "
                     "YYYY-MM-DD date are required");
    }
    const messages *m = c->cfg->messages;
    char service[16], detail[DETAIL_SIZE];
    snprintf(service, sizeof service, "%.2s.%.2s.%.2s.%s", nac, nac + 2, nac + 4, mun);
    /* libnfse reads the municipal parameters from production ADN in both
     * environments, so the dialog names production. */
    snprintf(detail, sizeof detail, m->rate_detail, service, municipality, date, m->production, c->origin);
    nfse_session *s = open_with_user(c, m->rate_title, detail, str(body, "cnpj"));
    if (!s) return cJSON_Delete(body);
    cJSON *req = connection(c->cfg, environment);
    cJSON_AddStringToObject(req, "municipality", municipality);
    cJSON_AddStringToObject(req, "c_trib_nac", nac);
    cJSON_AddStringToObject(req, "c_trib_mun", mun);
    cJSON_AddStringToObject(req, "date", date);
    cJSON_Delete(body);
    int code;
    cJSON *resp = nfse_session_call(nfse_municipal_rate, s, req, &code);
    nfse_session_close(s);
    cJSON_Delete(req);
    if (code != NFSE_OK) return nfse_error(c, code, resp);
    reply(c, 200, resp);
}

/* The codes a municipality has under a cTribNac on a date, with their
 * rates, and its convênio: libnfse scans ADN's municipal parameters in one
 * session, so one PIN. Nothing is signed. */
static void municipal_codes(ctx *c) {
    cJSON *body = parse_body(c);
    const char *environment = str(body, "environment"), *municipality = str(body, "municipality");
    const char *nac = str(body, "c_trib_nac"), *date = str(body, "date");
    if (!environment || (strcmp(environment, "staging") != 0 && strcmp(environment, "production") != 0) ||
        !all_digits(municipality, 7) || !all_digits(nac, 6) || !iso_date(date)) {
        cJSON_Delete(body);
        return error(c, 400, "input",
                     "environment, a 7-digit municipality, a 6-digit c_trib_nac and a YYYY-MM-DD date are required");
    }
    const messages *m = c->cfg->messages;
    char service[16], detail[DETAIL_SIZE];
    snprintf(service, sizeof service, "%.2s.%.2s.%.2s", nac, nac + 2, nac + 4);
    snprintf(detail, sizeof detail, m->codes_detail, service, municipality, date, m->production, c->origin);
    nfse_session *s = open_with_user(c, m->codes_title, detail, str(body, "cnpj"));
    if (!s) return cJSON_Delete(body);
    cJSON *req = connection(c->cfg, environment);
    cJSON_AddStringToObject(req, "municipality", municipality);
    cJSON_AddStringToObject(req, "c_trib_nac", nac);
    cJSON_AddStringToObject(req, "date", date);
    cJSON_Delete(body);
    int code;
    cJSON *resp = nfse_session_call(nfse_municipal_codes, s, req, &code);
    nfse_session_close(s);
    cJSON_Delete(req);
    if (code != NFSE_OK) return nfse_error(c, code, resp);
    reply(c, 200, resp);
}

static void journal(ctx *c) {
    cJSON *all = journal_list(c->cfg->journal_dir);
    cJSON *entries = cJSON_CreateArray();
    cJSON *entry;
    cJSON_ArrayForEach(entry, all) {
        const char *origin = str(entry, "origin");
        if (!origin || strcmp(origin, c->origin) != 0) continue;
        cJSON *item = cJSON_Duplicate(entry, 1);
        cJSON_DeleteItemFromObject(item, "origin");
        cJSON_DeleteItemFromObject(item, "cnpj");
        cJSON_AddItemToArray(entries, item);
    }
    cJSON_Delete(all);
    cJSON *body = cJSON_CreateObject();
    cJSON_AddItemToObject(body, "entries", entries);
    reply(c, 200, body);
}

/* The server has the outcome: the entry can go. */
static void forget(ctx *c) {
    const char *dps_id = c->req->path + strlen("/v1/journal/");
    cJSON *entry = own_entry(c, dps_id);
    if (!entry) return error(c, 404, "not_found", "no such DPS in the journal");
    cJSON_Delete(entry);
    if (journal_remove(c->cfg->journal_dir, dps_id) != 0) return error(c, 500, "internal", "cannot remove it");
    reply(c, 204, NULL);
}

void agent_handle(const agent_config *cfg, const agent_request *req, agent_response *resp) {
    *resp = (agent_response){0};
    ctx c = {cfg, req, resp, NULL};
    if (!host_ok(&c)) return error(&c, 403, "forbidden", "wrong Host");
    c.origin = allowed_origin(cfg, req);
    if (!c.origin) return error(&c, 403, "forbidden", "origin not allowed");
    if (req->body_len > AGENT_MAX_BODY) return error(&c, 413, "input", "the body is too large");

    static const struct {
        const char *path, *method;
        int prefix, needs_pairing;
        void (*handler)(ctx *);
    } routes[] = {
        {"/v1/status", "GET", 0, 0, status},
        {"/v1/pair", "POST", 0, 0, pair},
        {"/v1/certificates", "GET", 0, 1, certificates},
        {"/v1/login", "POST", 0, 1, login},
        {"/v1/issue", "POST", 0, 1, issue},
        {"/v1/settle", "POST", 0, 1, settle},
        {"/v1/journal", "GET", 0, 1, journal},
        {"/v1/journal/", "DELETE", 1, 1, forget},
        {"/v1/municipal_rate", "POST", 0, 1, municipal_rate},
        {"/v1/municipal_codes", "POST", 0, 1, municipal_codes},
    };
    for (size_t i = 0; i < sizeof routes / sizeof routes[0]; i++) {
        size_t len = strlen(routes[i].path);
        if (routes[i].prefix ? strncmp(req->path, routes[i].path, len) != 0 : strcmp(req->path, routes[i].path) != 0)
            continue;
        if (strcmp(req->method, "OPTIONS") == 0) return preflight(&c);
        if (strcmp(req->method, routes[i].method) != 0) return error(&c, 405, "method", "method not allowed");
        if (routes[i].needs_pairing && !paired(&c)) return error(&c, 401, "unpaired", "pair with the agent first");
        return routes[i].handler(&c);
    }
    error(&c, 404, "not_found", "no such endpoint");
}
