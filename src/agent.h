/* SPDX-License-Identifier: GPL-3.0-only */
/* The agent's HTTP API: what a page from an allowed origin may ask. It
 * knows nothing of sockets; server.c feeds it requests from civetweb. */
#ifndef AGENT_H
#define AGENT_H

#include <stddef.h>

#include "messages.h"

#define AGENT_VERSION "0.1.0"
#define AGENT_PORT 1917
#define AGENT_MAX_BODY (1024 * 1024)
#define AGENT_MAX_HEADERS 8

typedef struct {
    const char *const *origins; /* allowed page origins */
    size_t origin_count;
    const char *pairing_store; /* the pairing file */
    const char *journal_dir;   /* where signed DPS wait for their outcome */
    const char *module;        /* the PKCS#11 module */
    int port;
    const messages *messages;
    /* Optional RFB overrides, for tests. */
    const char *sefin_url;
    const char *adn_url;
    const char *ca_bundle;
    const char *recovery_delays_ms; /* a JSON array, e.g. "[10]" */
} agent_config;

typedef struct {
    const char *name;
    const char *value;
} agent_header;

typedef struct {
    const char *method;
    const char *path;
    const agent_header *headers;
    size_t header_count;
    const char *body;
    size_t body_len;
} agent_request;

typedef struct {
    int status;
    agent_header headers[AGENT_MAX_HEADERS]; /* values are static or the origin */
    size_t header_count;
    char *body; /* JSON, or NULL; release with agent_response_free */
} agent_response;

void agent_handle(const agent_config *cfg, const agent_request *req, agent_response *resp);
void agent_response_free(agent_response *resp);

/* A request header, without regard to case, or NULL. */
const char *agent_request_header(const agent_request *req, const char *name);

/* A response header, without regard to case, or NULL. */
const char *agent_response_header(const agent_response *resp, const char *name);

#endif
