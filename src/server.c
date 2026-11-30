/* SPDX-License-Identifier: GPL-3.0-only */
#include "server.h"

#include "civetweb.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Several threads accept connections, so a browser's idle, pre-opened
 * connection can't hold up the others; one request at a time is handled,
 * since there is one card and one journal. */
struct server {
    struct mg_context *ctx;
    const agent_config *cfg;
    pthread_mutex_t lock;
};

static int send_response(struct mg_connection *conn, const agent_response *r) {
    mg_response_header_start(conn, r->status);
    for (size_t i = 0; i < r->header_count; i++) mg_response_header_add(conn, r->headers[i].name, r->headers[i].value, -1);
    mg_response_header_add(conn, "Cache-Control", "no-store", -1);
    size_t len = r->body ? strlen(r->body) : 0;
    char length[32];
    snprintf(length, sizeof length, "%zu", len);
    if (r->body) mg_response_header_add(conn, "Content-Type", "application/json", -1);
    mg_response_header_add(conn, "Content-Length", length, -1);
    mg_response_header_send(conn);
    if (len) mg_write(conn, r->body, len);
    return r->status;
}

/* Reads the body, up to AGENT_MAX_BODY; *too_large when it is longer. */
static char *read_body(struct mg_connection *conn, const struct mg_request_info *ri, size_t *len, int *too_large) {
    *len = 0;
    *too_large = 0;
    if (ri->content_length > AGENT_MAX_BODY) {
        *too_large = 1;
        return NULL;
    }
    size_t cap = ri->content_length > 0 ? (size_t)ri->content_length : 0;
    char *body = malloc(cap + 1);
    if (!body) return NULL;
    while (*len < cap) {
        int n = mg_read(conn, body + *len, cap - *len);
        if (n <= 0) break;
        *len += (size_t)n;
    }
    body[*len] = '\0';
    return body;
}

static int handle(struct mg_connection *conn, void *data) {
    server *s = data;
    const struct mg_request_info *ri = mg_get_request_info(conn);
    agent_header headers[64];
    size_t count = 0;
    for (int i = 0; i < ri->num_headers && count < 64; i++)
        headers[count++] = (agent_header){ri->http_headers[i].name, ri->http_headers[i].value};
    size_t len;
    int too_large;
    char *body = read_body(conn, ri, &len, &too_large);
    agent_request req = {ri->request_method, ri->local_uri ? ri->local_uri : "/", headers, count,
                         body, too_large ? AGENT_MAX_BODY + 1 : len};
    agent_response resp;
    pthread_mutex_lock(&s->lock);
    agent_handle(s->cfg, &req, &resp);
    pthread_mutex_unlock(&s->lock);
    int status = send_response(conn, &resp);
    agent_response_free(&resp);
    free(body);
    return status;
}

/* civetweb's own messages, to stderr. */
static int log_message(const struct mg_connection *conn, const char *message) {
    (void)conn;
    fprintf(stderr, "nfse-agent: %s\n", message);
    return 1;
}

server *server_start(const agent_config *cfg) {
    server *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->cfg = cfg;
    pthread_mutex_init(&s->lock, NULL);
    char ports[32];
    snprintf(ports, sizeof ports, "127.0.0.1:%d", cfg->port);
    const char *options[] = {"listening_ports", ports, "num_threads", "4", "request_timeout_ms", "30000",
                             "enable_keep_alive", "no", "max_request_size", "16384", NULL};
    struct mg_callbacks callbacks = {0};
    callbacks.log_message = log_message;
    mg_init_library(0);
    s->ctx = mg_start(&callbacks, s, options);
    if (!s->ctx) {
        fprintf(stderr, "nfse-agent: cannot listen on %s\n", ports);
        pthread_mutex_destroy(&s->lock);
        free(s);
        return NULL;
    }
    mg_set_request_handler(s->ctx, "/", handle, s);
    return s;
}

void server_stop(server *s) {
    if (!s) return;
    mg_stop(s->ctx);
    mg_exit_library();
    pthread_mutex_destroy(&s->lock);
    free(s);
}
