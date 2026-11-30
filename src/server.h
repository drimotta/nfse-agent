/* SPDX-License-Identifier: GPL-3.0-only */
/* The HTTP server: civetweb on 127.0.0.1 only, one request at a time
 * (there is one card and one person), each handed to agent_handle. */
#ifndef SERVER_H
#define SERVER_H

#include "agent.h"

typedef struct server server;

/* Starts listening; NULL (with a message on stderr) when it cannot. */
server *server_start(const agent_config *cfg);
void server_stop(server *s);

#endif
