/* SPDX-License-Identifier: GPL-3.0-only */
/* nfse-agent: lets an allowed Cascalho page use the card on this machine,
 * through http://127.0.0.1:1917. */
#define _DEFAULT_SOURCE
#include "agent.h"
#include "server.h"
#include "ui.h"

#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_ORIGINS 16

static void usage(void) {
    fprintf(stderr,
            "usage: nfse-agent --origin https://SITE [--origin ...] [--module PATH] [--port N]\n"
            "                  [--language pt-BR|en-US] [--data-dir DIR]\n"
            "                  [--sefin-url URL --adn-url URL --ca-bundle PEM --recovery-delays-ms JSON]\n");
    exit(2);
}

static const char *default_module(void) {
    static const char *candidates[] = {
        "/opt/homebrew/lib/opensc-pkcs11.so", "/usr/local/lib/opensc-pkcs11.so",
        "/Library/OpenSC/lib/opensc-pkcs11.so", "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
        "/usr/lib/aarch64-linux-gnu/opensc-pkcs11.so", "/usr/lib64/opensc-pkcs11.so",
        "/usr/lib/opensc-pkcs11.so", NULL};
    for (const char **c = candidates; *c; c++)
        if (access(*c, R_OK) == 0) return *c;
    return candidates[0];
}

/* ~/Library/Application Support/nfse-agent on macOS, else
 * $XDG_CONFIG_HOME/nfse-agent or ~/.config/nfse-agent. */
static int default_data_dir(char *path, size_t size) {
    const char *home = getenv("HOME");
    if (!home) return -1;
#ifdef __APPLE__
    snprintf(path, size, "%s/Library/Application Support/nfse-agent", home);
#else
    const char *xdg = getenv("XDG_CONFIG_HOME");
    if (xdg && *xdg) snprintf(path, size, "%s/nfse-agent", xdg);
    else snprintf(path, size, "%s/.config/nfse-agent", home);
#endif
    return 0;
}

int main(int argc, char **argv) {
    const char *origins[MAX_ORIGINS];
    const char *data_dir = NULL, *language = NULL;
    agent_config cfg = {.origins = origins, .port = AGENT_PORT};
    for (int i = 1; i < argc; i += 2) {
        const char *a = argv[i];
        const char *v = i + 1 < argc ? argv[i + 1] : NULL;
        if (!v) usage();
        if (strcmp(a, "--origin") == 0 && cfg.origin_count < MAX_ORIGINS) origins[cfg.origin_count++] = v;
        else if (strcmp(a, "--module") == 0) cfg.module = v;
        else if (strcmp(a, "--port") == 0) cfg.port = atoi(v);
        else if (strcmp(a, "--language") == 0) language = v;
        else if (strcmp(a, "--data-dir") == 0) data_dir = v;
        else if (strcmp(a, "--sefin-url") == 0) cfg.sefin_url = v;
        else if (strcmp(a, "--adn-url") == 0) cfg.adn_url = v;
        else if (strcmp(a, "--ca-bundle") == 0) cfg.ca_bundle = v;
        else if (strcmp(a, "--recovery-delays-ms") == 0) cfg.recovery_delays_ms = v;
        else usage();
    }
    cfg.messages = messages_for(language);
    if (cfg.origin_count == 0 || cfg.port <= 0 || cfg.port > 65535 || !cfg.messages) usage();
    if (!cfg.module) cfg.module = default_module();

    static char dir[1024], store[1100], journal[1100];
    if (data_dir) snprintf(dir, sizeof dir, "%s", data_dir);
    else if (default_data_dir(dir, sizeof dir) != 0) {
        fprintf(stderr, "nfse-agent: no HOME for the data directory\n");
        return 1;
    }
    mkdir(dir, 0700);
    snprintf(store, sizeof store, "%s/pairings", dir);
    snprintf(journal, sizeof journal, "%s/journal", dir);
    cfg.pairing_store = store;
    cfg.journal_dir = journal;

    /* Waits for a signal to stop, in this thread only. */
    sigset_t stop;
    sigemptyset(&stop);
    sigaddset(&stop, SIGINT);
    sigaddset(&stop, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &stop, NULL);
    signal(SIGPIPE, SIG_IGN);

    server *s = server_start(&cfg);
    if (!s) return 1;
    fprintf(stderr, "nfse-agent %s listening on 127.0.0.1:%d\n", AGENT_VERSION, cfg.port);
    ui_main(&stop);
    server_stop(s);
    return 0;
}
