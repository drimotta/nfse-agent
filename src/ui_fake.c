/* SPDX-License-Identifier: GPL-3.0-only */
/* Scripted dialogs for tests, driven by NFSE_AGENT_FAKE_UI or by the file
 * named in NFSE_AGENT_FAKE_UI_FILE (read at every dialog, so a running
 * agent can be scripted):
 *   "confirm=yes|no;pick=<index>|default;pin=<pin>"   or   "cancel"
 * Each dialog is appended to NFSE_AGENT_FAKE_UI_LOG when set, as
 * kind<TAB>title<TAB>detail<TAB>certificates, so tests can check what the
 * user would have seen. */
#include "ui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *setting(const char *key, char *buf, size_t size) {
    static char from_file[512];
    const char *spec = getenv("NFSE_AGENT_FAKE_UI");
    const char *file = getenv("NFSE_AGENT_FAKE_UI_FILE");
    if (file) {
        FILE *f = fopen(file, "r");
        if (!f) return NULL;
        size_t n = fread(from_file, 1, sizeof from_file - 1, f);
        fclose(f);
        from_file[n] = '\0';
        from_file[strcspn(from_file, "\n")] = '\0';
        spec = from_file;
    }
    if (!spec) return NULL;
    size_t klen = strlen(key);
    for (const char *p = spec; *p;) {
        const char *end = strchr(p, ';');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        if (len > klen && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            size_t vlen = len - klen - 1;
            if (vlen >= size) vlen = size - 1;
            memcpy(buf, p + klen + 1, vlen);
            buf[vlen] = '\0';
            return buf;
        }
        p += len + (end ? 1 : 0);
    }
    return NULL;
}

static void log_dialog(const char *kind, const char *title, const char *detail, const ui_cert *certs,
                       size_t count, size_t preselected) {
    const char *path = getenv("NFSE_AGENT_FAKE_UI_LOG");
    if (!path) return;
    FILE *f = fopen(path, "a");
    if (!f) return;
    fprintf(f, "%s\t%s\t", kind, title);
    /* One line per dialog: the detail's line breaks are written as \n. */
    for (const char *p = detail ? detail : ""; *p; p++) *p == '\n' ? fputs("\\n", f) : fputc(*p, f);
    fputc('\t', f);
    for (size_t i = 0; i < count; i++)
        fprintf(f, "%s%s%s|%s|%s|%s", i ? "; " : "", i == preselected ? "*" : "", certs[i].holder,
                certs[i].document, certs[i].not_after, certs[i].token);
    fprintf(f, "\n");
    fclose(f);
}

void ui_main(const sigset_t *stop) {
    int sig;
    sigwait(stop, &sig);
}

int ui_confirm(const ui_words *w, const char *title, const char *detail) {
    (void)w;
    log_dialog("confirm", title, detail, NULL, 0, 0);
    char v[16];
    return setting("confirm", v, sizeof v) && strcmp(v, "yes") == 0;
}

int ui_pick_certificate(const ui_words *w, const char *title, const char *detail, const ui_cert *certs,
                        size_t count, size_t preselected, size_t *chosen, char *pin, size_t pin_size) {
    (void)w;
    log_dialog("pick", title, detail, certs, count, preselected);
    char v[64];
    if (!setting("pick", v, sizeof v)) return 0;
    size_t i = strcmp(v, "default") == 0 ? preselected : (size_t)strtoul(v, NULL, 10);
    if (i >= count || !setting("pin", pin, pin_size)) return 0;
    *chosen = i;
    return 1;
}
