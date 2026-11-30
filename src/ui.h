/* SPDX-License-Identifier: GPL-3.0-only */
/* The only dialogs the agent shows: allow a site, and pick a certificate
 * and type its PIN. ui_cocoa.m implements them on macOS, ui_gtk.c on
 * Linux, and ui_fake.c scripts them for tests. */
#ifndef UI_H
#define UI_H

#include <signal.h>
#include <stddef.h>

typedef struct {
    const char *token;     /* the token's label */
    const char *holder;    /* the name on the certificate */
    const char *document;  /* its CNPJ or CPF, formatted */
    const char *not_after; /* expiry, YYYY-MM-DD */
} ui_cert;

/* The dialogs' words, in the agent's language (see messages.c). */
typedef struct {
    const char *allow, *deny, *sign, *cancel, *pin, *certificate, *expires;
} ui_words;

/* Runs the dialogs' loop on the main thread until SIGINT or SIGTERM, which
 * the caller has blocked. The dialogs are asked for from the server's
 * thread; each implementation hands them to the main thread and waits. */
void ui_main(const sigset_t *stop);

/* Asks a yes/no question. 1 = yes, 0 = no or closed. */
int ui_confirm(const ui_words *w, const char *title, const char *detail);

/* Lists the certificates, with `preselected` chosen, and asks for the PIN.
 * On 1 (sign) *chosen and pin are set; 0 means cancelled. pin holds
 * pin_size bytes, the NUL included. */
int ui_pick_certificate(const ui_words *w, const char *title, const char *detail, const ui_cert *certs,
                        size_t count, size_t preselected, size_t *chosen, char *pin, size_t pin_size);

#endif
