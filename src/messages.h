/* SPDX-License-Identifier: GPL-3.0-only */
/* What the dialogs say, in pt-BR (the default) or en-US. The page never
 * supplies any of it: the issue dialog is filled from the DPS itself. */
#ifndef MESSAGES_H
#define MESSAGES_H

#include "ui.h"

typedef struct {
    const char *language;
    ui_words words;
    const char *pair_title;
    const char *pair_detail; /* origin */
    const char *login_title;
    const char *login_detail; /* origin */
    const char *issue_title;
    /* n_dps, serie, environment, taker, amount, competence, description, origin */
    const char *issue_detail;
    const char *settle_title;
    const char *settle_detail; /* dps id, origin */
    const char *rate_title;
    const char *rate_detail; /* service (II.SS.DD.CCC), municipality, date, environment, origin */
    const char *codes_title;
    const char *codes_detail; /* cTribNac (II.SS.DD), municipality, date, environment, origin */
    const char *staging, *production;
} messages;

/* The messages of a language tag, or NULL when there are none. */
const messages *messages_for(const char *language);

#endif
