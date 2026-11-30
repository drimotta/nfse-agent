/* SPDX-License-Identifier: GPL-3.0-only */
/* The journal: every DPS the agent signed, kept until the web app says the
 * server has recorded its outcome. A closed tab or a crash between submitting
 * and recording leaves the entry here, so the outcome can be recovered.
 * One JSON file per DPS id, in a directory only the user can read. */
#ifndef JOURNAL_H
#define JOURNAL_H

#include "cJSON.h"

/* 1 when id is a DPS id: "DPS" and 42 digits. Nothing else names a file. */
int journal_valid_id(const char *id);

/* Writes (or replaces) the entry named by its "dps_id". 0 or -1. */
int journal_put(const char *dir, const cJSON *entry);

/* The entry, or NULL. The caller deletes it. */
cJSON *journal_get(const char *dir, const char *dps_id);

/* Every entry, ordered by DPS id. Never NULL. */
cJSON *journal_list(const char *dir);

/* 0, or -1 when there is no such entry. */
int journal_remove(const char *dir, const char *dps_id);

#endif
