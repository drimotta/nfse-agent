/* SPDX-License-Identifier: GPL-3.0-only */
#define _DEFAULT_SOURCE
#include "journal.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define ID_LEN 45
#define MAX_ENTRY (4 * 1024 * 1024)

int journal_valid_id(const char *id) {
    if (!id || strlen(id) != ID_LEN || strncmp(id, "DPS", 3) != 0) return 0;
    for (const char *p = id + 3; *p; p++)
        if (*p < '0' || *p > '9') return 0;
    return 1;
}

static int path_of(const char *dir, const char *id, const char *suffix, char *path, size_t size) {
    return snprintf(path, size, "%s/%s%s", dir, id, suffix) < (int)size ? 0 : -1;
}

int journal_put(const char *dir, const cJSON *entry) {
    const char *id = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(entry, "dps_id"));
    if (!journal_valid_id(id)) return -1;
    mkdir(dir, 0700);
    char path[1024], tmp[1024];
    if (path_of(dir, id, ".json", path, sizeof path) || path_of(dir, id, ".tmp", tmp, sizeof tmp)) return -1;
    char *text = cJSON_PrintUnformatted(entry);
    if (!text) return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    int ok = fd >= 0;
    size_t len = strlen(text);
    for (size_t off = 0; ok && off < len;) {
        ssize_t n = write(fd, text + off, len - off);
        ok = n > 0;
        off += ok ? (size_t)n : 0;
    }
    ok = ok && fsync(fd) == 0;
    if (fd >= 0) ok = close(fd) == 0 && ok;
    free(text);
    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

static cJSON *read_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    char *buf = malloc(MAX_ENTRY + 1);
    size_t n = buf ? fread(buf, 1, MAX_ENTRY, f) : 0;
    fclose(f);
    cJSON *parsed = buf ? cJSON_ParseWithLength(buf, n) : NULL;
    free(buf);
    return parsed;
}

cJSON *journal_get(const char *dir, const char *dps_id) {
    char path[1024];
    if (!journal_valid_id(dps_id) || path_of(dir, dps_id, ".json", path, sizeof path)) return NULL;
    return read_file(path);
}

static int by_name(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}

cJSON *journal_list(const char *dir) {
    cJSON *list = cJSON_CreateArray();
    DIR *d = opendir(dir);
    if (!d) return list;
    char *ids[1024];
    size_t n = 0;
    struct dirent *e;
    while ((e = readdir(d)) && n < sizeof ids / sizeof ids[0]) {
        size_t len = strlen(e->d_name);
        if (len != ID_LEN + 5 || strcmp(e->d_name + ID_LEN, ".json") != 0) continue;
        char *id = strndup(e->d_name, ID_LEN);
        if (id && journal_valid_id(id)) ids[n++] = id;
        else free(id);
    }
    closedir(d);
    qsort(ids, n, sizeof ids[0], by_name);
    for (size_t i = 0; i < n; i++) {
        cJSON *entry = journal_get(dir, ids[i]);
        if (entry) cJSON_AddItemToArray(list, entry);
        free(ids[i]);
    }
    return list;
}

int journal_remove(const char *dir, const char *dps_id) {
    char path[1024];
    if (!journal_valid_id(dps_id) || path_of(dir, dps_id, ".json", path, sizeof path)) return -1;
    return unlink(path) == 0 ? 0 : -1;
}
