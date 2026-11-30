/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../src/journal.h"
#include "check.h"

#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

int check_failures = 0;

static char dir[256];
static const char *ID1 = "DPS310620021234567800019502026000001130120000";
static const char *ID2 = "DPS310620021234567800019502026000001130120001";

static void fresh_dir(void) {
    snprintf(dir, sizeof dir, "/tmp/nfse-agent-journal-%d", getpid());
    char cmd[300];
    snprintf(cmd, sizeof cmd, "rm -rf %s", dir);
    CHECK(system(cmd) == 0);
}

static cJSON *entry(const char *id, const char *status) {
    cJSON *e = cJSON_CreateObject();
    cJSON_AddStringToObject(e, "dps_id", id);
    cJSON_AddStringToObject(e, "status", status);
    cJSON_AddStringToObject(e, "signed_xml", "<DPS/>");
    return e;
}

static void keeps_an_entry_until_it_is_removed(void) {
    fresh_dir();
    cJSON *e = entry(ID1, "submitting");
    CHECK(journal_put(dir, e) == 0);
    cJSON_Delete(e);
    cJSON *got = journal_get(dir, ID1);
    CHECK_STR(cJSON_GetStringValue(cJSON_GetObjectItem(got, "status")), "submitting");
    cJSON_Delete(got);

    e = entry(ID1, "authorized");
    CHECK(journal_put(dir, e) == 0);
    cJSON_Delete(e);
    got = journal_get(dir, ID1);
    CHECK_STR(cJSON_GetStringValue(cJSON_GetObjectItem(got, "status")), "authorized");
    cJSON_Delete(got);

    CHECK(journal_remove(dir, ID1) == 0);
    CHECK(journal_get(dir, ID1) == NULL);
    CHECK(journal_remove(dir, ID1) == -1);
}

static void lists_every_entry_in_order(void) {
    fresh_dir();
    cJSON *list = journal_list(dir);
    CHECK(cJSON_IsArray(list) && cJSON_GetArraySize(list) == 0);
    cJSON_Delete(list);
    cJSON *a = entry(ID2, "unknown"), *b = entry(ID1, "rejected");
    journal_put(dir, a);
    journal_put(dir, b);
    cJSON_Delete(a);
    cJSON_Delete(b);
    list = journal_list(dir);
    CHECK(cJSON_GetArraySize(list) == 2);
    CHECK_STR(cJSON_GetStringValue(cJSON_GetObjectItem(cJSON_GetArrayItem(list, 0), "dps_id")), ID1);
    CHECK_STR(cJSON_GetStringValue(cJSON_GetObjectItem(cJSON_GetArrayItem(list, 1), "dps_id")), ID2);
    cJSON_Delete(list);
}

static void only_the_user_can_read_it(void) {
    fresh_dir();
    cJSON *e = entry(ID1, "submitting");
    journal_put(dir, e);
    cJSON_Delete(e);
    struct stat st;
    CHECK(stat(dir, &st) == 0 && (st.st_mode & 077) == 0);
    char path[400];
    snprintf(path, sizeof path, "%s/%s.json", dir, ID1);
    CHECK(stat(path, &st) == 0 && (st.st_mode & 077) == 0);
}

static void refuses_ids_that_are_not_dps_ids(void) {
    fresh_dir();
    const char *bad[] = {"../etc/passwd", "DPS1", "", "DPS31062002123456780001950202600000113012000X",
                         "DPS310620021234567800019502026000001130120000/x"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        cJSON *e = entry(bad[i], "submitting");
        CHECK(journal_put(dir, e) == -1);
        cJSON_Delete(e);
        CHECK(journal_get(dir, bad[i]) == NULL);
        CHECK(journal_remove(dir, bad[i]) == -1);
    }
    CHECK(journal_valid_id(ID1));
}

int main(void) {
    RUN(keeps_an_entry_until_it_is_removed);
    RUN(lists_every_entry_in_order);
    RUN(only_the_user_can_read_it);
    RUN(refuses_ids_that_are_not_dps_ids);
    fresh_dir();
    return check_failures ? 1 : 0;
}
