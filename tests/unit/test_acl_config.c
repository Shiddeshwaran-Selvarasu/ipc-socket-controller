#include "config.h"
#include "test.h"

#include <unistd.h>

static bool may(const acl_t *acl, uid_t uid, const char *service, acl_verb_t verb, const char *object, const char *alias)
{
    static const gid_t groups[] = { 50, 60 };
    acl_subject_t who = { .uid = uid, .gid = 40, .groups = groups, .group_count = 2, .service = slice_str(service) };
    return acl_check(acl, &who, verb, slice_str(object), slice_str(alias));
}

static void test_rules(void)
{
    static const char *const bad[] = {
        "", "allow", "permit * * *", "allow * *", "allow * fly *", "allow user: * *", "allow user:no-such-user * *",
        "allow group:no-such-group * *", "allow * * a+b", "allow * * * extra", "allow 5 * *", "allow * publish,,send *",
    };
    acl_t acl = { 0 };
    const char *error;

    CHECK(!acl_active(&acl) && may(&acl, 1, "", ACL_PUBLISH, "t", NULL));
    CHECK(!may(&acl, 1, "", ACL_ADMIN, "kick", NULL) && may(&acl, 0, "", ACL_ADMIN, "kick", NULL));
    CHECK(may(&acl, geteuid(), "", ACL_ADMIN, "kick", NULL));

    for (size_t i = 0; i < ARRAY_LEN(bad); i++) {
        error = NULL;
        CHECK_CASE(acl_add(&acl, slice_str(bad[i]), &error) < 0 && error, bad[i]);
    }
    CHECK(acl.count == 0);

    static const char *const rules[] = {
        "allow user:root *  *", "allow  service:boss\tsend,call  motor.+", "deny * send,call motor.#", "allow group:60 subscribe secret.#",
        "deny * subscribe secret.#", "deny user:7 * *", "allow user:8 admin kick",
    };
    for (size_t i = 0; i < ARRAY_LEN(rules); i++)
        CHECK_CASE(acl_add(&acl, slice_str(rules[i]), &error) == 0, rules[i]);

    CHECK(may(&acl, 0, "", ACL_CALL, "motor.x", NULL));
    CHECK(may(&acl, 1, "boss", ACL_CALL, "motor.x", NULL) && !may(&acl, 1, "boss", ACL_CALL, "motor", NULL));
    CHECK(!may(&acl, 1, "x", ACL_SEND, "motor.x", NULL) && may(&acl, 1, "x", ACL_PUBLISH, "motor.x", NULL));
    CHECK(!may(&acl, 1, "x", ACL_SEND, "harmless", "motor.x")); /* either name counts */
    CHECK(may(&acl, 1, "", ACL_SUBSCRIBE, "secret.x", NULL));   /* through group 60 */
    CHECK(!may(&acl, 7, "", ACL_PUBLISH, "t", NULL) && may(&acl, 1, "", ACL_PUBLISH, "t", NULL));
    CHECK(may(&acl, 8, "", ACL_ADMIN, "kick", NULL) && !may(&acl, 8, "", ACL_ADMIN, "forget", NULL));
    acl.default_deny = true;
    CHECK(!may(&acl, 1, "", ACL_PUBLISH, "t", NULL) && may(&acl, 0, "", ACL_PUBLISH, "$sys", NULL));
    acl_free(&acl);
}

static void test_settings(void)
{
    static const char *const bad[] = {
        "x=1", "=", "max_clients=", "max_clients=-1", "max_clients=0", "max_clients=1M", "max_message_size=1", "max_message_size=1Q",
        "call_timeout=5x", "call_timeout=99999999999999999999s", "overflow=maybe", "fsync=sometimes", "log_level=7", "socket_mode=rw",
        "acl_default=maybe",
    };
    config_t cfg;

    CHECK(config_init(&cfg) == 0);
    for (size_t i = 0; i < ARRAY_LEN(bad); i++)
        CHECK_CASE(config_set(&cfg, bad[i]) < 0, bad[i]);
    CHECK(config_set(&cfg, " max_message_size = 64K ") == 0 && cfg.max_message_size == 65536);
    CHECK(config_set(&cfg, "call_timeout=2m") == 0 && cfg.call_timeout_ms == 120000);
    CHECK(config_set(&cfg, "call_timeout=250") == 0 && cfg.call_timeout_ms == 250);
    CHECK(config_set(&cfg, "overflow=drop_old") == 0 && cfg.overflow == OVERFLOW_DROP_OLD);
    CHECK(config_set(&cfg, "state_dir=/x y") == 0 && strcmp(cfg.state_dir, "/x y") == 0);
    CHECK(config_set(&cfg, "state_dir=") == 0 && !cfg.state_dir);
    CHECK(config_set(&cfg, "socket_mode=0600") == 0 && cfg.socket_mode == 0600);
    CHECK(config_set(&cfg, "allow * * *") == 0 && cfg.acl.count == 1);
    config_free(&cfg);

    char path[] = "/tmp/ipc-unit-XXXXXX";
    FILE *f = fdopen(mkstemp(path), "w");
    fputs("# comment\n\n   # indented\nmax_clients = 5\r\nallow * subscribe #\nlog_level=warn", f);
    fclose(f);
    CHECK(config_init(&cfg) == 0 && config_load(&cfg, path) == 0);
    CHECK(cfg.max_clients == 5 && cfg.acl.count == 1 && cfg.log_level == LOG_LEVEL_WARN);
    config_free(&cfg);
    unlink(path);
}

int main(void)
{
    logger_level = LOG_LEVEL_NONE;
    test_rules();
    test_settings();
    return 0;
}
