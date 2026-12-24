#include "message.h"
#include "test.h"

#include <fcntl.h>
#include <unistd.h>

static void check_rewrite(const char *text, uint32_t drop, const char *extra, const char *expected)
{
    envelope_t env;
    buf_t b = { 0 };

    CHECK_CASE(!envelope_parse(slice_str(text), &env), text);
    envelope_rewrite(&b, &env, drop, slice_str(extra));
    buf_add(&b, "", 1);
    if (strcmp(b.data, expected) != 0) {
        fprintf(stderr, "%s\n  gave     %s\n  expected %s\n", text, b.data, expected);
        exit(1);
    }
    buf_free(&b);
}

int main(void)
{
    envelope_t env;
    slice_t s;
    uint64_t n;

    CHECK(!envelope_parse(SLICE("{\"topic\":\"t\",\"payload\":{\"target\":\"x\"},\"ttl_ms\":5,\"ack\":true,\"other\":1}"), &env));
    CHECK(envelope_string(&env, F_TOPIC, &s) && slice_is(s, "t"));
    CHECK(!(env.present & FIELD(F_TARGET)));
    CHECK(slice_is(env.raw[F_PAYLOAD], "{\"target\":\"x\"}"));
    CHECK(envelope_u64(&env, F_TTL, &n) && n == 5 && !envelope_u64(&env, F_TOPIC, &n) && !envelope_u64(&env, F_SEQ, &n));
    CHECK(envelope_true(&env, F_ACK) && !envelope_true(&env, F_TTL) && !envelope_true(&env, F_RETAIN));

    static const char *const bad[] = {
        "", "[]", "5", "{", "{\"a\":1}}", "{\"topic\":\"a\",\"topic\":\"b\"}", "{\"\\u0074opic\":\"a\"}", "{\"from\":1,\"\\u0066rom\":2}",
    };
    for (size_t i = 0; i < ARRAY_LEN(bad); i++)
        CHECK_CASE(envelope_parse(slice_str(bad[i]), &env), bad[i]);
    CHECK(!envelope_parse(SLICE("{\"\\u0061\":1,\"x\":1,\"x\":2}"), &env)); /* not ours, so not our business */

    check_rewrite("{}", 0, "\"a\":1", "{\"a\":1}");
    check_rewrite("{}", 0, "", "{}");
    check_rewrite(" { \"b\" : 2 } ", 0, "\"a\":1", " { \"b\" : 2,\"a\":1}");
    check_rewrite("{\"id\":1}", FIELD(F_ID), "", "{}");
    check_rewrite("{\"id\":1}", FIELD(F_ID), "\"id\":2", "{\"id\":2}");
    check_rewrite("{ \"x\" : [ 1 ] , \"id\":1, \"from\":\"y\",\"z\":3}", FIELD(F_ID) | FIELD(F_FROM), "\"from\":\"me\"",
                  "{ \"x\" : [ 1 ] ,  \"z\":3,\"from\":\"me\"}");
    check_rewrite("{\"from\":1,\"id\" : 2 , \"x\":3 , \"seq\" : 4 }", FIELD(F_ID) | FIELD(F_FROM) | FIELD(F_SEQ), "", "{ \"x\":3 }");
    check_rewrite("{\"from\":\"id\",\"id\":\"from\"}", FIELD(F_ID) | FIELD(F_FROM), "", "{}");
    check_rewrite("{\"x\":1,\"id\":2}", FIELD(F_ID), "\"id\":3", "{\"x\":1,\"id\":3}");
    check_rewrite("{\"x\":\",\",\"id\":2}", FIELD(F_ID), "\"id\":3", "{\"x\":\",\",\"id\":3}");
    check_rewrite("{\"payload\":\"}\"}", FIELD(F_ID), "\"a\":1", "{\"payload\":\"}\",\"a\":1}");

    /* Descriptors are closed with the last reference, and not before. */
    fdset_t *set = malloc(sizeof(*set));
    set->refs = 1;
    set->count = 1;
    set->fd[0] = open("/dev/null", O_RDONLY);
    int fd = set->fd[0];
    msg_t *a = msg_new(SLICE("{}"), set);
    msg_t *b = msg_new(SLICE("[]"), set);
    fdset_unref(set);
    CHECK(a && b && a->len == 2 && frame_get_header(a->data) == 2 && slice_is(msg_text(b), "[]"));
    msg_ref(a);
    msg_unref(a);
    msg_unref(a);
    CHECK(fcntl(fd, F_GETFD) >= 0);
    msg_unref(b);
    CHECK(fcntl(fd, F_GETFD) < 0);

    buf_t failed = { .failed = true };
    CHECK(!msg_from_buf(&failed, NULL) && !msg_new((slice_t){ "", 0 }, NULL));
    return 0;
}
