/**
 ******************************************************************************
 * @file    acl.c
 * @brief   Access rules.
 ******************************************************************************
 */

#include "acl.h"

#include <grp.h>
#include <pwd.h>
#include <stdlib.h>
#include <unistd.h>

#include "topic.h"

#define ALL_VERBS (ACL_CONNECT | ACL_PUBLISH | ACL_SUBSCRIBE | ACL_SEND | ACL_CALL | ACL_ADMIN)

typedef enum { WHO_ANYONE, WHO_USER, WHO_GROUP, WHO_SERVICE } who_kind_t;

struct acl_rule {
    bool       allow;
    who_kind_t kind;
    uint32_t   id;      /* uid or gid */
    char      *service;
    unsigned   verbs;
    char      *pattern;
};

static const struct {
    const char *name;
    unsigned    verb;
} VERBS[] = {
    { "connect", ACL_CONNECT }, { "publish", ACL_PUBLISH }, { "subscribe", ACL_SUBSCRIBE },
    { "send", ACL_SEND },       { "call", ACL_CALL },       { "admin", ACL_ADMIN },
    { "*", ALL_VERBS },
};

static slice_t next_word(slice_t *line)
{
    while (line->n && (*line->p == ' ' || *line->p == '\t')) {
        line->p++;
        line->n--;
    }
    slice_t word = { line->p, 0 };
    while (line->n && *line->p != ' ' && *line->p != '\t') {
        line->p++;
        line->n--;
        word.n++;
    }
    return word;
}

static bool strip_prefix(slice_t *s, slice_t prefix)
{
    if (s->n <= prefix.n || memcmp(s->p, prefix.p, prefix.n) != 0)
        return false;
    s->p += prefix.n;
    s->n -= prefix.n;
    return true;
}

static bool parse_verbs(slice_t word, unsigned *verbs)
{
    *verbs = 0;
    while (word.n) {
        const char *comma = memchr(word.p, ',', word.n);
        slice_t name = { word.p, comma ? (size_t)(comma - word.p) : word.n };
        unsigned verb = 0;

        for (size_t i = 0; i < ARRAY_LEN(VERBS); i++) {
            if (slice_is(name, VERBS[i].name))
                verb = VERBS[i].verb;
        }
        if (!verb)
            return false;
        *verbs |= verb;

        size_t used = name.n + (comma ? 1 : 0);
        word.p += used;
        word.n -= used;
    }
    return *verbs != 0;
}

/* Fills in the subject. Returns NULL when it is fine, otherwise the reason. */
static const char *parse_who(slice_t word, acl_rule_t *rule)
{
    uint64_t number;

    if (slice_is(word, "*")) {
        rule->kind = WHO_ANYONE;
        return NULL;
    }

    if (strip_prefix(&word, SLICE("service:"))) {
        rule->kind = WHO_SERVICE;
        rule->service = slice_dup(word);
        return rule->service ? NULL : "out of memory";
    }

    bool user = strip_prefix(&word, SLICE("user:"));
    if (!user && !strip_prefix(&word, SLICE("group:")))
        return "expected *, user:, group: or service:";

    rule->kind = user ? WHO_USER : WHO_GROUP;
    if (slice_to_u64(word, &number) && number < UINT32_MAX) {
        rule->id = (uint32_t)number;
        return NULL;
    }

    char *name = slice_dup(word);
    if (!name)
        return "out of memory";
    const struct passwd *pw = user ? getpwnam(name) : NULL;
    const struct group *gr = user ? NULL : getgrnam(name);
    free(name);
    if (!pw && !gr)
        return user ? "no such user" : "no such group";
    rule->id = pw ? pw->pw_uid : gr->gr_gid;
    return NULL;
}

int acl_add(acl_t *acl, slice_t line, const char **error)
{
    slice_t action = next_word(&line);
    slice_t who = next_word(&line);
    slice_t verbs = next_word(&line);
    slice_t pattern = next_word(&line);
    acl_rule_t rule = { 0 };

    *error = NULL;
    if (slice_is(action, "allow"))
        rule.allow = true;
    else if (!slice_is(action, "deny"))
        *error = "a rule starts with allow or deny";

    if (!*error)
        *error = parse_who(who, &rule);
    if (!*error && !parse_verbs(verbs, &rule.verbs))
        *error = "unknown verb";
    if (!*error && !topic_pattern_valid(pattern))
        *error = "missing or invalid pattern";
    if (!*error && next_word(&line).n)
        *error = "unexpected text after the pattern";
    if (!*error && !(rule.pattern = slice_dup(pattern)))
        *error = "out of memory";

    acl_rule_t *rules = *error ? NULL : realloc(acl->rules, (acl->count + 1) * sizeof(*rules));
    if (!rules) {
        if (!*error)
            *error = "out of memory";
        free(rule.service);
        free(rule.pattern);
        return -1;
    }

    acl->rules = rules;
    acl->rules[acl->count++] = rule;
    return 0;
}

void acl_free(acl_t *acl)
{
    for (size_t i = 0; i < acl->count; i++) {
        free(acl->rules[i].service);
        free(acl->rules[i].pattern);
    }
    free(acl->rules);
    memset(acl, 0, sizeof(*acl));
}

static bool applies_to(const acl_rule_t *rule, const acl_subject_t *who)
{
    switch (rule->kind) {
    case WHO_ANYONE:
        return true;
    case WHO_USER:
        return who->uid == rule->id;
    case WHO_SERVICE:
        return slice_is(who->service, rule->service);
    case WHO_GROUP:
        if (who->gid == rule->id)
            return true;
        for (size_t i = 0; i < who->group_count; i++) {
            if (who->groups[i] == rule->id)
                return true;
        }
        return false;
    }
    return false;
}

/* A plain "*" in a rule covers "$" topics as well. */
static bool covers(const char *pattern, slice_t object)
{
    return strcmp(pattern, "*") == 0 || strcmp(pattern, "#") == 0 || topic_match(slice_str(pattern), object);
}

bool acl_check(const acl_t *acl, const acl_subject_t *who, acl_verb_t verb, slice_t object, slice_t alias)
{
    for (size_t i = 0; i < acl->count; i++) {
        const acl_rule_t *rule = &acl->rules[i];
        if ((rule->verbs & verb) && applies_to(rule, who) &&
            (covers(rule->pattern, object) || (alias.n && covers(rule->pattern, alias))))
            return rule->allow;
    }

    if (verb == ACL_ADMIN)
        return who->uid == 0 || who->uid == geteuid();
    return !acl->default_deny;
}
