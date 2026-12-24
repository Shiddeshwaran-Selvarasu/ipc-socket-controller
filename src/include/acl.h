/**
 ******************************************************************************
 * @file    acl.h
 * @brief   Access rules. The first rule that matches decides, and if none does
 *          the default applies.
 *
 *   allow|deny  <who>  <verbs>  <pattern>
 *
 *   who      *, user:<name or uid>, group:<name or gid>, service:<name>
 *   verbs    comma-separated: connect, publish, subscribe, send, call, admin, *
 *   pattern  connect: name of the client, once for its service and once for its
 *            instance, both have to be allowed
 *            publish, subscribe: topic
 *            send, call: the receiver's service or instance name, or "$broker"
 *            admin: broker method
 ******************************************************************************
 */

#pragma once

#include <sys/types.h>

#include "util.h"

typedef enum {
    ACL_CONNECT   = 1 << 0,
    ACL_PUBLISH   = 1 << 1,
    ACL_SUBSCRIBE = 1 << 2,
    ACL_SEND      = 1 << 3,
    ACL_CALL      = 1 << 4,
    ACL_ADMIN     = 1 << 5,
} acl_verb_t;

typedef struct acl_rule acl_rule_t;

typedef struct {
    acl_rule_t *rules;
    size_t      count;
    bool        default_deny;
} acl_t;

/* Who is asking. The ids come from the kernel, not from the client. */
typedef struct {
    uid_t        uid;
    gid_t        gid;
    const gid_t *groups;
    size_t       group_count;
    slice_t      service;
} acl_subject_t;

/* Parses one rule. On failure returns -1 and points `error` at the reason. */
int  acl_add(acl_t *acl, slice_t line, const char **error);
void acl_free(acl_t *acl);

static inline bool acl_active(const acl_t *acl)
{
    return acl->count > 0 || acl->default_deny;
}

/* `alias` is a second name for the same object, or empty. Without a matching
 * rule, admin is for root and the user the broker runs as. */
bool acl_check(const acl_t *acl, const acl_subject_t *who, acl_verb_t verb, slice_t object, slice_t alias);
