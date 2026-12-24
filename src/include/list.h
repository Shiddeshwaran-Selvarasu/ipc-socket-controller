/**
 ******************************************************************************
 * @file    list.h
 * @brief   Intrusive doubly linked list. The head is a node of its own, so an
 *          empty list points at itself and no operation needs a NULL check.
 ******************************************************************************
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>

typedef struct list {
    struct list *prev;
    struct list *next;
} list_t;

#define list_entry(ptr, type, member) ((type *)(void *)((char *)(ptr) - offsetof(type, member)))
#define list_first(head, type, member) list_entry((head)->next, type, member)

#define list_each(it, head, type, member)                                      \
    for (type *it = list_entry((head)->next, type, member);                    \
         &it->member != (head);                                                \
         it = list_entry(it->member.next, type, member))

/* Safe against removal of the current item, not of the one after it. */
#define list_each_safe(it, tmp, head, type, member)                            \
    for (type *it = list_entry((head)->next, type, member),                    \
              *tmp = list_entry(it->member.next, type, member);                \
         &it->member != (head);                                                \
         it = tmp, tmp = list_entry(it->member.next, type, member))

static inline void list_init(list_t *l)
{
    l->prev = l;
    l->next = l;
}

static inline bool list_empty(const list_t *l)
{
    return l->next == l;
}

static inline void list_link(list_t *n, list_t *prev, list_t *next)
{
    n->prev = prev;
    n->next = next;
    prev->next = n;
    next->prev = n;
}

static inline void list_push_back(list_t *head, list_t *n)
{
    list_link(n, head->prev, head);
}

static inline void list_push_front(list_t *head, list_t *n)
{
    list_link(n, head, head->next);
}

/* Leaves the node pointing at itself, so removing it twice is harmless. */
static inline void list_remove(list_t *n)
{
    n->prev->next = n->next;
    n->next->prev = n->prev;
    list_init(n);
}

/* Moves everything in `from` to the front of `head`, keeping its order. */
static inline void list_splice_front(list_t *head, list_t *from)
{
    if (list_empty(from))
        return;

    list_t *first = from->next;
    list_t *last = from->prev;

    last->next = head->next;
    head->next->prev = last;
    head->next = first;
    first->prev = head;
    list_init(from);
}
