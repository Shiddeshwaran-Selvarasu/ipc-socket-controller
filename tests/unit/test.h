/* Just enough of a test framework. */

#pragma once

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "%s:%d: failed: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

/* The same with a note on which case of a table it was. */
#define CHECK_CASE(cond, name)                                                             \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            fprintf(stderr, "%s:%d: failed for %s: %s\n", __FILE__, __LINE__, name, #cond); \
            exit(1);                                                                       \
        }                                                                                  \
    } while (0)
