/**
  ******************************************************************************
  * @file    logger.c
  * @author  Shiddeshwaran-S
  * @brief   Logger implementation file.
  ******************************************************************************
  */

#include "logger.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

/* A client that misbehaves must not be able to fill the disk through the log. */
#define MAX_LINES_PER_SECOND 200

logLevel_t logger_level = LOG_LEVEL_INFO;

/* Tag strings and syslog priorities aligned with logLevel_t enum indices */
static const char *const LOG_TAGS[] = { "NONE", "ERROR", "WARN", "INFO", "DEBUG" };
static const int LOG_SYSLOG_PRIORITY[] = { 7, 3, 4, 6, 7 };

bool logger_parse_level(const char *name, logLevel_t *level)
{
    for (int i = LOG_LEVEL_NONE; i <= LOG_LEVEL_DEBUG; i++) {
        if (strcasecmp(name, LOG_TAGS[i]) == 0) {
            *level = (logLevel_t)i;
            return true;
        }
    }
    return false;
}

/* Errors always get through, and at debug level so does everything else. */
static bool too_many(logLevel_t log_level)
{
    static time_t second;
    static unsigned lines, suppressed;
    struct timespec now;

    if (log_level == LOG_LEVEL_ERROR || logger_level == LOG_LEVEL_DEBUG)
        return false;

    clock_gettime(CLOCK_MONOTONIC, &now);
    if (now.tv_sec != second) {
        unsigned missing = suppressed;
        second = now.tv_sec;
        lines = suppressed = 0;
        if (missing)
            logger(LOG_LEVEL_WARN, __FILE__, __LINE__, "%u messages were left out", missing);
    }
    if (++lines <= MAX_LINES_PER_SECOND)
        return false;
    suppressed++;
    return true;
}

void logger(logLevel_t log_level, const char *file, int line, const char *format, ...)
{
    if (log_level < LOG_LEVEL_ERROR || log_level > LOG_LEVEL_DEBUG || too_many(log_level))
        return;

    int saved_errno = errno;
    char text[1024];
    size_t used = 0;

    /* The journal adds its own timestamps and reads the priority prefix. */
    static int under_journal = -1;
    if (under_journal < 0)
        under_journal = getenv("JOURNAL_STREAM") != NULL;

    if (under_journal) {
        used = (size_t)snprintf(text, sizeof(text), "<%d>", LOG_SYSLOG_PRIORITY[log_level]);
    } else {
        struct timespec now;
        struct tm tm;
        clock_gettime(CLOCK_REALTIME, &now);
        localtime_r(&now.tv_sec, &tm);
        used = strftime(text, sizeof(text), "%Y-%m-%d %H:%M:%S", &tm);
        used += (size_t)snprintf(text + used, sizeof(text) - used, ".%03ld [%s] ",
                                 now.tv_nsec / 1000000, LOG_TAGS[log_level]);
    }

    if (log_level <= LOG_LEVEL_WARN) {
        const char *name = strrchr(file, '/');
        used += (size_t)snprintf(text + used, sizeof(text) - used, "%s:%d: ", name ? name + 1 : file, line);
    }

    va_list args;
    va_start(args, format);
    errno = saved_errno;
    int n = vsnprintf(text + used, sizeof(text) - used, format, args);
    va_end(args);

    if (n > 0)
        used += (size_t)n;
    if (used > sizeof(text) - 1)
        used = sizeof(text) - 1;
    if (text[used - 1] != '\n')
        text[used++] = '\n';

    /* One write per line, so lines from several processes do not mix. */
    ssize_t ignored = write(STDERR_FILENO, text, used);
    (void)ignored;
    errno = saved_errno;
}
