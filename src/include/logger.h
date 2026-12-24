/**
  ******************************************************************************
  * @file    logger.h
  * @author  Shiddeshwaran-S
  * @brief   Logger interface header file.
  ******************************************************************************
  */

#pragma once

#include <stdbool.h>

/* Ordered by severity: a level lets through itself and everything above it. */
typedef enum {
  LOG_LEVEL_NONE = 0,
  LOG_LEVEL_ERROR,
  LOG_LEVEL_WARN,
  LOG_LEVEL_INFO,
  LOG_LEVEL_DEBUG
} logLevel_t;

extern logLevel_t logger_level;

/* Accepts none, error, warn, info or debug. Returns false for anything else. */
bool logger_parse_level(const char *name, logLevel_t *level);

/* Internal logging function (implemented in logger.c) */
void logger(logLevel_t log_level, const char *file, int line, const char *format, ...)
    __attribute__((format(printf, 4, 5)));

#define LOG_AT(level, ...)                                                     \
  do {                                                                         \
    if (logger_level >= (level))                                               \
      logger((level), __FILE__, __LINE__, __VA_ARGS__);                        \
  } while (0)

#define LOG_ERROR(...) LOG_AT(LOG_LEVEL_ERROR, __VA_ARGS__)
#define LOG_WARN(...)  LOG_AT(LOG_LEVEL_WARN, __VA_ARGS__)
#define LOG_INFO(...)  LOG_AT(LOG_LEVEL_INFO, __VA_ARGS__)
#define LOG_DEBUG(...) LOG_AT(LOG_LEVEL_DEBUG, __VA_ARGS__)
