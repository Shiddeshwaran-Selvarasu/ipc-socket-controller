/**
 ******************************************************************************
 * @file    topic.h
 * @brief   Topic patterns. Levels are separated by dots.
 *
 *          +   exactly one level           sensor.+.temp
 *          #   any number of levels, last  sensor.#   (matches "sensor" too)
 *          *   any run of characters       sensor.*   (the v1 wildcard)
 *
 *          A pattern can have stars, or the other two, but not both.
 ******************************************************************************
 */

#pragma once

#include "util.h"

bool topic_has_wildcard(slice_t topic);
bool topic_pattern_valid(slice_t pattern);
bool topic_match(slice_t pattern, slice_t topic);
