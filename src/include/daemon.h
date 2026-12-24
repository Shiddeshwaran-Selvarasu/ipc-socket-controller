/**
 ******************************************************************************
 * @file    daemon.h
 * @brief   Talking to the service manager, without linking libsystemd.
 ******************************************************************************
 */

#pragma once

#include <stdint.h>

/* The listening socket passed by socket activation. -1: there is none,
 * -2: something was passed, but it is not a listening Unix stream socket. */
int daemon_inherited_socket(void);

/* Sends a state such as "READY=1". Does nothing without a service manager. */
void daemon_notify(const char *state);

/* How often the service manager wants a sign of life. 0: never. */
uint64_t daemon_watchdog_ms(void);
