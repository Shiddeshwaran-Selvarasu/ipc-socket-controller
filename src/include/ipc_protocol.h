/**
 ******************************************************************************
 * @file    ipc_protocol.h
 * @brief   Constants shared by the broker and the client library.
 *          docs/PROTOCOL.md describes the protocol itself.
 ******************************************************************************
 */

#pragma once

#define IPC_VERSION "2.0.0-beta.1"
#define IPC_PROTOCOL_VERSION 2

#define IPC_SOCKET_PATH "/run/ipc_controller.sock"
#define IPC_SOCKET_ENV  "IPC_CONTROLLER_SOCKET"

/* Every frame starts with its payload length: uint32, little-endian. */
#define IPC_FRAME_HEADER 4

/* What a version 1 client was built to receive. */
#define IPC_V1_MAX_MSG_LEN 4096

#define IPC_MAX_NAME_LEN  127
#define IPC_MAX_TOPIC_LEN 255
#define IPC_MAX_ID_LEN    128
#define IPC_MAX_FDS       16

/* What the broker may add to a frame on the way: sender, sequence number. */
#define IPC_STAMP_ROOM 1024

/* Names and topics that start with '$' are reserved for the broker. */
#define IPC_BROKER_NAME      "$broker"
#define IPC_SHARE_PREFIX     "$share/"
#define IPC_TOPIC_JOINED     "$sys.clients.joined"
#define IPC_TOPIC_LEFT       "$sys.clients.left"
