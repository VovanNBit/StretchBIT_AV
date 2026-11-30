#pragma once

/* v1: только наблюдение. Указателей, чтения файлов и команд изменения системы нет. */
#define SBIT_PROTOCOL_VERSION 1u
#define SBIT_COMMAND_DRAIN 1u
#define SBIT_EVENT_OPEN 1u
#define SBIT_EVENT_WRITABLE_CLEANUP 2u
#define SBIT_NAME_CHARS 1024u
#define SBIT_BATCH_EVENTS 16u
#define SBIT_RING_EVENTS 128u

typedef struct _SBIT_REQUEST {
    ULONG Version;
    ULONG Command;
} SBIT_REQUEST;

typedef struct _SBIT_EVENT {
    ULONGLONG Sequence;
    ULONGLONG ProcessId;
    ULONG Operation;
    ULONG NameBytes;
    WCHAR Name[SBIT_NAME_CHARS];  /* UTF-16, длина в байтах, без завершающего NUL */
} SBIT_EVENT;

typedef struct _SBIT_REPLY {
    ULONG ByteSize;
    ULONG Version;
    ULONG Count;
    ULONG Dropped;
    SBIT_EVENT Events[SBIT_BATCH_EVENTS];
} SBIT_REPLY;

C_ASSERT(sizeof(SBIT_REQUEST) == 8);
C_ASSERT(sizeof(SBIT_EVENT) == 2072);
C_ASSERT(FIELD_OFFSET(SBIT_REPLY, Events) == 16);
C_ASSERT(sizeof(SBIT_REPLY) == 33168);
