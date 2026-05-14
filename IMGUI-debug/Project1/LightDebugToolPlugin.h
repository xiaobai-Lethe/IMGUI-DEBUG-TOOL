#pragma once

#include <stdint.h>

#ifndef LDT_PLUGIN_CALL
#define LDT_PLUGIN_CALL __stdcall
#endif

#define LDT_PLUGIN_API_VERSION 1u

typedef enum LdtPluginEventType
{
    LDT_PLUGIN_EVENT_ATTACH = 1,
    LDT_PLUGIN_EVENT_DETACH = 2,
    LDT_PLUGIN_EVENT_BREAKPOINT_HIT = 3,
    LDT_PLUGIN_EVENT_SCAN_COMPLETE = 4
} LdtPluginEventType;

typedef struct LdtPluginEvent
{
    uint32_t size;
    uint32_t type;
    uint32_t pid;
    uint32_t tid;
    uint64_t address;
    uint64_t count;
    const char* message_utf8;
} LdtPluginEvent;

typedef struct LdtPluginHost
{
    uint32_t size;
    uint32_t api_version;
    void (LDT_PLUGIN_CALL* log_utf8)(const char* message_utf8);
    int (LDT_PLUGIN_CALL* run_mcp_command_utf8)(const char* command_utf8, char* output_utf8, uint32_t output_capacity);
} LdtPluginHost;

typedef struct LdtPluginInfo
{
    uint32_t size;
    uint32_t api_version;
    const char* name_utf8;
    const char* description_utf8;
    const char* author_utf8;
} LdtPluginInfo;

typedef struct LdtPluginCallbacks
{
    uint32_t size;
    void (LDT_PLUGIN_CALL* on_event)(const LdtPluginEvent* event);
} LdtPluginCallbacks;

typedef int (LDT_PLUGIN_CALL* LdtPluginInitFn)(const LdtPluginHost* host, LdtPluginInfo* info, LdtPluginCallbacks* callbacks);
typedef void (LDT_PLUGIN_CALL* LdtPluginShutdownFn)();
