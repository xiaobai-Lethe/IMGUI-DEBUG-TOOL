#pragma once

enum class Language
{
    English,
    SimplifiedChinese,
    TraditionalChinese
};

struct Text
{
    const char* app_title;
    const char* file;
    const char* view;
    const char* debug;
    const char* tools;
    const char* settings;
    const char* attach_process;
    const char* open_dump;
    const char* exit;
    const char* run;
    const char* pause;
    const char* step_into;
    const char* step_over;
    const char* breakpoint;
    const char* memory_scan;
    const char* pointer_scan;
    const char* module_dump;
    const char* language;
    const char* english;
    const char* zh_cn;
    const char* zh_tw;
    const char* processes;
    const char* memory_map;
    const char* scan;
    const char* watch;
    const char* hex_view;
    const char* disassembly;
    const char* modules;
    const char* registers;
    const char* threads;
    const char* windows;
    const char* dump;
    const char* mcp;
    const char* script;
    const char* plugins;
    const char* log;
    const char* pid;
    const char* arch;
    const char* name;
    const char* path;
    const char* state;
    const char* attach;
    const char* refresh;
    const char* detached;
    const char* pending_process;
    const char* base;
    const char* end;
    const char* size;
    const char* protect;
    const char* type;
    const char* module;
    const char* enum_regions;
    const char* value_aob;
    const char* first_scan;
    const char* next_scan;
    const char* read;
    const char* write;
    const char* go;
    const char* suspend;
    const char* resume;
    const char* enum_windows;
    const char* show;
    const char* hide;
    const char* set_title;
    const char* hwnd_note;
    const char* dump_region;
    const char* dump_module;
    const char* dump_process;
    const char* endpoint;
    const char* start;
    const char* stop;
    const char* status_ready;
    const char* authorized_only;
    const char* debug_attach;
    const char* debug_detach;
    const char* debug_status;
    const char* debug_events;
    const char* debug_active;
    const char* debug_inactive;
};

const Text& Tr(Language language);
const char* UiText(Language language, const char* en, const char* zh_cn, const char* zh_tw);
