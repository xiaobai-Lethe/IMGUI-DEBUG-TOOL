#include "imgui.h"
#include "imgui_internal.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <d3d11.h>
#include <dbghelp.h>
#include <commdlg.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <winternl.h>
#include "LightDebugToolPlugin.h"
#include "Localization.h"
#include "imgui_impl_dx11.h"
#include "imgui_impl_win32.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cfloat>
#include <fstream>
#include <cstring>
#include <future>
#include <cmath>
#include <limits>
#include <mutex>
#include <iomanip>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

struct ToolState
{
    Language language = Language::SimplifiedChinese;
    bool first_layout = true;
    bool show_processes = true;
    bool show_memory = true;
    bool show_scan = true;
    bool show_watch = true;
    bool show_structure = true;
    bool show_hex = true;
    bool show_disasm = true;
    bool show_modules = true;
    bool show_registers = true;
    bool show_callstack = true;
    bool show_threads = true;
    bool show_windows = true;
    bool show_dump = true;
    bool show_mcp = true;
    bool show_script = true;
    bool show_plugins = true;
    bool show_log = true;
    bool show_settings_panel = true;
    int theme = 0;
    float accent_color[4] = { 0.15f, 0.68f, 0.95f, 1.0f };
    bool confirm_write_open = false;
    bool confirm_protect_open = false;
    bool request_protect_popup = false;
    int selected_pid = 0;
    int selected_process = -1;
    int selected_region = -1;
    int selected_window = -1;
    int selected_module = -1;
    int selected_thread = -1;
    int selected_scan_result = -1;
    int selected_string_result = -1;
    int selected_watch = -1;
    int selected_hex_byte = -1;
    int selected_plugin = -1;
    int selected_native_plugin = -1;
    int scan_type = 2;
    int scan_filter = 0;
    int protect_mode = 3;
    int watch_size = 4;
    int string_min_length = 4;
    int structure_size = 256;
    int structure_stride = 8;
    int hex_read_size = 512;
    int fill_size = 16;
    int pointer_width = sizeof(void*) == 8 ? 8 : 4;
    int pointer_depth = 3;
    int pointer_max_results = 4096;
    int alloc_size = 4096;
    int window_x = 0;
    int window_y = 0;
    int window_w = 800;
    int window_h = 600;
    int window_alpha = 255;
    int breakpoint_hit_condition = 0;
    char address[32] = "0000000000000000";
    char process_filter[128] = "";
    char target_address[32] = "0000000000000000";
    char scan_value[64] = "";
    char string_filter[128] = "";
    char write_bytes[256] = "";
    char window_title[256] = "";
    char window_style[32] = "";
    char window_ex_style[32] = "";
    char register_name[16] = "ip";
    char register_value[32] = "";
    char dump_path[260] = "dump_region.bin";
    char inject_dll_path[260] = "";
    char native_plugin_path[260] = "plugins\\sample_plugin.dll";
    char mcp_endpoint[128] = "127.0.0.1:8765";
    char script_text[2048] = "process.status\n";
    char launch_command[512] = "";
    char pending_drop_path[512] = "";
    bool mcp_enabled = false;
    HANDLE process_handle = nullptr;
    DWORD attached_pid = 0;
    unsigned long long last_freeze_tick = 0;
    std::vector<unsigned char> hex_bytes;
    std::vector<unsigned char> structure_bytes;
    std::vector<std::string> logs;
};

struct StartupOptions
{
    bool auto_start_mcp = false;
    bool allow_mcp_mutations = false;
    unsigned short mcp_port = 0;
};

struct McpPage;

struct ProcessInfo
{
    DWORD pid = 0;
    DWORD session_id = 0;
    std::string arch;
    std::string integrity;
    std::string name;
    std::string path;
};

struct MemoryRegion
{
    uintptr_t base = 0;
    uintptr_t end = 0;
    SIZE_T size = 0;
    DWORD protect = 0;
    DWORD state = 0;
    DWORD type = 0;
};

struct ModuleInfo
{
    uintptr_t base = 0;
    DWORD size = 0;
    std::string name;
    std::string path;
};

struct ThreadInfo
{
    DWORD tid = 0;
    DWORD owner_pid = 0;
    LONG base_priority = 0;
    DWORD usage_count = 0;
    uintptr_t start_address = 0;
    bool start_address_known = false;
    uintptr_t teb_address = 0;
    bool teb_address_known = false;
};

struct WindowInfo
{
    HWND hwnd = nullptr;
    HWND parent = nullptr;
    DWORD pid = 0;
    DWORD tid = 0;
    std::string title;
    std::string class_name;
    RECT rect = {};
    LONG_PTR style = 0;
    LONG_PTR ex_style = 0;
    bool visible = false;
    bool enabled = false;
    bool layered = false;
    int alpha = 255;
    bool child = false;
};

struct ScanResult
{
    uintptr_t address = 0;
    std::vector<unsigned char> value;
    std::vector<unsigned char> preview;
};

struct StringResult
{
    uintptr_t address = 0;
    std::string text;
    bool wide = false;
};

struct StringScanStats
{
    uint64_t regions = 0;
    uint64_t chunks = 0;
    uint64_t bytes_read = 0;
    bool timed_out = false;
    bool max_bytes_reached = false;
    bool result_limit_reached = false;
    uintptr_t next_address = 0;
};

enum class ScanJobKind
{
    None,
    First,
    Next,
    Pointer,
    PointerMulti,
    Strings
};

struct ScanJobRequest
{
    ScanJobKind kind = ScanJobKind::None;
    DWORD pid = 0;
    int scan_type = 2;
    int scan_filter = 0;
    int pointer_width = sizeof(void*) == 8 ? 8 : 4;
    int pointer_depth = 3;
    int pointer_max_results = 4096;
    int string_min_length = 4;
    std::string scan_value;
    std::string address_text;
    std::string string_filter;
    std::vector<MemoryRegion> regions;
    std::vector<ScanResult> previous_results;
};

struct PointerPath
{
    uintptr_t base = 0;
    uintptr_t target = 0;
    std::vector<uintptr_t> chain;
};

struct ScanJobResult
{
    ScanJobKind kind = ScanJobKind::None;
    bool ok = false;
    std::string message;
    std::vector<ScanResult> scan_results;
    std::vector<StringResult> string_results;
    std::vector<PointerPath> pointer_paths;
};

struct DecodedInstruction
{
    uintptr_t address = 0;
    std::vector<unsigned char> bytes;
    std::string text;
    bool external_decoder = false;
};

struct McpScanSession
{
    DWORD pid = 0;
    int scan_type = 2;
    std::vector<unsigned char> target_value;
    std::vector<ScanResult> results;
};

struct BytePattern
{
    std::vector<unsigned char> bytes;
    std::vector<bool> mask;
};

struct WatchItem
{
    uintptr_t address = 0;
    std::vector<unsigned char> value;
    std::vector<unsigned char> current;
    bool frozen = false;
};

struct PatchRecord
{
    DWORD pid = 0;
    uintptr_t address = 0;
    std::vector<unsigned char> old_bytes;
    std::vector<unsigned char> new_bytes;
    bool reverted = false;
};

struct SoftwareBreakpoint
{
    DWORD pid = 0;
    uintptr_t address = 0;
    unsigned char original_byte = 0;
    bool enabled = false;
    unsigned int hit_count = 0;
    bool rearm_pending = false;
    DWORD rearm_tid = 0;
    bool temporary = false;
    bool break_on_hit = true;
    unsigned int hit_condition = 0;
};

enum class HardwareBreakpointKind
{
    Execute,
    Write,
    Access
};

struct HardwareBreakpoint
{
    DWORD pid = 0;
    uintptr_t address = 0;
    int slot = 0;
    HardwareBreakpointKind kind = HardwareBreakpointKind::Execute;
    int size = 1;
    bool enabled = false;
    unsigned int hit_count = 0;
};

struct MemoryBreakpoint
{
    DWORD pid = 0;
    uintptr_t address = 0;
    size_t size = 1;
    uintptr_t page_base = 0;
    SIZE_T page_size = 0;
    DWORD original_protect = 0;
    HardwareBreakpointKind kind = HardwareBreakpointKind::Access;
    bool enabled = false;
    unsigned int hit_count = 0;
    bool rearm_pending = false;
    DWORD rearm_tid = 0;
};

struct RegisterSnapshot
{
    bool valid = false;
    bool is_x64 = sizeof(void*) == 8;
    uint64_t ax = 0;
    uint64_t bx = 0;
    uint64_t cx = 0;
    uint64_t dx = 0;
    uint64_t si = 0;
    uint64_t di = 0;
    uint64_t r8 = 0;
    uint64_t r9 = 0;
    uint64_t r10 = 0;
    uint64_t r11 = 0;
    uint64_t r12 = 0;
    uint64_t r13 = 0;
    uint64_t r14 = 0;
    uint64_t r15 = 0;
    uint64_t sp = 0;
    uint64_t bp = 0;
    uint64_t ip = 0;
    uint64_t flags = 0;
};

struct CallStackFrame
{
    uint64_t pc = 0;
    uint64_t sp = 0;
    uint64_t frame = 0;
    std::string symbol;
};

struct SehFrame
{
    uint32_t address = 0;
    uint32_t handler = 0;
};

struct UnwindCodeInfo
{
    uint8_t code_offset = 0;
    uint8_t operation = 0;
    uint8_t info = 0;
    uint32_t extra = 0;
    std::string text;
};

struct RuntimeFunctionInfo
{
    uintptr_t module_base = 0;
    uintptr_t begin = 0;
    uintptr_t end = 0;
    uintptr_t unwind_info = 0;
    uint8_t unwind_version = 0;
    uint8_t unwind_flags = 0;
    uint8_t prolog_size = 0;
    uint8_t unwind_code_count = 0;
    uint8_t frame_register = 0;
    uint8_t frame_offset = 0;
    uintptr_t handler_or_chain = 0;
    std::vector<UnwindCodeInfo> unwind_codes;
    bool unwind_decoded = false;
};

struct ImportEntryInfo
{
    std::string dll;
    std::string name;
    uint16_t ordinal = 0;
    uintptr_t thunk = 0;
    uintptr_t address = 0;
    bool by_ordinal = false;
};

struct ExportEntryInfo
{
    std::string name;
    uint16_t ordinal = 0;
    uintptr_t address = 0;
    DWORD rva = 0;
    bool forwarded = false;
    std::string forwarder;
};

struct PeRuntimeFunctionEntry
{
    DWORD begin_address = 0;
    DWORD end_address = 0;
    DWORD unwind_data = 0;
};

struct PeUnwindInfoHeader
{
    uint8_t version_and_flags = 0;
    uint8_t prolog_size = 0;
    uint8_t unwind_code_count = 0;
    uint8_t frame_register_and_offset = 0;
};

struct ThreadBasicInformationLocal
{
    NTSTATUS ExitStatus = 0;
    PVOID TebBaseAddress = nullptr;
    CLIENT_ID ClientId = {};
    ULONG_PTR AffinityMask = 0;
    LONG Priority = 0;
    LONG BasePriority = 0;
};

struct ScriptPlugin
{
    std::string name;
    std::string path;
    std::string script;
};

struct NativePlugin
{
    HMODULE module = nullptr;
    std::string name;
    std::string description;
    std::string author;
    std::string path;
    LdtPluginCallbacks callbacks = {};
    LdtPluginShutdownFn shutdown = nullptr;
};

static ID3D11Device* g_pd3dDevice = nullptr;
static ID3D11DeviceContext* g_pd3dDeviceContext = nullptr;
static IDXGISwapChain* g_pSwapChain = nullptr;
static bool g_SwapChainOccluded = false;
static UINT g_ResizeWidth = 0;
static UINT g_ResizeHeight = 0;
static ID3D11RenderTargetView* g_mainRenderTargetView = nullptr;
static HWND g_main_hwnd = nullptr;
static std::vector<ProcessInfo> g_processes;
static std::vector<MemoryRegion> g_regions;
static std::vector<ModuleInfo> g_modules;
static std::vector<ThreadInfo> g_threads;
static std::vector<WindowInfo> g_windows;
static std::vector<ScanResult> g_scan_results;
static std::vector<StringResult> g_string_results;
static std::vector<PointerPath> g_pointer_paths;
static std::mutex g_scan_job_mutex;
static std::thread g_scan_job_thread;
static std::atomic_bool g_scan_job_running = false;
static std::atomic<uint64_t> g_scan_progress_done = 0;
static std::atomic<uint64_t> g_scan_progress_total = 0;
static std::atomic<uint64_t> g_scan_progress_results = 0;
static std::mutex g_scan_progress_mutex;
static std::string g_scan_progress_text;
static bool g_scan_job_ready = false;
static ScanJobResult g_scan_job_result;
static std::mutex g_drop_path_mutex;
static std::string g_pending_drop_path;
static std::vector<DecodedInstruction> g_disassembly;
static std::vector<WatchItem> g_watch_items;
static std::vector<PatchRecord> g_patch_records;
static RegisterSnapshot g_registers;
static std::vector<CallStackFrame> g_callstack;
static std::vector<SehFrame> g_seh_frames;
static std::vector<RuntimeFunctionInfo> g_runtime_functions;
static std::vector<ImportEntryInfo> g_imports;
static std::vector<ExportEntryInfo> g_exports;
static std::vector<ScriptPlugin> g_plugins;
static std::vector<NativePlugin> g_native_plugins;
static std::mutex g_native_plugin_mutex;
static std::atomic_bool g_mcp_running = false;
static std::atomic_bool g_mcp_allow_mutations = false;
static SOCKET g_mcp_listen_socket = INVALID_SOCKET;
static std::thread g_mcp_thread;
static std::atomic_bool g_debug_running = false;
static std::atomic_bool g_debug_attached = false;
static std::atomic_bool g_debug_paused = false;
static std::atomic_bool g_debug_user_step = false;
static std::atomic<DWORD> g_debug_pid = 0;
static std::atomic<DWORD> g_debug_paused_tid = 0;
static std::atomic<uint64_t> g_debug_current_ip = 0;
static std::atomic_bool g_debug_ip_dirty = false;
static std::thread g_debug_thread;
static std::mutex g_debug_log_mutex;
static std::vector<std::string> g_debug_log_queue;
static std::vector<std::string> g_debug_event_history;
static std::mutex g_breakpoint_mutex;
static std::vector<SoftwareBreakpoint> g_software_breakpoints;
static std::vector<HardwareBreakpoint> g_hardware_breakpoints;
static std::vector<MemoryBreakpoint> g_memory_breakpoints;
static std::mutex g_mcp_process_mutex;
static HANDLE g_mcp_process_handle = nullptr;
static DWORD g_mcp_attached_pid = 0;
static std::mutex g_mcp_scan_mutex;
static McpScanSession g_mcp_scan;
static std::once_flag g_capstone_once;
static HMODULE g_capstone_module = nullptr;
static bool g_capstone_available = false;

using csh = size_t;
using cs_arch = int;
using cs_mode = int;
constexpr cs_arch CS_ARCH_X86 = 3;
constexpr cs_mode CS_MODE_64 = 1 << 3;
constexpr cs_mode CS_MODE_32 = 1 << 2;
constexpr int CS_OPT_DETAIL = 2;
constexpr size_t CS_INSN_BUFFER_SIZE = 240;

struct cs_insn_lite
{
    unsigned int id;
    uint64_t address;
    uint16_t size;
    uint8_t bytes[16];
    char mnemonic[32];
    char op_str[160];
    void* detail;
};

using cs_open_fn = int (*)(cs_arch arch, cs_mode mode, csh* handle);
using cs_close_fn = int (*)(csh* handle);
using cs_option_fn = int (*)(csh handle, int type, size_t value);
using cs_disasm_fn = size_t (*)(csh handle, const uint8_t* code, size_t code_size, uint64_t address, size_t count, cs_insn_lite** insn);
using cs_free_fn = void (*)(cs_insn_lite* insn, size_t count);

static cs_open_fn g_cs_open = nullptr;
static cs_close_fn g_cs_close = nullptr;
static cs_option_fn g_cs_option = nullptr;
static cs_disasm_fn g_cs_disasm = nullptr;
static cs_free_fn g_cs_free = nullptr;

bool CreateDeviceD3D(HWND hWnd);
void CleanupDeviceD3D();
void CreateRenderTarget();
void CleanupRenderTarget();
void ProcessDroppedLaunchPath(ToolState& state);
void RefreshProcesses(ToolState& state);
void AttachProcess(ToolState& state, DWORD pid);
void OpenDefaultDebugViews(ToolState& state);
void RefreshMemoryRegions(ToolState& state);
void ProtectSelectedRegion(ToolState& state);
void AllocateMemoryInTarget(ToolState& state);
void FreeMemoryAtAddress(ToolState& state);
void ShowProtectConfirmation(ToolState& state);
void RefreshModules(ToolState& state);
bool EnumerateThreadsForPid(DWORD pid, std::vector<ThreadInfo>& threads, std::string& message);
bool QueryThreadStartAddress(DWORD tid, uintptr_t& start_address);
bool QueryThreadTebAddress(DWORD tid, uintptr_t& teb_address);
std::string ModuleNameForAddress(uintptr_t address, const std::vector<ModuleInfo>& modules);
bool SuspendThreadById(DWORD tid, DWORD& previous_suspend_count, std::string& message);
bool ResumeThreadById(DWORD tid, DWORD& previous_suspend_count, std::string& message);
bool SuspendOrResumeThreadsForPid(DWORD pid, bool suspend, size_t& changed, std::string& message);
bool CollectThreadContext(DWORD pid, DWORD tid, RegisterSnapshot& snapshot, std::string& message);
bool SetThreadRegisterValue(DWORD pid, DWORD tid, const std::string& reg_name, uint64_t value, std::string& message);
void RefreshThreads(ToolState& state);
void SuspendSelectedThread(ToolState& state);
void ResumeSelectedThread(ToolState& state);
void SuspendAllTargetThreads(ToolState& state);
void ResumeAllTargetThreads(ToolState& state);
void RefreshRegisters(ToolState& state);
void ApplyRegisterEdit(ToolState& state);
void RefreshCallStack(ToolState& state);
void RefreshSehView(ToolState& state);
void RefreshExceptionTable(ToolState& state);
void RefreshImportsExports(ToolState& state);
void RefreshDisassembly(ToolState& state);
bool RefreshDisassemblyFromProcess(ToolState& state, HANDLE process, uintptr_t address, bool log_result);
void ReadMemoryAtAddress(ToolState& state);
void ReadStructureAtAddress(ToolState& state);
void WriteMemoryAtAddress(ToolState& state);
void FillMemoryAtAddress(ToolState& state);
void CopyMemoryToTargetAddress(ToolState& state);
void RecordPatch(DWORD pid, uintptr_t address, const std::vector<unsigned char>& old_bytes, const std::vector<unsigned char>& new_bytes);
bool RevertPatchByIndex(size_t index, std::string& message);
void ShowWriteConfirmation(ToolState& state);
void AddWatchFromAddress(ToolState& state, uintptr_t address, size_t size);
void AddWatchFromCurrentAddress(ToolState& state);
void AddWatchFromSelectedScan(ToolState& state);
void RefreshWatchValues(ToolState& state);
void WriteSelectedWatchValue(ToolState& state);
void ApplyFrozenWatchValues(ToolState& state);
void StartMemoryScan(ToolState& state);
void NextMemoryScan(ToolState& state);
void WriteSelectedScanResult(ToolState& state);
void ExtractStrings(ToolState& state);
void StartPointerScan(ToolState& state);
void StartPointerScanMulti(ToolState& state);
bool ExportScanResultsToCsv(const std::string& path, size_t& count);
bool ExportWatchListToCsv(const std::string& path, size_t& count);
void ExportScanResults(ToolState& state);
void ExportWatchList(ToolState& state);
void DumpSelectedRegion(ToolState& state);
void DumpSelectedModule(ToolState& state);
void DumpProcessMemoryMap(ToolState& state);
bool DumpProcessMemoryMapToFile(HANDLE process, const std::string& path, uint64_t& region_count, uint64_t& bytes_written);
void DumpSelectedModulePeImage(ToolState& state);
bool DumpPeImageToFile(HANDLE process, uintptr_t module_base, const std::string& path, size_t& bytes_written, std::string& message);
void DumpProcessMiniDump(ToolState& state);
bool DumpMiniDumpToFile(DWORD pid, const std::string& path, bool full_memory, std::string& message);
void RefreshWindows(ToolState& state);
void ApplyWindowTitle(ToolState& state);
void ApplyWindowPosition(ToolState& state);
void ApplyWindowStyle(ToolState& state, bool extended);
void SetSelectedWindowVisibility(ToolState& state, int command);
void SetSelectedWindowTopMost(ToolState& state, bool topmost);
void SetSelectedWindowEnabled(ToolState& state, bool enabled);
void SetSelectedWindowAlpha(ToolState& state);
void AddLog(ToolState& state, const char* message);
bool BrowseForDebugExecutable(ToolState& state);
bool BrowseForSavePath(ToolState& state, const char* default_name, const wchar_t* filter, const wchar_t* default_ext, std::string& path);
void StartDebugAttach(ToolState& state, DWORD pid);
void StopDebugSession(ToolState& state);
void PauseDebuggee(ToolState& state);
void ContinueDebuggee(ToolState& state);
void StepIntoDebuggee(ToolState& state);
void StepOverDebuggee(ToolState& state);
void RunUntilReturnDebuggee(ToolState& state);
void TerminateDebuggee(ToolState& state);
void LaunchDebugProcess(ToolState& state);
void InjectDllIntoAttachedProcess(ToolState& state);
void SetBreakpointAtAddress(ToolState& state);
void RemoveBreakpointAtAddress(ToolState& state);
void ToggleSoftwareBreakpointAtAddress(ToolState& state, uintptr_t address);
void SetHardwareBreakpointAtAddress(ToolState& state);
void RemoveHardwareBreakpointAtAddress(ToolState& state);
void SetMemoryBreakpointAtAddress(ToolState& state);
void RemoveMemoryBreakpointAtAddress(ToolState& state);
void ToggleBreakpointAtAddress(ToolState& state, const char* kind, bool enabled);
void ToggleSoftwareBreakpointBreakOnHit(ToolState& state, bool break_on_hit);
void SetSoftwareBreakpointHitCondition(ToolState& state);
bool StartDebugAttachPid(DWORD pid, std::string& message);
bool StartDebugLaunchCommand(const std::string& command, DWORD& pid, std::string& message);
bool InjectDllLoadLibraryPid(DWORD pid, const std::string& dll_path, DWORD& remote_exit_code, std::string& message);
bool StopDebugSessionPid(std::string& message);
bool PauseDebuggeePid(DWORD pid, std::string& message);
bool ContinueDebuggeeSession(std::string& message);
bool StepIntoDebuggeeSession(std::string& message);
bool StepOverDebuggeeSession(std::string& message);
bool RunUntilReturnDebuggeeSession(std::string& message);
bool TerminateDebuggeeSession(std::string& message);
bool SetSoftwareBreakpointPid(DWORD pid, uintptr_t address, std::string& message);
bool SetSoftwareBreakpointPid(DWORD pid, uintptr_t address, bool temporary, std::string& message);
bool RemoveSoftwareBreakpointPid(DWORD pid, uintptr_t address, std::string& message);
bool SetSoftwareBreakpointEnabledPid(DWORD pid, uintptr_t address, bool enabled, std::string& message);
bool SetSoftwareBreakpointBreakOnHitPid(DWORD pid, uintptr_t address, bool break_on_hit, std::string& message);
bool SetSoftwareBreakpointHitConditionPid(DWORD pid, uintptr_t address, unsigned int hit_condition, std::string& message);
bool SetHardwareBreakpointPid(DWORD pid, uintptr_t address, HardwareBreakpointKind kind, int size, std::string& message);
bool RemoveHardwareBreakpointPid(DWORD pid, uintptr_t address, std::string& message);
bool SetHardwareBreakpointEnabledPid(DWORD pid, uintptr_t address, bool enabled, std::string& message);
void ClearHardwareBreakpointsForPid(DWORD pid);
bool ApplyHardwareBreakpointsToThread(DWORD pid, DWORD tid);
bool HandleHardwareBreakpointHit(DWORD pid, DWORD tid, uintptr_t address);
bool SetMemoryBreakpointPid(DWORD pid, uintptr_t address, size_t size, HardwareBreakpointKind kind, std::string& message);
bool RemoveMemoryBreakpointPid(DWORD pid, uintptr_t address, std::string& message);
bool SetMemoryBreakpointEnabledPid(DWORD pid, uintptr_t address, bool enabled, std::string& message);
void ClearMemoryBreakpointsForPid(DWORD pid);
bool HandleMemoryBreakpointHit(DWORD pid, DWORD tid, uintptr_t address, ULONG_PTR access_type);
bool HandleMemoryBreakpointSingleStep(DWORD pid, DWORD tid);
std::vector<DWORD> EnumerateThreadIdsForPid(DWORD pid);
const char* HardwareBreakpointKindName(HardwareBreakpointKind kind);
bool ParseHardwareBreakpointKind(const std::string& text, HardwareBreakpointKind& kind);
bool HandleSoftwareBreakpointHit(DWORD pid, DWORD tid, uintptr_t address, bool* handled = nullptr);
bool HandleSoftwareBreakpointSingleStep(DWORD pid, DWORD tid);
bool PrepareSingleStepForBreakpoint(DWORD pid, DWORD tid, uintptr_t address);
bool SetTrapFlagForThread(DWORD pid, DWORD tid);
bool ClearTrapFlagForThread(DWORD pid, DWORD tid);
bool GetThreadInstructionPointer(DWORD pid, DWORD tid, uintptr_t& ip);
bool GetThreadStackPointer(DWORD pid, DWORD tid, uintptr_t& sp);
bool CollectCallStack(HANDLE process, DWORD tid, std::vector<CallStackFrame>& frames, std::string& message);
bool CollectRemoteX64UnwindCallStack(HANDLE process, const CONTEXT& start_context, std::vector<CallStackFrame>& frames, std::string& message);
bool CollectSehChain(HANDLE process, DWORD tid, std::vector<SehFrame>& frames, std::string& message);
static bool ReadPeDataDirectories(HANDLE process, uintptr_t module_base, IMAGE_DATA_DIRECTORY directories[IMAGE_NUMBEROF_DIRECTORY_ENTRIES], DWORD& size_of_image, bool& is_64, std::string& message);
bool CollectRuntimeFunctionTable(HANDLE process, uintptr_t module_base, std::vector<RuntimeFunctionInfo>& functions, std::string& message);
bool CollectModuleImports(HANDLE process, uintptr_t module_base, std::vector<ImportEntryInfo>& imports, std::string& message);
bool CollectModuleExports(HANDLE process, uintptr_t module_base, std::vector<ExportEntryInfo>& exports, std::string& message);
void DebugEventLoop(DWORD pid);
void DebugAttachThread(DWORD pid, std::promise<std::pair<bool, std::string>> result);
void DebugLaunchThread(std::string command, std::promise<std::tuple<bool, DWORD, std::string>> result);
void PushDebugLog(const std::string& message);
void DrainDebugEvents(ToolState& state);
std::string DebugEventToString(const DEBUG_EVENT& event);
const char* DebugEventCodeName(DWORD code);
const char* ExceptionCodeName(DWORD code);
void StartMcpServer(ToolState& state);
void StopMcpServer(ToolState& state);
void McpServerLoop(unsigned short port);
void HandleMcpClient(SOCKET client);
void RefreshPlugins(ToolState& state);
void RunSelectedPlugin(ToolState& state);
bool LoadNativePluginPath(const std::string& path, std::string& message);
bool UnloadNativePluginByName(const std::string& name, std::string& message);
void LoadNativePluginFromPath(ToolState& state, const std::string& path);
void UnloadSelectedNativePlugin(ToolState& state);
void UnloadAllNativePlugins();
void DispatchPluginEvent(uint32_t type, DWORD pid, DWORD tid, uintptr_t address, uint64_t count, const std::string& message);
void DispatchPluginEventAsync(uint32_t type, DWORD pid, DWORD tid, uintptr_t address, uint64_t count, const std::string& message);
std::string RunCommandScript(const std::string& script);
bool LoadScriptPlugins(std::vector<ScriptPlugin>& plugins, std::string& message);
static std::string TrimAscii(std::string value);
static std::string FileNameFromPath(const std::string& path);
void LDT_PLUGIN_CALL PluginHostLog(const char* message_utf8);
int LDT_PLUGIN_CALL PluginHostRunMcpCommand(const char* command_utf8, char* output_utf8, uint32_t output_capacity);
std::string HandleMcpCommand(const std::string& command);
std::string HandleMcpJsonRpc(const std::string& request);
std::string HandleMcpHttpRequest(const std::string& request);
std::string ReadMcpClientRequest(SOCKET client);
std::string JsonRpcId(const std::string& request);
std::string McpToolNamesJson();
std::string McpToolMetadataJson(const McpPage* page = nullptr);
std::string McpInputSchemaJson(const char* tool_name);
std::string McpOutputSchemaJson(const char* tool_name);
std::string McpPublicToolName(const std::string& internal_name);
std::string McpInternalToolName(const std::string& public_name);
bool IsMcpMutatingCommand(const std::string& verb);
bool JsonExtractString(const std::string& json, const std::string& key, std::string& value);
bool JsonExtractParamsCommand(const std::string& json, const std::string& method, std::string& command);
bool JsonExtractObjectScalars(const std::string& json, const std::string& key, std::unordered_map<std::string, std::string>& values);
bool BuildMcpCommandFromArguments(const std::string& tool_name, const std::unordered_map<std::string, std::string>& args, std::string& command);
bool McpAttachProcess(DWORD pid, std::string& message);
bool McpDetachProcess(std::string& message);
bool McpAddWatch(uintptr_t address, size_t size, std::string& message);
bool McpRefreshWatchList(std::string& message);
bool McpSetWatchFrozen(uintptr_t address, bool frozen, std::string& message);
bool McpRemoveWatch(uintptr_t address, std::string& message);
std::string JsonEscape(const std::string& value);
std::string CsvEscape(const std::string& value);
bool ParseCsvLine(const std::string& line, std::vector<std::string>& fields);
unsigned short ParseEndpointPort(const char* endpoint);
std::string WideToUtf8(const wchar_t* text);
std::wstring Utf8ToWide(const std::string& text);
std::string FormatHex(uintptr_t value);
std::string FormatBytes(const std::vector<unsigned char>& bytes, size_t max_count = 64);
std::string QueryProcessIntegrity(HANDLE process);
bool IsCapstoneAvailable();
bool DecodeSingleInstructionWithCapstone(uintptr_t address, const unsigned char* data, size_t size, bool is_x64, DecodedInstruction& output);
bool DecodeInstructionBlockWithCapstone(uintptr_t base, const std::vector<unsigned char>& bytes, bool is_x64, size_t max_instructions, std::vector<DecodedInstruction>& output);
DecodedInstruction DecodeInstruction(uintptr_t address, const unsigned char* data, size_t size, bool is_x64);
std::vector<DecodedInstruction> DecodeInstructionBlock(uintptr_t base, const std::vector<unsigned char>& bytes, bool is_x64, size_t max_instructions);
std::string ProtectionToString(DWORD protect);
DWORD ProtectModeToValue(int mode);
bool ParseProtectionName(const std::string& text, DWORD& protect);
std::string StateToString(DWORD state);
std::string TypeToString(DWORD type);
bool ParseHexAddress(const char* text, uintptr_t& value);
bool ParseHexBytes(const char* text, std::vector<unsigned char>& bytes);
bool ParseAobPattern(const char* text, BytePattern& pattern);
bool BuildScanPattern(ToolState& state, std::vector<unsigned char>& pattern);
bool BuildScanBytePattern(ToolState& state, BytePattern& pattern);
void SearchBuffer(uintptr_t base, const std::vector<unsigned char>& buffer, const BytePattern& pattern);
size_t PointerScanProcess(HANDLE process, uintptr_t target, bool pointer64, std::vector<ScanResult>& results, size_t max_results);
size_t PointerScanMultiLevel(HANDLE process, uintptr_t target, bool pointer64, int max_depth, std::vector<PointerPath>& paths, size_t max_results);
std::string FormatPointerPath(const PointerPath& path);
bool DisassembleProcessMemory(HANDLE process, uintptr_t address, size_t byte_count, size_t max_instructions, std::vector<DecodedInstruction>& instructions, std::string& message);
bool ReadPeEntryPoint(HANDLE process, uintptr_t module_base, uintptr_t& entry_point, std::string& message);
std::string FormatUnwindCodeSummary(const std::vector<UnwindCodeInfo>& codes);
bool ScanFilterMatches(const ToolState& state, const std::vector<unsigned char>& old_value, const std::vector<unsigned char>& new_value, const std::vector<unsigned char>& target_value);
double ScanValueAsDouble(int scan_type, const std::vector<unsigned char>& value);
bool IsNumericScanType(int scan_type);
size_t ScanValueSize(int scan_type);
std::string StructureRowJson(uintptr_t address, size_t offset, const std::vector<unsigned char>& bytes);
bool IsScannableProtect(DWORD protect);
void ResetScanProgress(const char* text = nullptr);
void SetScanProgressText(const std::string& text);
std::string GetScanProgressText();
void AddScanProgress(uint64_t amount);
void SetScanProgressTotal(uint64_t total);
size_t ExtractStringsFromProcess(HANDLE process, int min_length, const std::string& filter, std::vector<StringResult>& results, size_t max_results);
size_t ExtractStringsFromProcessRange(HANDLE process, int min_length, const std::string& filter, std::vector<StringResult>& results, size_t max_results, uintptr_t start_address, uint64_t size_limit, uint64_t max_bytes, uint32_t timeout_ms, StringScanStats* stats);
void ExtractStringsFromBuffer(uintptr_t base, const std::vector<unsigned char>& buffer, int min_length, const std::string& filter, std::vector<StringResult>& results, size_t max_results);
void DrainScanJob(ToolState& state);
bool StartScanJob(ToolState& state, ScanJobRequest request);
ScanJobResult ExecuteScanJob(ScanJobRequest request);
void SearchBufferToResults(uintptr_t base, const std::vector<unsigned char>& buffer, const BytePattern& pattern, std::vector<ScanResult>& results, size_t max_results);
void SearchBufferToResultsFast(uintptr_t base, const std::vector<unsigned char>& buffer, const BytePattern& pattern, std::vector<ScanResult>& results, size_t max_results);
static void SearchBufferRangeToResultsFast(uintptr_t base, const std::vector<unsigned char>& buffer, const BytePattern& pattern, std::vector<ScanResult>& results, size_t max_results, size_t begin_offset, size_t end_offset);
StartupOptions ParseStartupOptions(PWSTR command_line);
void ApplyModernStyle(float scale);
void ApplyTheme(ToolState& state);
std::string SettingsPath();
void LoadSettings(ToolState& state);
void SaveSettings(const ToolState& state);
std::string WindowLabel(const char* title, const char* stable_id);
std::string LowerAscii(std::string value);
void LoadUiFont(float scale);
const Text& Tr(Language language);
void ShowDockspace(ToolState& state);
void DrawTechBackground();
void ShowMainMenu(ToolState& state);
void ShowPanels(ToolState& state);
void ShowSettingsPanel(ToolState& state);
void ShowProcesses(ToolState& state);
void ShowMemoryMap(ToolState& state);
void ShowScanner(ToolState& state);
void ShowWatch(ToolState& state);
void ShowStructureView(ToolState& state);
void ShowHexView(ToolState& state);
void SelectHexByteForEdit(ToolState& state, uintptr_t address, unsigned char value, int byte_index);
void ShowDisassembly(ToolState& state);
void ShowModules(ToolState& state);
void ShowRegisters(ToolState& state);
void ShowCallStack(ToolState& state);
void ShowThreads(ToolState& state);
void ShowWindows(ToolState& state);
void ShowDump(ToolState& state);
void ShowMcp(ToolState& state);
void ShowScript(ToolState& state);
void ShowPlugins(ToolState& state);
void ShowLog(ToolState& state);
LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

int APIENTRY wWinMain(HINSTANCE, HINSTANCE, PWSTR command_line, int)
{
    const StartupOptions startup = ParseStartupOptions(command_line);
    ImGui_ImplWin32_EnableDpiAwareness();
    const float main_scale = ImGui_ImplWin32_GetDpiScaleForMonitor(
        ::MonitorFromPoint(POINT{ 0, 0 }, MONITOR_DEFAULTTOPRIMARY));

    WNDCLASSEXW wc = {
        sizeof(wc), CS_CLASSDC, WndProc, 0L, 0L, GetModuleHandle(nullptr),
        nullptr, nullptr, nullptr, nullptr, L"LightDebugTool", nullptr
    };
    ::RegisterClassExW(&wc);

    HWND hwnd = ::CreateWindowW(
        wc.lpszClassName,
        L"Light Debug Tool",
        WS_POPUP | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_SYSMENU,
        80,
        80,
        static_cast<int>(2000 * main_scale),
        static_cast<int>(1100 * main_scale),
        nullptr,
        nullptr,
        wc.hInstance,
        nullptr);
    g_main_hwnd = hwnd;
    ::DragAcceptFiles(hwnd, TRUE);

    if (!CreateDeviceD3D(hwnd))
    {
        CleanupDeviceD3D();
        ::UnregisterClassW(wc.lpszClassName, wc.hInstance);
        return 1;
    }

    ::ShowWindow(hwnd, SW_SHOWDEFAULT);
    ::UpdateWindow(hwnd);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();

    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    io.ConfigFlags |= ImGuiConfigFlags_DockingEnable;
    io.ConfigFlags |= ImGuiConfigFlags_ViewportsEnable;
    io.ConfigDpiScaleFonts = true;
    io.ConfigDpiScaleViewports = true;
    io.IniFilename = nullptr;

    ApplyModernStyle(main_scale);
    LoadUiFont(main_scale);

    ImGui_ImplWin32_Init(hwnd);
    ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext);

    ToolState state;
    LoadSettings(state);
    ApplyTheme(state);
    if (startup.mcp_port != 0)
        std::snprintf(state.mcp_endpoint, sizeof(state.mcp_endpoint), "127.0.0.1:%hu", startup.mcp_port);
    g_mcp_allow_mutations = startup.allow_mcp_mutations;
    if (startup.auto_start_mcp)
        StartMcpServer(state);

    ImVec4 clear_color = ImVec4(0.055f, 0.063f, 0.075f, 1.0f);

    bool done = false;
    while (!done)
    {
        MSG msg;
        while (::PeekMessage(&msg, nullptr, 0U, 0U, PM_REMOVE))
        {
            ::TranslateMessage(&msg);
            ::DispatchMessage(&msg);
            if (msg.message == WM_QUIT)
                done = true;
        }
        if (done)
            break;

        if (g_SwapChainOccluded && g_pSwapChain->Present(0, DXGI_PRESENT_TEST) == DXGI_STATUS_OCCLUDED)
        {
            ::Sleep(10);
            continue;
        }
        g_SwapChainOccluded = false;

        if (g_ResizeWidth != 0 && g_ResizeHeight != 0)
        {
            CleanupRenderTarget();
            g_pSwapChain->ResizeBuffers(0, g_ResizeWidth, g_ResizeHeight, DXGI_FORMAT_UNKNOWN, 0);
            g_ResizeWidth = g_ResizeHeight = 0;
            CreateRenderTarget();
        }

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        ProcessDroppedLaunchPath(state);
        DrainScanJob(state);
        DrainDebugEvents(state);
        ApplyFrozenWatchValues(state);
        DrawTechBackground();
        ShowDockspace(state);
        ShowMainMenu(state);
        ShowPanels(state);

        ImGui::Render();
        const float clear_color_with_alpha[4] = {
            clear_color.x * clear_color.w,
            clear_color.y * clear_color.w,
            clear_color.z * clear_color.w,
            clear_color.w
        };
        g_pd3dDeviceContext->OMSetRenderTargets(1, &g_mainRenderTargetView, nullptr);
        g_pd3dDeviceContext->ClearRenderTargetView(g_mainRenderTargetView, clear_color_with_alpha);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());

        if (io.ConfigFlags & ImGuiConfigFlags_ViewportsEnable)
        {
            ImGui::UpdatePlatformWindows();
            ImGui::RenderPlatformWindowsDefault();
        }

        const HRESULT hr = g_pSwapChain->Present(1, 0);
        g_SwapChainOccluded = (hr == DXGI_STATUS_OCCLUDED);
    }

    if (g_mcp_running.load())
    {
        g_mcp_running = false;
        if (g_mcp_listen_socket != INVALID_SOCKET)
        {
            closesocket(g_mcp_listen_socket);
            g_mcp_listen_socket = INVALID_SOCKET;
        }
        if (g_mcp_thread.joinable())
            g_mcp_thread.join();
        WSACleanup();
    }
    {
        std::lock_guard<std::mutex> lock(g_mcp_process_mutex);
        if (g_mcp_process_handle)
        {
            CloseHandle(g_mcp_process_handle);
            g_mcp_process_handle = nullptr;
            g_mcp_attached_pid = 0;
        }
    }
    if (g_scan_job_thread.joinable())
        g_scan_job_thread.join();
    if (g_debug_running.load() || g_debug_thread.joinable())
    {
        g_debug_running = false;
        const DWORD pid = g_debug_pid.load();
        g_debug_paused = false;
        g_debug_user_step = false;
        g_debug_paused_tid = 0;
        g_debug_current_ip = 0;
        g_debug_ip_dirty = false;
        if (pid != 0 && g_debug_attached.exchange(false))
            DebugActiveProcessStop(pid);
        if (g_debug_thread.joinable())
            g_debug_thread.join();
    }
    UnloadAllNativePlugins();

    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();

    CleanupDeviceD3D();
    ::DestroyWindow(hwnd);
    ::UnregisterClassW(wc.lpszClassName, wc.hInstance);
    if (g_capstone_module)
    {
        FreeLibrary(g_capstone_module);
        g_capstone_module = nullptr;
    }
    return 0;
}

void ApplyModernStyle(float scale)
{
    ImGui::StyleColorsDark();
    ImGuiStyle& style = ImGui::GetStyle();
    style.ScaleAllSizes(scale);
    style.FontScaleDpi = scale;
    style.WindowRounding = 6.0f;
    style.ChildRounding = 5.0f;
    style.FrameRounding = 4.0f;
    style.PopupRounding = 4.0f;
    style.ScrollbarRounding = 4.0f;
    style.GrabRounding = 4.0f;
    style.TabRounding = 4.0f;
    style.WindowBorderSize = 1.0f;
    style.FrameBorderSize = 0.0f;
    style.WindowPadding = ImVec2(12.0f * scale, 10.0f * scale);
    style.ItemSpacing = ImVec2(12.0f * scale, 9.0f * scale);
    style.ItemInnerSpacing = ImVec2(8.0f * scale, 6.0f * scale);
    style.FramePadding = ImVec2(11.0f * scale, 6.0f * scale);
    style.CellPadding = ImVec2(8.0f * scale, 5.0f * scale);

    ImVec4* c = style.Colors;
    c[ImGuiCol_WindowBg] = ImVec4(0.075f, 0.083f, 0.098f, 1.0f);
    c[ImGuiCol_ChildBg] = ImVec4(0.085f, 0.095f, 0.112f, 1.0f);
    c[ImGuiCol_PopupBg] = ImVec4(0.075f, 0.083f, 0.098f, 1.0f);
    c[ImGuiCol_Border] = ImVec4(0.18f, 0.20f, 0.24f, 1.0f);
    c[ImGuiCol_FrameBg] = ImVec4(0.13f, 0.145f, 0.17f, 1.0f);
    c[ImGuiCol_FrameBgHovered] = ImVec4(0.20f, 0.23f, 0.28f, 1.0f);
    c[ImGuiCol_FrameBgActive] = ImVec4(0.23f, 0.27f, 0.34f, 1.0f);
    c[ImGuiCol_TitleBg] = ImVec4(0.07f, 0.08f, 0.095f, 1.0f);
    c[ImGuiCol_TitleBgActive] = ImVec4(0.10f, 0.12f, 0.15f, 1.0f);
    c[ImGuiCol_MenuBarBg] = ImVec4(0.055f, 0.063f, 0.075f, 1.0f);
    c[ImGuiCol_Header] = ImVec4(0.18f, 0.24f, 0.31f, 1.0f);
    c[ImGuiCol_HeaderHovered] = ImVec4(0.22f, 0.30f, 0.40f, 1.0f);
    c[ImGuiCol_HeaderActive] = ImVec4(0.26f, 0.36f, 0.49f, 1.0f);
    c[ImGuiCol_Button] = ImVec4(0.16f, 0.21f, 0.27f, 1.0f);
    c[ImGuiCol_ButtonHovered] = ImVec4(0.22f, 0.30f, 0.40f, 1.0f);
    c[ImGuiCol_ButtonActive] = ImVec4(0.26f, 0.38f, 0.52f, 1.0f);
    c[ImGuiCol_Tab] = ImVec4(0.11f, 0.13f, 0.16f, 1.0f);
    c[ImGuiCol_TabHovered] = ImVec4(0.23f, 0.32f, 0.43f, 1.0f);
    c[ImGuiCol_TabSelected] = ImVec4(0.18f, 0.23f, 0.30f, 1.0f);
}

void ApplyTheme(ToolState& state)
{
    ImGuiStyle& style = ImGui::GetStyle();
    ImVec4* c = style.Colors;
    const ImVec4 accent(state.accent_color[0], state.accent_color[1], state.accent_color[2], 1.0f);

    if (state.theme == 1)
    {
        c[ImGuiCol_WindowBg] = ImVec4(0.11f, 0.112f, 0.118f, 0.96f);
        c[ImGuiCol_ChildBg] = ImVec4(0.13f, 0.132f, 0.140f, 0.94f);
        c[ImGuiCol_MenuBarBg] = ImVec4(0.095f, 0.098f, 0.105f, 1.0f);
        c[ImGuiCol_FrameBg] = ImVec4(0.17f, 0.174f, 0.185f, 1.0f);
    }
    else
    {
        c[ImGuiCol_WindowBg] = ImVec4(0.040f, 0.052f, 0.070f, 0.94f);
        c[ImGuiCol_ChildBg] = ImVec4(0.055f, 0.070f, 0.095f, 0.92f);
        c[ImGuiCol_MenuBarBg] = ImVec4(0.030f, 0.040f, 0.055f, 1.0f);
        c[ImGuiCol_FrameBg] = ImVec4(0.080f, 0.105f, 0.135f, 1.0f);
    }

    c[ImGuiCol_Header] = ImVec4(accent.x * 0.35f, accent.y * 0.35f, accent.z * 0.35f, 0.80f);
    c[ImGuiCol_HeaderHovered] = ImVec4(accent.x * 0.55f, accent.y * 0.55f, accent.z * 0.55f, 0.90f);
    c[ImGuiCol_HeaderActive] = ImVec4(accent.x * 0.70f, accent.y * 0.70f, accent.z * 0.70f, 1.0f);
    c[ImGuiCol_Button] = ImVec4(accent.x * 0.30f, accent.y * 0.30f, accent.z * 0.30f, 0.95f);
    c[ImGuiCol_ButtonHovered] = ImVec4(accent.x * 0.48f, accent.y * 0.48f, accent.z * 0.48f, 1.0f);
    c[ImGuiCol_ButtonActive] = ImVec4(accent.x * 0.62f, accent.y * 0.62f, accent.z * 0.62f, 1.0f);
    c[ImGuiCol_TabSelected] = ImVec4(accent.x * 0.32f, accent.y * 0.32f, accent.z * 0.32f, 1.0f);
    c[ImGuiCol_CheckMark] = accent;
    c[ImGuiCol_SliderGrab] = accent;
}

std::string SettingsPath()
{
    char path[MAX_PATH] = {};
    if (GetModuleFileNameA(nullptr, path, MAX_PATH) == 0)
        return "light_debug_tool.ini";
    std::string result(path);
    const size_t slash = result.find_last_of("\\/");
    if (slash != std::string::npos)
        result.resize(slash + 1);
    else
        result.clear();
    result += "light_debug_tool.ini";
    return result;
}

static bool ParseBoolSetting(const std::string& value, bool fallback)
{
    if (value == "1" || value == "true" || value == "yes")
        return true;
    if (value == "0" || value == "false" || value == "no")
        return false;
    return fallback;
}

void LoadSettings(ToolState& state)
{
    std::ifstream file(SettingsPath());
    if (!file)
        return;

    std::string line;
    while (std::getline(file, line))
    {
        const size_t eq = line.find('=');
        if (eq == std::string::npos)
            continue;
        const std::string key = line.substr(0, eq);
        const std::string value = line.substr(eq + 1);
        if (key == "language")
            state.language = value == "en" ? Language::English : (value == "zh_tw" ? Language::TraditionalChinese : Language::SimplifiedChinese);
        else if (key == "theme")
            state.theme = std::clamp(std::atoi(value.c_str()), 0, 1);
        else if (key == "accent")
            sscanf_s(value.c_str(), "%f,%f,%f,%f", &state.accent_color[0], &state.accent_color[1], &state.accent_color[2], &state.accent_color[3]);
        else if (key == "processes") state.show_processes = ParseBoolSetting(value, state.show_processes);
        else if (key == "memory") state.show_memory = ParseBoolSetting(value, state.show_memory);
        else if (key == "scan") state.show_scan = ParseBoolSetting(value, state.show_scan);
        else if (key == "watch") state.show_watch = ParseBoolSetting(value, state.show_watch);
        else if (key == "structure") state.show_structure = ParseBoolSetting(value, state.show_structure);
        else if (key == "hex") state.show_hex = ParseBoolSetting(value, state.show_hex);
        else if (key == "disasm") state.show_disasm = ParseBoolSetting(value, state.show_disasm);
        else if (key == "modules") state.show_modules = ParseBoolSetting(value, state.show_modules);
        else if (key == "registers") state.show_registers = ParseBoolSetting(value, state.show_registers);
        else if (key == "callstack") state.show_callstack = ParseBoolSetting(value, state.show_callstack);
        else if (key == "threads") state.show_threads = ParseBoolSetting(value, state.show_threads);
        else if (key == "windows") state.show_windows = ParseBoolSetting(value, state.show_windows);
        else if (key == "dump") state.show_dump = ParseBoolSetting(value, state.show_dump);
        else if (key == "mcp") state.show_mcp = ParseBoolSetting(value, state.show_mcp);
        else if (key == "script") state.show_script = ParseBoolSetting(value, state.show_script);
        else if (key == "plugins") state.show_plugins = ParseBoolSetting(value, state.show_plugins);
        else if (key == "log") state.show_log = ParseBoolSetting(value, state.show_log);
        else if (key == "settings") state.show_settings_panel = ParseBoolSetting(value, state.show_settings_panel);
    }
}

void SaveSettings(const ToolState& state)
{
    std::ofstream file(SettingsPath(), std::ios::trunc);
    if (!file)
        return;

    file << "language=" << (state.language == Language::English ? "en" : (state.language == Language::TraditionalChinese ? "zh_tw" : "zh_cn")) << "\n";
    file << "theme=" << state.theme << "\n";
    file << std::fixed << std::setprecision(3);
    file << "accent=" << state.accent_color[0] << "," << state.accent_color[1] << "," << state.accent_color[2] << "," << state.accent_color[3] << "\n";
    file << "processes=" << state.show_processes << "\n";
    file << "memory=" << state.show_memory << "\n";
    file << "scan=" << state.show_scan << "\n";
    file << "watch=" << state.show_watch << "\n";
    file << "structure=" << state.show_structure << "\n";
    file << "hex=" << state.show_hex << "\n";
    file << "disasm=" << state.show_disasm << "\n";
    file << "modules=" << state.show_modules << "\n";
    file << "registers=" << state.show_registers << "\n";
    file << "callstack=" << state.show_callstack << "\n";
    file << "threads=" << state.show_threads << "\n";
    file << "windows=" << state.show_windows << "\n";
    file << "dump=" << state.show_dump << "\n";
    file << "mcp=" << state.show_mcp << "\n";
    file << "script=" << state.show_script << "\n";
    file << "plugins=" << state.show_plugins << "\n";
    file << "log=" << state.show_log << "\n";
    file << "settings=" << state.show_settings_panel << "\n";
}

std::string WindowLabel(const char* title, const char* stable_id)
{
    std::string label = title ? title : "";
    label += "###";
    label += stable_id;
    return label;
}

std::string LowerAscii(std::string value)
{
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return value;
}

void LoadUiFont(float scale)
{
    ImGuiIO& io = ImGui::GetIO();
    ImFontConfig config;
    config.OversampleH = 3;
    config.OversampleV = 2;
    config.PixelSnapH = false;
    config.RasterizerDensity = scale;

    const float font_size = 17.0f * scale;
    const ImWchar* ranges = io.Fonts->GetGlyphRangesChineseFull();
    const char* fonts[] = {
        "C:\\Windows\\Fonts\\msyh.ttc",
        "C:\\Windows\\Fonts\\simhei.ttf",
        "C:\\Windows\\Fonts\\simsun.ttc",
        "C:\\Windows\\Fonts\\segoeui.ttf"
    };

    for (const char* font : fonts)
    {
        if (io.Fonts->AddFontFromFileTTF(font, font_size, &config, ranges) != nullptr)
            return;
    }
    io.Fonts->AddFontDefault();
}

void ShowDockspace(ToolState& state)
{
    ImGuiViewport* viewport = ImGui::GetMainViewport();
    const float top_bar_height = 78.0f;
    const ImVec2 dock_pos(viewport->Pos.x, viewport->Pos.y + top_bar_height);
    const ImVec2 dock_size(viewport->Size.x, std::max(0.0f, viewport->Size.y - top_bar_height));
    ImGuiWindowFlags flags = ImGuiWindowFlags_NoDocking | ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoCollapse |
        ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoBringToFrontOnFocus |
        ImGuiWindowFlags_NoNavFocus | ImGuiWindowFlags_NoBackground;
    ImGui::SetNextWindowPos(dock_pos);
    ImGui::SetNextWindowSize(dock_size);
    ImGui::SetNextWindowViewport(viewport->ID);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0.0f, 0.0f));
    ImGui::Begin("MainDockspaceHost", nullptr, flags);
    ImGui::PopStyleVar(3);

    const ImGuiID dockspace_id = ImGui::GetID("MainDockspace");
    ImGui::DockSpace(dockspace_id, ImVec2(0.0f, 0.0f), ImGuiDockNodeFlags_PassthruCentralNode);
    if (!state.first_layout)
    {
        ImGui::End();
        return;
    }

    state.first_layout = false;
    ImGui::DockBuilderRemoveNode(dockspace_id);
    ImGui::DockBuilderAddNode(dockspace_id, ImGuiDockNodeFlags_DockSpace | ImGuiDockNodeFlags_PassthruCentralNode);
    ImGui::DockBuilderSetNodeSize(dockspace_id, dock_size);

    ImGuiID center = dockspace_id;
    ImGuiID left = ImGui::DockBuilderSplitNode(center, ImGuiDir_Left, 0.25f, nullptr, &center);
    ImGuiID right = ImGui::DockBuilderSplitNode(center, ImGuiDir_Right, 0.25f, nullptr, &center);
    ImGuiID bottom = ImGui::DockBuilderSplitNode(center, ImGuiDir_Down, 0.30f, nullptr, &center);
    ImGuiID left_bottom = ImGui::DockBuilderSplitNode(left, ImGuiDir_Down, 0.45f, nullptr, &left);
    ImGuiID right_bottom = ImGui::DockBuilderSplitNode(right, ImGuiDir_Down, 0.42f, nullptr, &right);

    ImGui::DockBuilderDockWindow("###ProcessesPanel", left);
    ImGui::DockBuilderDockWindow("###MemoryMapPanel", left_bottom);
    ImGui::DockBuilderDockWindow("###DisassemblyPanel", center);
    ImGui::DockBuilderDockWindow("###HexViewPanel", center);
    ImGui::DockBuilderDockWindow("###ModulesPanel", right);
    ImGui::DockBuilderDockWindow("###RegistersPanel", right);
    ImGui::DockBuilderDockWindow("###ThreadsPanel", right);
    ImGui::DockBuilderDockWindow("###WindowsPanel", right_bottom);
    ImGui::DockBuilderDockWindow("###DumpPanel", right_bottom);
    ImGui::DockBuilderDockWindow("###ScanPanel", bottom);
    ImGui::DockBuilderDockWindow("###WatchPanel", bottom);
    ImGui::DockBuilderDockWindow("###StructurePanel", bottom);
    ImGui::DockBuilderDockWindow("###McpPanel", bottom);
    ImGui::DockBuilderDockWindow("###SettingsPanel", bottom);
    ImGui::DockBuilderDockWindow("###LogPanel", bottom);
    ImGui::DockBuilderFinish(dockspace_id);
    ImGui::End();
}

void DrawTechBackground()
{
    ImDrawList* draw = ImGui::GetBackgroundDrawList();
    ImGuiViewport* viewport = ImGui::GetMainViewport();
    const ImVec2 pos = viewport->Pos;
    const ImVec2 size = viewport->Size;
    const ImVec2 end(pos.x + size.x, pos.y + size.y);
    draw->AddRectFilled(pos, end, IM_COL32(8, 13, 20, 255));

    const float grid = 34.0f;
    for (float x = std::fmod(pos.x, grid); x < end.x; x += grid)
        draw->AddLine(ImVec2(x, pos.y), ImVec2(x, end.y), IM_COL32(38, 74, 98, 34));
    for (float y = std::fmod(pos.y, grid); y < end.y; y += grid)
        draw->AddLine(ImVec2(pos.x, y), ImVec2(end.x, y), IM_COL32(38, 74, 98, 34));

    draw->AddLine(ImVec2(pos.x, pos.y + 1.0f), ImVec2(end.x, pos.y + 1.0f), IM_COL32(42, 186, 240, 90), 1.5f);
    draw->AddLine(ImVec2(pos.x, end.y - 1.0f), ImVec2(end.x, end.y - 1.0f), IM_COL32(42, 186, 240, 50), 1.0f);
}

void ShowMainMenu(ToolState& state)
{
    const Text& t = Tr(state.language);
    ImGuiViewport* viewport = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(viewport->Pos);
    ImGui::SetNextWindowSize(ImVec2(viewport->Size.x, 78.0f));
    ImGui::SetNextWindowViewport(viewport->ID);
    ImGuiWindowFlags bar_flags = ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove |
        ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoDocking;
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(14.0f, 8.0f));
    if (!ImGui::Begin("TopCommandBar", nullptr, bar_flags))
    {
        ImGui::PopStyleVar(3);
        return;
    }
    ImGui::PopStyleVar(3);

    const float window_button_w = 38.0f;
    const float right_controls_w = window_button_w * 3.0f + 12.0f;
    const float available_w = ImGui::GetContentRegionAvail().x;
    ImGui::BeginChild("TitleDragZone", ImVec2(std::max(160.0f, available_w - right_controls_w), 30.0f), false, ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
    ImGui::TextColored(ImVec4(state.accent_color[0], state.accent_color[1], state.accent_color[2], 1.0f), "%s", t.app_title);
    ImGui::SameLine();
    ImGui::TextDisabled("%s PID=%lu", g_debug_running.load() ? t.debug_active : t.detached, static_cast<unsigned long>(state.attached_pid != 0 ? state.attached_pid : g_debug_pid.load()));
    if (ImGui::IsWindowHovered(ImGuiHoveredFlags_AllowWhenBlockedByActiveItem) && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && g_main_hwnd)
        ShowWindow(g_main_hwnd, IsZoomed(g_main_hwnd) ? SW_RESTORE : SW_MAXIMIZE);
    if (ImGui::IsWindowHovered(ImGuiHoveredFlags_AllowWhenBlockedByActiveItem) && ImGui::IsMouseDragging(ImGuiMouseButton_Left, 0.0f) && g_main_hwnd && !IsZoomed(g_main_hwnd))
    {
        ReleaseCapture();
        SendMessageW(g_main_hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
    }
    ImGui::EndChild();
    ImGui::SameLine();
    ImGui::SetCursorPosX(ImGui::GetWindowWidth() - right_controls_w);
    if (ImGui::Button("-", ImVec2(window_button_w, 0.0f)) && g_main_hwnd)
        ShowWindow(g_main_hwnd, SW_MINIMIZE);
    ImGui::SameLine(0.0f, 2.0f);
    if (ImGui::Button(IsZoomed(g_main_hwnd) ? "[]" : "[ ]", ImVec2(window_button_w, 0.0f)) && g_main_hwnd)
        ShowWindow(g_main_hwnd, IsZoomed(g_main_hwnd) ? SW_RESTORE : SW_MAXIMIZE);
    ImGui::SameLine(0.0f, 2.0f);
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.44f, 0.10f, 0.12f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.75f, 0.12f, 0.16f, 1.0f));
    if (ImGui::Button("X", ImVec2(window_button_w, 0.0f)) && g_main_hwnd)
        PostMessageW(g_main_hwnd, WM_CLOSE, 0, 0);
    ImGui::PopStyleColor(2);

    ImGui::SetCursorPosY(42.0f);

    if (ImGui::Button(t.refresh))
    {
        RefreshProcesses(state);
        if (state.process_handle)
        {
            RefreshMemoryRegions(state);
            RefreshModules(state);
            RefreshThreads(state);
        }
    }
    ImGui::SameLine();
    if (ImGui::Button(t.attach))
        AttachProcess(state, static_cast<DWORD>(state.selected_pid));
    ImGui::SameLine();
    if (ImGui::Button(t.debug_attach))
        StartDebugAttach(state, static_cast<DWORD>(state.selected_pid));
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Launch", "启动调试", "啟動偵錯")))
        LaunchDebugProcess(state);
    ImGui::SameLine();
    if (ImGui::Button(t.pause))
        PauseDebuggee(state);
    ImGui::SameLine();
    if (ImGui::Button(t.run))
        ContinueDebuggee(state);
    ImGui::SameLine();
    if (ImGui::Button(t.step_into))
        StepIntoDebuggee(state);
    ImGui::SameLine();
    if (ImGui::Button(t.step_over))
        StepOverDebuggee(state);
    ImGui::SameLine();
    if (ImGui::Button(t.breakpoint))
        SetBreakpointAtAddress(state);
    ImGui::SameLine();
    if (ImGui::Button(t.settings))
        state.show_settings_panel = true;

    ImGui::SameLine();
    if (ImGui::BeginMenu(t.view))
    {
        ImGui::MenuItem(t.processes, nullptr, &state.show_processes);
        ImGui::MenuItem(t.memory_map, nullptr, &state.show_memory);
        ImGui::MenuItem(t.scan, nullptr, &state.show_scan);
        ImGui::MenuItem(t.watch, nullptr, &state.show_watch);
        ImGui::MenuItem(UiText(state.language, "Structure", "结构视图", "結構檢視"), nullptr, &state.show_structure);
        ImGui::MenuItem(t.hex_view, nullptr, &state.show_hex);
        ImGui::MenuItem(t.disassembly, nullptr, &state.show_disasm);
        ImGui::MenuItem(t.modules, nullptr, &state.show_modules);
        ImGui::MenuItem(t.registers, nullptr, &state.show_registers);
        ImGui::MenuItem(UiText(state.language, "Call Stack", "调用栈", "呼叫堆疊"), nullptr, &state.show_callstack);
        ImGui::MenuItem(t.threads, nullptr, &state.show_threads);
        ImGui::MenuItem(t.windows, nullptr, &state.show_windows);
        ImGui::MenuItem(t.dump, nullptr, &state.show_dump);
        ImGui::MenuItem(t.mcp, nullptr, &state.show_mcp);
        ImGui::MenuItem(t.log, nullptr, &state.show_log);
        ImGui::EndMenu();
    }
    ImGui::End();
}

void ShowPanels(ToolState& state)
{
    if (state.show_processes) ShowProcesses(state);
    if (state.show_memory) ShowMemoryMap(state);
    if (state.show_scan) ShowScanner(state);
    if (state.show_watch) ShowWatch(state);
    if (state.show_structure) ShowStructureView(state);
    if (state.show_hex) ShowHexView(state);
    if (state.show_disasm) ShowDisassembly(state);
    if (state.show_modules) ShowModules(state);
    if (state.show_registers) ShowRegisters(state);
    if (state.show_callstack) ShowCallStack(state);
    if (state.show_threads) ShowThreads(state);
    if (state.show_windows) ShowWindows(state);
    if (state.show_dump) ShowDump(state);
    if (state.show_mcp) ShowMcp(state);
    if (state.show_script) ShowScript(state);
    if (state.show_plugins) ShowPlugins(state);
    if (state.show_settings_panel) ShowSettingsPanel(state);
    if (state.show_log) ShowLog(state);
}

void ShowSettingsPanel(ToolState& state)
{
    const Text& t = Tr(state.language);
    const std::string title = WindowLabel(t.settings, "SettingsPanel");
    ImGui::Begin(title.c_str(), &state.show_settings_panel);
    ImGui::TextWrapped("%s", UiText(state.language,
        "Choose the default tools that open on startup and save the current theme.",
        "选择启动时默认打开的工具，并保存当前主题。",
        "選擇啟動時預設開啟的工具，並儲存目前主題。"));
    ImGui::SeparatorText(t.language);
    int language_index = state.language == Language::English ? 0 : (state.language == Language::SimplifiedChinese ? 1 : 2);
    const char* languages[] = { t.english, t.zh_cn, t.zh_tw };
    if (ImGui::Combo(t.language, &language_index, languages, IM_ARRAYSIZE(languages)))
    {
        state.language = language_index == 0 ? Language::English : (language_index == 1 ? Language::SimplifiedChinese : Language::TraditionalChinese);
    }

    ImGui::SeparatorText(UiText(state.language, "Theme", "主题", "主題"));
    const char* themes[] = {
        UiText(state.language, "Tech Dark", "科技深色", "科技深色"),
        UiText(state.language, "Neutral Dark", "中性深色", "中性深色")
    };
    if (ImGui::Combo(UiText(state.language, "Default Theme", "默认主题", "預設主題"), &state.theme, themes, IM_ARRAYSIZE(themes)))
        ApplyTheme(state);
    if (ImGui::ColorEdit4(UiText(state.language, "Accent Color", "强调色", "強調色"), state.accent_color, ImGuiColorEditFlags_NoInputs))
        ApplyTheme(state);

    ImGui::SeparatorText(UiText(state.language, "Startup Tools", "默认启用工具", "預設啟用工具"));
    if (ImGui::BeginTable("settings_tools", 3, ImGuiTableFlags_SizingStretchSame))
    {
        auto tool_checkbox = [](const char* label, bool* value) {
            ImGui::TableNextColumn();
            ImGui::Checkbox(label, value);
        };
        tool_checkbox(t.processes, &state.show_processes);
        tool_checkbox(t.memory_map, &state.show_memory);
        tool_checkbox(t.disassembly, &state.show_disasm);
        tool_checkbox(t.hex_view, &state.show_hex);
        tool_checkbox(t.modules, &state.show_modules);
        tool_checkbox(t.registers, &state.show_registers);
        tool_checkbox(t.threads, &state.show_threads);
        tool_checkbox(UiText(state.language, "Call Stack", "调用栈", "呼叫堆疊"), &state.show_callstack);
        tool_checkbox(t.scan, &state.show_scan);
        tool_checkbox(t.watch, &state.show_watch);
        tool_checkbox(UiText(state.language, "Structure", "结构视图", "結構檢視"), &state.show_structure);
        tool_checkbox(t.dump, &state.show_dump);
        tool_checkbox(t.windows, &state.show_windows);
        tool_checkbox(t.mcp, &state.show_mcp);
        tool_checkbox(t.script, &state.show_script);
        tool_checkbox(t.plugins, &state.show_plugins);
        tool_checkbox(t.log, &state.show_log);
        ImGui::EndTable();
    }

    if (ImGui::Button(UiText(state.language, "Open Debug Layout", "打开调试布局", "開啟偵錯布局")))
        OpenDefaultDebugViews(state);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Reset Layout", "重置布局", "重設布局")))
        state.first_layout = true;
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Save Settings", "保存设置", "儲存設定"), ImVec2(140.0f, 0.0f)))
    {
        SaveSettings(state);
        AddLog(state, "Settings saved.");
    }
    ImGui::SameLine();
    ImGui::TextDisabled("%s", SettingsPath().c_str());
    ImGui::End();
}

void ShowProcesses(ToolState& state)
{
    const Text& t = Tr(state.language);
    const std::string title = WindowLabel(t.processes, "ProcessesPanel");
    ImGui::Begin(title.c_str(), &state.show_processes);
    ImGui::TextWrapped("%s", UiText(state.language, "Search by process name, then right-click a process for attach/debug actions.", "按进程名称搜索，然后右键进程执行附加或调试操作。", "依行程名稱搜尋，然後右鍵行程執行附加或偵錯操作。"));
    ImGui::SetNextItemWidth(-FLT_MIN);
    ImGui::InputTextWithHint("##process_filter_wide", UiText(state.language, "Search process name / PID / path", "搜索进程名称 / PID / 路径", "搜尋行程名稱 / PID / 路徑"), state.process_filter, IM_ARRAYSIZE(state.process_filter));
    if (ImGui::BeginTable("process_actions_clean", 4, ImGuiTableFlags_SizingStretchSame))
    {
        auto full_width_button = [](const char* label) {
            return ImGui::Button(label, ImVec2(-FLT_MIN, 0.0f));
        };

        ImGui::TableNextRow();
        ImGui::TableSetColumnIndex(0);
        ImGui::TextUnformatted(t.pid);
        ImGui::SameLine();
        ImGui::SetNextItemWidth(-FLT_MIN);
        ImGui::InputInt("##process_pid_clean", &state.selected_pid);
        ImGui::TableSetColumnIndex(1);
        if (full_width_button(t.refresh))
            RefreshProcesses(state);
        ImGui::TableSetColumnIndex(2);
        if (full_width_button(UiText(state.language, "Browse EXE", "选择程序", "選擇程式")))
        {
            if (BrowseForDebugExecutable(state))
                state.show_disasm = true;
        }
        ImGui::TableSetColumnIndex(3);
        if (full_width_button(UiText(state.language, "Clear Search", "清空搜索", "清空搜尋")))
            state.process_filter[0] = '\0';
        ImGui::EndTable();
    }
    ImGui::TextDisabled("%s", UiText(state.language, "Attach actions are in the process row right-click menu.", "附加操作在进程行右键菜单中。", "附加操作在行程列右鍵選單中。"));

    const std::string filter = LowerAscii(state.process_filter);
    if (ImGui::BeginTable("process_table", 7, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY, ImVec2(0.0f, 0.0f)))
    {
        ImGui::TableSetupColumn(t.pid);
        ImGui::TableSetupColumn(t.arch);
        ImGui::TableSetupColumn(UiText(state.language, "Session", "会话", "工作階段"));
        ImGui::TableSetupColumn(UiText(state.language, "Integrity", "完整性", "完整性"));
        ImGui::TableSetupColumn(t.name);
        ImGui::TableSetupColumn(t.path);
        ImGui::TableSetupColumn(t.state);
        ImGui::TableHeadersRow();
        if (g_processes.empty())
        {
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0); ImGui::TextDisabled("-");
            ImGui::TableSetColumnIndex(1); ImGui::TextDisabled("x86 / x64");
            ImGui::TableSetColumnIndex(2); ImGui::TextDisabled("-");
            ImGui::TableSetColumnIndex(3); ImGui::TextDisabled("-");
            ImGui::TableSetColumnIndex(4); ImGui::TextDisabled("%s", t.pending_process);
            ImGui::TableSetColumnIndex(5); ImGui::TextDisabled("-");
            ImGui::TableSetColumnIndex(6); ImGui::TextDisabled("%s", t.detached);
        }
        for (int i = 0; i < static_cast<int>(g_processes.size()); ++i)
        {
            const ProcessInfo& p = g_processes[i];
            if (!filter.empty())
            {
                const std::string name = LowerAscii(p.name);
                const std::string path = LowerAscii(p.path);
                const std::string pid_text = std::to_string(p.pid);
                if (name.find(filter) == std::string::npos && path.find(filter) == std::string::npos && pid_text.find(filter) == std::string::npos)
                    continue;
            }
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            char label[32];
            std::snprintf(label, sizeof(label), "%lu", static_cast<unsigned long>(p.pid));
            if (ImGui::Selectable(label, state.selected_process == i, ImGuiSelectableFlags_SpanAllColumns))
            {
                state.selected_process = i;
                state.selected_pid = static_cast<int>(p.pid);
            }
            if (ImGui::BeginPopupContextItem(("process_context_" + std::to_string(p.pid)).c_str()))
            {
                state.selected_process = i;
                state.selected_pid = static_cast<int>(p.pid);
                ImGui::Text("%s (%lu)", p.name.c_str(), static_cast<unsigned long>(p.pid));
                ImGui::Separator();
                if (ImGui::MenuItem(UiText(state.language, "Attach Memory", "附加内存", "附加記憶體")))
                    AttachProcess(state, p.pid);
                if (ImGui::MenuItem(t.debug_attach, nullptr, false, !g_debug_running.load()))
                    StartDebugAttach(state, p.pid);
                if (ImGui::MenuItem(UiText(state.language, "Copy Path", "复制路径", "複製路徑"), nullptr, false, !p.path.empty()))
                    ImGui::SetClipboardText(p.path.c_str());
                ImGui::EndPopup();
            }
            ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(p.arch.c_str());
            ImGui::TableSetColumnIndex(2); ImGui::Text("%lu", static_cast<unsigned long>(p.session_id));
            ImGui::TableSetColumnIndex(3); ImGui::TextUnformatted(p.integrity.c_str());
            ImGui::TableSetColumnIndex(4); ImGui::TextUnformatted(p.name.c_str());
            ImGui::TableSetColumnIndex(5); ImGui::TextUnformatted(p.path.c_str());
            ImGui::TableSetColumnIndex(6); ImGui::TextUnformatted(state.attached_pid == p.pid ? "attached" : t.detached);
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void ShowMemoryMap(ToolState& state)
{
    const Text& t = Tr(state.language);
    const std::string title = WindowLabel(t.memory_map, "MemoryMapPanel");
    ImGui::Begin(title.c_str(), &state.show_memory);
    if (ImGui::Button(t.enum_regions))
        RefreshMemoryRegions(state);
    ImGui::SameLine(); ImGui::Button(t.scan);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Open Hex", "打开 Hex", "開啟 Hex")) && state.selected_region >= 0 && state.selected_region < static_cast<int>(g_regions.size()))
    {
        std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(g_regions[state.selected_region].base));
        state.show_hex = true;
        ReadMemoryAtAddress(state);
    }
    ImGui::SameLine();
    const char* protect_modes[] = { "NOACCESS", "R", "RW", "X", "XR", "XRW" };
    ImGui::SetNextItemWidth(90);
    ImGui::Combo(UiText(state.language, "Protect", "保护", "保護"), &state.protect_mode, protect_modes, IM_ARRAYSIZE(protect_modes));
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Apply Protect", "应用保护", "套用保護")))
    {
        state.confirm_protect_open = true;
        state.request_protect_popup = true;
    }
    ImGui::SameLine();
    ImGui::SetNextItemWidth(110.0f);
    ImGui::InputInt(UiText(state.language, "Alloc Size", "分配大小", "配置大小"), &state.alloc_size);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Alloc RW", "分配 RW", "配置 RW")))
        AllocateMemoryInTarget(state);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Free Address", "释放地址", "釋放位址")))
        FreeMemoryAtAddress(state);
    if (ImGui::BeginTable("memory_table", 6, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY, ImVec2(0, 0)))
    {
        ImGui::TableSetupColumn(t.base);
        ImGui::TableSetupColumn(t.end);
        ImGui::TableSetupColumn(t.size);
        ImGui::TableSetupColumn(t.protect);
        ImGui::TableSetupColumn(t.type);
        ImGui::TableSetupColumn(t.module);
        ImGui::TableHeadersRow();
        for (int i = 0; i < static_cast<int>(g_regions.size()); ++i)
        {
            const MemoryRegion& r = g_regions[i];
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            const std::string base = FormatHex(r.base);
            if (ImGui::Selectable(base.c_str(), state.selected_region == i, ImGuiSelectableFlags_SpanAllColumns))
            {
                state.selected_region = i;
                std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(r.base));
            }
            if (ImGui::BeginPopupContextItem(("memory_region_context_" + std::to_string(i)).c_str()))
            {
                state.selected_region = i;
                std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(r.base));
                ImGui::Text("%s - %s", FormatHex(r.base).c_str(), FormatHex(r.end).c_str());
                ImGui::Separator();
                if (ImGui::MenuItem(UiText(state.language, "Open Hex", "打开 Hex", "開啟 Hex")))
                {
                    state.show_hex = true;
                    ReadMemoryAtAddress(state);
                }
                if (ImGui::MenuItem(UiText(state.language, "Read Structure", "读取结构", "讀取結構")))
                {
                    state.show_structure = true;
                    ReadStructureAtAddress(state);
                }
                if (ImGui::MenuItem(UiText(state.language, "Disassemble", "反汇编", "反組譯")))
                {
                    state.show_disasm = true;
                    RefreshDisassembly(state);
                }
                if (ImGui::MenuItem(UiText(state.language, "Dump Region", "Dump 区域", "Dump 區域")))
                    DumpSelectedRegion(state);
                if (ImGui::MenuItem(UiText(state.language, "Apply Protect", "应用保护", "套用保護")))
                {
                    state.confirm_protect_open = true;
                    state.request_protect_popup = true;
                }
                ImGui::EndPopup();
            }
            ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(FormatHex(r.end).c_str());
            ImGui::TableSetColumnIndex(2); ImGui::Text("%llu", static_cast<unsigned long long>(r.size));
            ImGui::TableSetColumnIndex(3); ImGui::TextUnformatted(ProtectionToString(r.protect).c_str());
            ImGui::TableSetColumnIndex(4); ImGui::Text("%s / %s", StateToString(r.state).c_str(), TypeToString(r.type).c_str());
            ImGui::TableSetColumnIndex(5); ImGui::TextDisabled("-");
        }
        ImGui::EndTable();
    }
    ShowProtectConfirmation(state);
    ImGui::End();
}

void ShowProtectConfirmation(ToolState& state)
{
    if (!state.confirm_protect_open)
        return;
    if (state.request_protect_popup)
    {
        ImGui::OpenPopup("Confirm Protect Change");
        state.request_protect_popup = false;
    }
    if (ImGui::BeginPopupModal("Confirm Protect Change", &state.confirm_protect_open, ImGuiWindowFlags_AlwaysAutoResize))
    {
        if (!state.process_handle || state.selected_region < 0 || state.selected_region >= static_cast<int>(g_regions.size()))
        {
            ImGui::TextUnformatted(UiText(state.language, "No selected memory region.", "未选择内存区域。", "未選擇記憶體區域。"));
        }
        else
        {
            const MemoryRegion& region = g_regions[state.selected_region];
            ImGui::Text("%s: %s", UiText(state.language, "Address", "地址", "位址"), FormatHex(region.base).c_str());
            ImGui::Text("%s: %llu", UiText(state.language, "Size", "大小", "大小"), static_cast<unsigned long long>(region.size));
            ImGui::Text("%s: %s", UiText(state.language, "Old Protect", "原保护", "原保護"), ProtectionToString(region.protect).c_str());
            const char* protect_modes[] = {
                "NOACCESS",
                "R  PAGE_READONLY",
                "RW PAGE_READWRITE",
                "X  PAGE_EXECUTE",
                "XR PAGE_EXECUTE_READ",
                "XRW PAGE_EXECUTE_READWRITE"
            };
            ImGui::SetNextItemWidth(260.0f);
            ImGui::Combo(UiText(state.language, "New Protect", "新保护", "新保護"), &state.protect_mode, protect_modes, IM_ARRAYSIZE(protect_modes));
            const DWORD new_protect = ProtectModeToValue(state.protect_mode);
            ImGui::Text("%s: %s", UiText(state.language, "New Protect", "新保护", "新保護"), ProtectionToString(new_protect).c_str());
            ImGui::Separator();
            ImGui::TextWrapped("%s", UiText(state.language, "This changes page protection in the target process.", "这会修改目标进程的页面保护属性。", "這會修改目標行程的頁面保護屬性。"));
            if (ImGui::Button(UiText(state.language, "Confirm", "确认", "確認"), ImVec2(120, 0)))
            {
                ProtectSelectedRegion(state);
                state.confirm_protect_open = false;
                ImGui::CloseCurrentPopup();
            }
            ImGui::SameLine();
        }
        if (ImGui::Button(UiText(state.language, "Cancel", "取消", "取消"), ImVec2(120, 0)))
        {
            state.confirm_protect_open = false;
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndPopup();
    }
}

void ShowScanner(ToolState& state)
{
    const Text& t = Tr(state.language);
    const std::string title = WindowLabel(t.scan, "ScanPanel");
    ImGui::Begin(title.c_str(), &state.show_scan);
    const char* scan_types[] = { "Int8", "Int16", "Int32", "Int64", "Float", "Double", "String", "AOB" };
    const char* scan_filters[] = { "Equal", "Changed", "Unchanged", "Increased", "Decreased", "Unknown" };
    ImGui::Combo("Type", &state.scan_type, scan_types, IM_ARRAYSIZE(scan_types));
    ImGui::SameLine();
    ImGui::Combo("Filter", &state.scan_filter, scan_filters, IM_ARRAYSIZE(scan_filters));
    ImGui::InputText(t.value_aob, state.scan_value, IM_ARRAYSIZE(state.scan_value));
    ImGui::SetNextItemWidth(90);
    ImGui::InputInt(UiText(state.language, "Ptr Width", "指针宽度", "指標寬度"), &state.pointer_width);
    state.pointer_width = state.pointer_width == 4 ? 4 : 8;
    ImGui::SameLine();
    ImGui::SetNextItemWidth(90);
    ImGui::InputInt(UiText(state.language, "Ptr Depth", "指针深度", "指標深度"), &state.pointer_depth);
    state.pointer_depth = std::clamp(state.pointer_depth, 1, 5);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(110);
    ImGui::InputInt(UiText(state.language, "Ptr Limit", "指针上限", "指標上限"), &state.pointer_max_results);
    state.pointer_max_results = std::clamp(state.pointer_max_results, 128, 100000);
    const bool scan_busy = g_scan_job_running.load();
    if (scan_busy)
    {
        ImGui::SameLine();
        ImGui::TextDisabled("%s", UiText(state.language, "Scanning...", "扫描中...", "掃描中..."));
    }
    const uint64_t scan_done = g_scan_progress_done.load(std::memory_order_relaxed);
    const uint64_t scan_total = g_scan_progress_total.load(std::memory_order_relaxed);
    const uint64_t scan_hits = g_scan_progress_results.load(std::memory_order_relaxed);
    if (scan_busy || scan_total != 0)
    {
        const float fraction = scan_total == 0 ? 0.0f : std::clamp(static_cast<float>(static_cast<double>(scan_done) / static_cast<double>(scan_total)), 0.0f, 1.0f);
        char progress_text[128] = {};
        if (scan_total == 0)
            std::snprintf(progress_text, sizeof(progress_text), "%s", UiText(state.language, "Preparing...", "准备中...", "準備中..."));
        else if (scan_total > 1024ull * 1024ull)
            std::snprintf(progress_text, sizeof(progress_text), "%.1f%%  %.1f / %.1f MB  hits %llu",
                static_cast<double>(fraction) * 100.0,
                static_cast<double>(scan_done) / (1024.0 * 1024.0),
                static_cast<double>(scan_total) / (1024.0 * 1024.0),
                static_cast<unsigned long long>(scan_hits));
        else
            std::snprintf(progress_text, sizeof(progress_text), "%.1f%%  %llu / %llu  hits %llu",
                static_cast<double>(fraction) * 100.0,
                static_cast<unsigned long long>(scan_done),
                static_cast<unsigned long long>(scan_total),
                static_cast<unsigned long long>(scan_hits));
        ImGui::ProgressBar(fraction, ImVec2(-1.0f, 0.0f), progress_text);
        const std::string detail = GetScanProgressText();
        if (!detail.empty())
            ImGui::TextDisabled("%s", detail.c_str());
    }
    ImGui::BeginDisabled(scan_busy);
    if (ImGui::Button(t.first_scan))
        StartMemoryScan(state);
    ImGui::SameLine();
    if (ImGui::Button(t.next_scan))
        NextMemoryScan(state);
    ImGui::SameLine();
    if (ImGui::Button(t.pointer_scan))
        StartPointerScan(state);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Pointer Multi", "多级指针", "多層指標")))
        StartPointerScanMulti(state);
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Open Hex", "打开 Hex", "開啟 Hex")) && state.selected_scan_result >= 0 && state.selected_scan_result < static_cast<int>(g_scan_results.size()))
    {
        std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(g_scan_results[state.selected_scan_result].address));
        state.show_hex = true;
        ReadMemoryAtAddress(state);
    }
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Write Selected", "写入选中", "寫入選取")))
        WriteSelectedScanResult(state);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Export Scan", "导出扫描", "匯出掃描")))
        ExportScanResults(state);
    ImGui::SeparatorText(UiText(state.language, "Strings", "字符串", "字串"));
    ImGui::InputInt(UiText(state.language, "Min Len", "最小长度", "最小長度"), &state.string_min_length);
    state.string_min_length = std::clamp(state.string_min_length, 3, 256);
    ImGui::SameLine();
    ImGui::InputText(UiText(state.language, "Filter", "过滤", "篩選"), state.string_filter, IM_ARRAYSIZE(state.string_filter));
    ImGui::SameLine();
    ImGui::BeginDisabled(scan_busy);
    if (ImGui::Button(UiText(state.language, "Extract Strings", "提取字符串", "擷取字串")))
        ExtractStrings(state);
    ImGui::EndDisabled();
    ImGui::Separator();
    ImGui::Text("%s: %d", UiText(state.language, "Results", "结果", "結果"), static_cast<int>(g_scan_results.size()));
    if (ImGui::BeginTable("scan_results", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable))
    {
        ImGui::TableSetupColumn(UiText(state.language, "Address", "地址", "位址"));
        ImGui::TableSetupColumn(UiText(state.language, "Preview", "预览", "預覽"));
        ImGui::TableSetupColumn(UiText(state.language, "Action", "操作", "操作"));
        ImGui::TableHeadersRow();
        const int max_rows = std::min<int>(static_cast<int>(g_scan_results.size()), 5000);
        for (int i = 0; i < max_rows; ++i)
        {
            const ScanResult& result = g_scan_results[i];
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            const std::string address = FormatHex(result.address);
            if (ImGui::Selectable(address.c_str(), state.selected_scan_result == i, ImGuiSelectableFlags_SpanAllColumns))
            {
                state.selected_scan_result = i;
                std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(result.address));
            }
            ImGui::TableSetColumnIndex(1);
            for (int j = 0; j < static_cast<int>(result.preview.size()); ++j)
            {
                ImGui::Text("%02X", result.preview[j]);
                if (j + 1 < static_cast<int>(result.preview.size()))
                    ImGui::SameLine();
            }
            ImGui::TableSetColumnIndex(2);
            if (ImGui::SmallButton((std::string(UiText(state.language, "Read", "读取", "讀取")) + "##scan" + std::to_string(i)).c_str()))
            {
                std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(result.address));
                ReadMemoryAtAddress(state);
            }
        }
        ImGui::EndTable();
    }
    ImGui::SeparatorText(UiText(state.language, "String results", "字符串结果", "字串結果"));
    if (ImGui::BeginTable("string_results", 4, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable))
    {
        ImGui::TableSetupColumn(UiText(state.language, "Address", "地址", "位址"));
        ImGui::TableSetupColumn(UiText(state.language, "Type", "类型", "類型"));
        ImGui::TableSetupColumn(UiText(state.language, "Text", "文本", "文字"));
        ImGui::TableSetupColumn(UiText(state.language, "Action", "操作", "操作"));
        ImGui::TableHeadersRow();
        const int max_rows = std::min<int>(static_cast<int>(g_string_results.size()), 5000);
        for (int i = 0; i < max_rows; ++i)
        {
            const StringResult& result = g_string_results[i];
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            const std::string address = FormatHex(result.address);
            if (ImGui::Selectable(address.c_str(), state.selected_string_result == i, ImGuiSelectableFlags_SpanAllColumns))
            {
                state.selected_string_result = i;
                std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(result.address));
            }
            ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(result.wide ? "UTF-16" : "ASCII");
            ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(result.text.c_str());
            ImGui::TableSetColumnIndex(3);
            if (ImGui::SmallButton((std::string(UiText(state.language, "Read", "读取", "讀取")) + "##string" + std::to_string(i)).c_str()))
            {
                std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(result.address));
                ReadMemoryAtAddress(state);
            }
        }
        ImGui::EndTable();
    }
    ImGui::SeparatorText(UiText(state.language, "Pointer paths", "指针路径", "指標路徑"));
    if (ImGui::BeginTable("pointer_path_table", 5, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable))
    {
        ImGui::TableSetupColumn("Base");
        ImGui::TableSetupColumn("Depth");
        ImGui::TableSetupColumn("Target");
        ImGui::TableSetupColumn("Path");
        ImGui::TableSetupColumn(UiText(state.language, "Action", "操作", "操作"));
        ImGui::TableHeadersRow();
        for (int i = 0; i < static_cast<int>(g_pointer_paths.size()); ++i)
        {
            const PointerPath& path = g_pointer_paths[i];
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            const std::string base = FormatHex(path.base);
            if (ImGui::Selectable(base.c_str(), false, ImGuiSelectableFlags_SpanAllColumns))
                std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(path.base));
            ImGui::TableSetColumnIndex(1); ImGui::Text("%d", static_cast<int>(path.chain.size()));
            ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(FormatHex(path.target).c_str());
            ImGui::TableSetColumnIndex(3); ImGui::TextUnformatted(FormatPointerPath(path).c_str());
            ImGui::TableSetColumnIndex(4);
            if (ImGui::SmallButton((std::string(UiText(state.language, "Watch", "监视", "監視")) + "##ptrwatch" + std::to_string(i)).c_str()))
                AddWatchFromAddress(state, path.base, static_cast<size_t>(state.pointer_width));
            ImGui::SameLine();
            if (ImGui::SmallButton((std::string("Hex##ptrhex") + std::to_string(i)).c_str()))
            {
                std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(path.base));
                state.show_hex = true;
                ReadMemoryAtAddress(state);
            }
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void ShowWatch(ToolState& state)
{
    const Text& t = Tr(state.language);
    const std::string title = WindowLabel(t.watch, "WatchPanel");
    ImGui::Begin(title.c_str(), &state.show_watch);
    ImGui::InputInt(UiText(state.language, "Size", "大小", "大小"), &state.watch_size);
    state.watch_size = std::clamp(state.watch_size, 1, 64);
    if (ImGui::Button(UiText(state.language, "Add Address", "添加地址", "加入位址")))
        AddWatchFromCurrentAddress(state);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Add Scan", "添加扫描项", "加入掃描項")))
        AddWatchFromSelectedScan(state);
    ImGui::SameLine();
    if (ImGui::Button(t.refresh))
        RefreshWatchValues(state);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Write Watch", "写入监视", "寫入監視")))
        WriteSelectedWatchValue(state);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Export Watch", "导出监视", "匯出監視")))
        ExportWatchList(state);

    if (ImGui::BeginTable("watch_table", 4, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable))
    {
        ImGui::TableSetupColumn(UiText(state.language, "Address", "地址", "位址"));
        ImGui::TableSetupColumn(UiText(state.language, "Current", "当前值", "目前值"));
        ImGui::TableSetupColumn(UiText(state.language, "Frozen", "冻结", "凍結"));
        ImGui::TableSetupColumn(UiText(state.language, "Saved", "保存值", "儲存值"));
        ImGui::TableHeadersRow();
        for (int i = 0; i < static_cast<int>(g_watch_items.size()); ++i)
        {
            WatchItem& item = g_watch_items[i];
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            const std::string address = FormatHex(item.address);
            if (ImGui::Selectable(address.c_str(), state.selected_watch == i, ImGuiSelectableFlags_SpanAllColumns))
            {
                state.selected_watch = i;
                std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(item.address));
            }
            ImGui::TableSetColumnIndex(1);
            for (size_t j = 0; j < item.current.size(); ++j)
            {
                ImGui::Text("%02X", item.current[j]);
                if (j + 1 < item.current.size())
                    ImGui::SameLine();
            }
            ImGui::TableSetColumnIndex(2);
            ImGui::Checkbox(("##freeze" + std::to_string(i)).c_str(), &item.frozen);
            ImGui::TableSetColumnIndex(3);
            for (size_t j = 0; j < item.value.size(); ++j)
            {
                ImGui::Text("%02X", item.value[j]);
                if (j + 1 < item.value.size())
                    ImGui::SameLine();
            }
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void ShowStructureView(ToolState& state)
{
    const std::string title = WindowLabel(UiText(state.language, "Structure", "结构视图", "結構檢視"), "StructurePanel");
    ImGui::Begin(title.c_str(), &state.show_structure);
    ImGui::InputText(UiText(state.language, "Address", "地址", "位址"), state.address, IM_ARRAYSIZE(state.address), ImGuiInputTextFlags_CharsHexadecimal);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(90);
    ImGui::InputInt(UiText(state.language, "Size", "大小", "大小"), &state.structure_size);
    state.structure_size = std::clamp(state.structure_size, 16, 4096);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(90);
    ImGui::InputInt(UiText(state.language, "Stride", "步长", "步長"), &state.structure_stride);
    state.structure_stride = std::clamp(state.structure_stride, 1, 64);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Read Structure", "读取结构", "讀取結構")))
        ReadStructureAtAddress(state);

    if (ImGui::BeginTable("structure_table", 13, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY, ImVec2(0.0f, ImGui::GetTextLineHeightWithSpacing() * 18.0f)))
    {
        ImGui::TableSetupColumn(UiText(state.language, "Offset", "偏移", "偏移"));
        ImGui::TableSetupColumn(UiText(state.language, "Address", "地址", "位址"));
        ImGui::TableSetupColumn("Hex");
        ImGui::TableSetupColumn("I8/U8");
        ImGui::TableSetupColumn("I16/U16");
        ImGui::TableSetupColumn("Int32");
        ImGui::TableSetupColumn("UInt32");
        ImGui::TableSetupColumn("Int64");
        ImGui::TableSetupColumn("Float");
        ImGui::TableSetupColumn("Double");
        ImGui::TableSetupColumn("Ptr");
        ImGui::TableSetupColumn("ASCII");
        ImGui::TableSetupColumn(UiText(state.language, "Action", "操作", "操作"));
        ImGui::TableHeadersRow();

        uintptr_t base = 0;
        ParseHexAddress(state.address, base);
        for (size_t offset = 0; offset < state.structure_bytes.size(); offset += static_cast<size_t>(state.structure_stride))
        {
            const size_t remaining = state.structure_bytes.size() - offset;
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0); ImGui::Text("+%04llX", static_cast<unsigned long long>(offset));
            ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(FormatHex(base + offset).c_str());

            const size_t hex_count = std::min<size_t>(static_cast<size_t>(state.structure_stride), remaining);
            std::vector<unsigned char> row_bytes(
                state.structure_bytes.begin() + static_cast<ptrdiff_t>(offset),
                state.structure_bytes.begin() + static_cast<ptrdiff_t>(offset + hex_count));
            ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(FormatBytes(row_bytes, 16).c_str());

            ImGui::TableSetColumnIndex(3);
            if (remaining >= sizeof(uint8_t))
                ImGui::Text("%d / %u", static_cast<int8_t>(state.structure_bytes[offset]), static_cast<unsigned int>(state.structure_bytes[offset]));
            else ImGui::TextDisabled("-");

            ImGui::TableSetColumnIndex(4);
            if (remaining >= sizeof(uint16_t))
            {
                int16_t svalue = 0;
                uint16_t uvalue = 0;
                std::memcpy(&svalue, state.structure_bytes.data() + offset, sizeof(svalue));
                std::memcpy(&uvalue, state.structure_bytes.data() + offset, sizeof(uvalue));
                ImGui::Text("%d / %u", svalue, static_cast<unsigned int>(uvalue));
            }
            else ImGui::TextDisabled("-");

            ImGui::TableSetColumnIndex(5);
            if (remaining >= sizeof(int32_t))
            {
                int32_t value = 0;
                std::memcpy(&value, state.structure_bytes.data() + offset, sizeof(value));
                ImGui::Text("%d", value);
            }
            else ImGui::TextDisabled("-");

            ImGui::TableSetColumnIndex(6);
            if (remaining >= sizeof(uint32_t))
            {
                uint32_t value = 0;
                std::memcpy(&value, state.structure_bytes.data() + offset, sizeof(value));
                ImGui::Text("%u", value);
            }
            else ImGui::TextDisabled("-");

            ImGui::TableSetColumnIndex(7);
            if (remaining >= sizeof(int64_t))
            {
                int64_t value = 0;
                std::memcpy(&value, state.structure_bytes.data() + offset, sizeof(value));
                ImGui::Text("%lld", static_cast<long long>(value));
            }
            else ImGui::TextDisabled("-");

            ImGui::TableSetColumnIndex(8);
            if (remaining >= sizeof(float))
            {
                float value = 0.0f;
                std::memcpy(&value, state.structure_bytes.data() + offset, sizeof(value));
                ImGui::Text("%.6g", static_cast<double>(value));
            }
            else ImGui::TextDisabled("-");

            ImGui::TableSetColumnIndex(9);
            if (remaining >= sizeof(double))
            {
                double value = 0.0;
                std::memcpy(&value, state.structure_bytes.data() + offset, sizeof(value));
                ImGui::Text("%.12g", value);
            }
            else ImGui::TextDisabled("-");

            ImGui::TableSetColumnIndex(10);
            const size_t pointer_size = sizeof(void*) == 8 ? sizeof(uint64_t) : sizeof(uint32_t);
            if (remaining >= pointer_size)
            {
                uintptr_t value = 0;
                std::memcpy(&value, state.structure_bytes.data() + offset, pointer_size);
                ImGui::TextUnformatted(FormatHex(value).c_str());
            }
            else ImGui::TextDisabled("-");

            ImGui::TableSetColumnIndex(11);
            std::string ascii;
            for (unsigned char ch : row_bytes)
                ascii += (ch >= 32 && ch <= 126) ? static_cast<char>(ch) : '.';
            ImGui::TextUnformatted(ascii.c_str());

            ImGui::TableSetColumnIndex(12);
            if (ImGui::SmallButton((std::string(UiText(state.language, "Watch", "监视", "監視")) + "##structwatch" + std::to_string(offset)).c_str()))
                AddWatchFromAddress(state, base + offset, std::min<size_t>(hex_count, 8));
            ImGui::SameLine();
            if (ImGui::SmallButton((std::string("Hex##structhex") + std::to_string(offset)).c_str()))
            {
                std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(base + offset));
                state.show_hex = true;
                ReadMemoryAtAddress(state);
            }
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void ShowHexView(ToolState& state)
{
    const Text& t = Tr(state.language);
    const std::string title = WindowLabel(t.hex_view, "HexViewPanel");
    ImGui::Begin(title.c_str(), &state.show_hex);
    ImGui::InputText(UiText(state.language, "Address", "地址", "位址"), state.address, IM_ARRAYSIZE(state.address), ImGuiInputTextFlags_CharsHexadecimal);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(90);
    ImGui::InputInt(UiText(state.language, "Bytes", "字节数", "位元組數"), &state.hex_read_size);
    state.hex_read_size = std::clamp(state.hex_read_size, 16, 4096);
    ImGui::SameLine();
    if (ImGui::Button(t.read))
        ReadMemoryAtAddress(state);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Prev Page", "上一页", "上一頁")))
    {
        uintptr_t address = 0;
        if (ParseHexAddress(state.address, address))
        {
            const uintptr_t delta = static_cast<uintptr_t>(state.hex_read_size);
            address = address > delta ? address - delta : 0;
            std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(address));
            ReadMemoryAtAddress(state);
        }
    }
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Next Page", "下一页", "下一頁")))
    {
        uintptr_t address = 0;
        if (ParseHexAddress(state.address, address))
        {
            address += static_cast<uintptr_t>(state.hex_read_size);
            std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(address));
            ReadMemoryAtAddress(state);
        }
    }
    ImGui::InputText(UiText(state.language, "Write bytes", "写入字节", "寫入位元組"), state.write_bytes, IM_ARRAYSIZE(state.write_bytes));
    ImGui::SameLine();
    if (ImGui::Button(t.write))
    {
        state.confirm_write_open = true;
        ImGui::OpenPopup("Confirm Memory Write");
    }
    ImGui::SameLine();
    ImGui::SetNextItemWidth(100.0f);
    ImGui::InputInt(UiText(state.language, "Fill Size", "填充大小", "填充大小"), &state.fill_size);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Fill", "填充", "填充")))
        FillMemoryAtAddress(state);
    ImGui::InputText(UiText(state.language, "Copy Target", "复制目标", "複製目標"), state.target_address, IM_ARRAYSIZE(state.target_address), ImGuiInputTextFlags_CharsHexadecimal);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Copy", "复制", "複製")))
        CopyMemoryToTargetAddress(state);
    ShowWriteConfirmation(state);
    ImGui::Separator();
    if (state.hex_bytes.empty())
    {
        ImGui::TextDisabled("ReadProcessMemory / WriteProcessMemory");
    }
    else
    {
        uintptr_t base = 0;
        ParseHexAddress(state.address, base);
        if (ImGui::BeginTable("hex_table", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY, ImVec2(0.0f, ImGui::GetTextLineHeightWithSpacing() * 18.0f)))
        {
            ImGui::TableSetupColumn(UiText(state.language, "Address", "地址", "位址"));
            ImGui::TableSetupColumn("Hex");
            ImGui::TableSetupColumn("ASCII");
            ImGui::TableHeadersRow();
            ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(2.0f, 2.0f));
            for (size_t row = 0; row < state.hex_bytes.size(); row += 16)
            {
                const size_t count = std::min<size_t>(16, state.hex_bytes.size() - row);
                std::vector<unsigned char> row_bytes(state.hex_bytes.begin() + static_cast<ptrdiff_t>(row), state.hex_bytes.begin() + static_cast<ptrdiff_t>(row + count));
                std::string ascii;
                ascii.reserve(count);
                for (unsigned char ch : row_bytes)
                    ascii += (ch >= 32 && ch <= 126) ? static_cast<char>(ch) : '.';

                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                const std::string row_address = FormatHex(base + row);
                if (ImGui::Selectable(row_address.c_str(), false, ImGuiSelectableFlags_SpanAllColumns))
                    std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(base + row));
                ImGui::TableSetColumnIndex(1);
                for (size_t col = 0; col < count; ++col)
                {
                    const int byte_index = static_cast<int>(row + col);
                    char byte_label[16];
                    std::snprintf(byte_label, sizeof(byte_label), "%02X##hex%04d", row_bytes[col], byte_index);
                    if (col != 0)
                        ImGui::SameLine();
                    if (ImGui::Selectable(byte_label, state.selected_hex_byte == byte_index, 0, ImVec2(ImGui::CalcTextSize("FF").x + 10.0f, 0.0f)))
                        SelectHexByteForEdit(state, base + row + col, row_bytes[col], byte_index);
                }
                ImGui::TableSetColumnIndex(2);
                ImGui::TextUnformatted(ascii.c_str());
            }
            ImGui::PopStyleVar();
            ImGui::EndTable();
        }
    }
    ImGui::SeparatorText(UiText(state.language, "Patches", "补丁记录", "修補記錄"));
    if (ImGui::BeginTable("patch_table", 6, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable))
    {
        ImGui::TableSetupColumn("#");
        ImGui::TableSetupColumn("PID");
        ImGui::TableSetupColumn(UiText(state.language, "Address", "地址", "位址"));
        ImGui::TableSetupColumn(UiText(state.language, "Old", "旧值", "舊值"));
        ImGui::TableSetupColumn(UiText(state.language, "New", "新值", "新值"));
        ImGui::TableSetupColumn(UiText(state.language, "State", "状态", "狀態"));
        ImGui::TableHeadersRow();
        for (int i = 0; i < static_cast<int>(g_patch_records.size()); ++i)
        {
            const PatchRecord& patch = g_patch_records[i];
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0); ImGui::Text("%d", i);
            ImGui::TableSetColumnIndex(1); ImGui::Text("%lu", static_cast<unsigned long>(patch.pid));
            ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(FormatHex(patch.address).c_str());
            ImGui::TableSetColumnIndex(3); ImGui::TextUnformatted(FormatBytes(patch.old_bytes, 32).c_str());
            ImGui::TableSetColumnIndex(4); ImGui::TextUnformatted(FormatBytes(patch.new_bytes, 32).c_str());
            ImGui::TableSetColumnIndex(5); ImGui::TextUnformatted(patch.reverted ? "reverted" : "active");
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void SelectHexByteForEdit(ToolState& state, uintptr_t address, unsigned char value, int byte_index)
{
    state.selected_hex_byte = byte_index;
    std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(address));
    std::snprintf(state.write_bytes, sizeof(state.write_bytes), "%02X", value);
}

void ShowWriteConfirmation(ToolState& state)
{
    if (!state.confirm_write_open)
        return;
    if (ImGui::BeginPopupModal("Confirm Memory Write", &state.confirm_write_open, ImGuiWindowFlags_AlwaysAutoResize))
    {
        uintptr_t address = 0;
        std::vector<unsigned char> bytes;
        const bool valid = ParseHexAddress(state.address, address) && ParseHexBytes(state.write_bytes, bytes);
        if (!state.process_handle)
        {
            ImGui::TextUnformatted(UiText(state.language, "No attached process.", "未附加进程。", "未附加行程。"));
        }
        else if (!valid)
        {
            ImGui::TextUnformatted(UiText(state.language, "Invalid write address or bytes.", "写入地址或字节无效。", "寫入位址或位元組無效。"));
        }
        else
        {
            ImGui::Text("%s: %s", UiText(state.language, "Address", "地址", "位址"), FormatHex(address).c_str());
            ImGui::Text("%s: %llu", UiText(state.language, "Bytes", "字节数", "位元組數"), static_cast<unsigned long long>(bytes.size()));
            ImGui::TextWrapped("%s: %s", UiText(state.language, "New", "新值", "新值"), FormatBytes(bytes).c_str());
            std::vector<unsigned char> old_bytes(bytes.size());
            SIZE_T old_read = 0;
            if (ReadProcessMemory(state.process_handle, reinterpret_cast<LPCVOID>(address), old_bytes.data(), old_bytes.size(), &old_read))
            {
                old_bytes.resize(old_read);
                ImGui::TextWrapped("%s: %s", UiText(state.language, "Old", "旧值", "舊值"), FormatBytes(old_bytes).c_str());
            }
            else
            {
                ImGui::TextDisabled("%s", UiText(state.language, "Old: unreadable", "旧值：不可读", "舊值：不可讀"));
            }
            ImGui::Separator();
            ImGui::TextWrapped("%s", UiText(state.language, "This writes bytes into the target process.", "这会向目标进程写入字节。", "這會向目標行程寫入位元組。"));
            if (ImGui::Button(UiText(state.language, "Confirm", "确认", "確認"), ImVec2(120, 0)))
            {
                WriteMemoryAtAddress(state);
                state.confirm_write_open = false;
                ImGui::CloseCurrentPopup();
            }
            ImGui::SameLine();
        }
        if (ImGui::Button(UiText(state.language, "Cancel", "取消", "取消"), ImVec2(120, 0)))
        {
            state.confirm_write_open = false;
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndPopup();
    }
}

void ShowDisassembly(ToolState& state)
{
    const Text& t = Tr(state.language);
    const std::string title = WindowLabel(t.disassembly, "DisassemblyPanel");
    ImGui::Begin(title.c_str(), &state.show_disasm);
    if (ImGui::BeginTabBar("debug_control_tabs"))
    {
        if (ImGui::BeginTabItem(UiText(state.language, "Launch", "启动", "啟動")))
        {
            ImGui::InputText(UiText(state.language, "Command", "命令", "命令"), state.launch_command, IM_ARRAYSIZE(state.launch_command));
            if (ImGui::Button(UiText(state.language, "Browse", "浏览", "瀏覽")))
                BrowseForDebugExecutable(state);
            ImGui::SameLine();
            if (ImGui::Button(UiText(state.language, "Browse + Debug", "选择并调试", "選擇並偵錯")))
            {
                if (BrowseForDebugExecutable(state))
                    LaunchDebugProcess(state);
            }
            ImGui::SameLine();
            if (ImGui::Button(UiText(state.language, "Launch Debug", "启动调试", "啟動偵錯")))
                LaunchDebugProcess(state);
            ImGui::TextDisabled("%s", UiText(state.language, "Drop an .exe anywhere on the main window to launch it.", "可把 .exe 拖到主窗口来启动调试。", "可把 .exe 拖到主視窗來啟動偵錯。"));
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem(UiText(state.language, "Debug", "调试", "偵錯")))
        {
            if (ImGui::Button(t.debug_attach))
                StartDebugAttach(state, state.attached_pid);
            ImGui::SameLine();
            if (ImGui::Button(t.pause))
                PauseDebuggee(state);
            ImGui::SameLine();
            if (ImGui::Button(t.run))
                ContinueDebuggee(state);
            ImGui::SameLine();
            if (ImGui::Button(t.debug_detach))
                StopDebugSession(state);
            ImGui::SameLine();
            if (ImGui::Button(UiText(state.language, "Terminate", "终止", "終止")))
                TerminateDebuggee(state);
            ImGui::SameLine();
            if (ImGui::Button(t.step_into))
                StepIntoDebuggee(state);
            ImGui::SameLine();
            if (ImGui::Button(t.step_over))
                StepOverDebuggee(state);
            ImGui::SameLine();
            if (ImGui::Button(UiText(state.language, "Run Until Return", "运行到返回", "執行到返回")))
                RunUntilReturnDebuggee(state);
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem(UiText(state.language, "Breakpoints", "断点", "中斷點")))
        {
            if (ImGui::Button(t.breakpoint))
                SetBreakpointAtAddress(state);
            ImGui::SameLine();
            if (ImGui::Button(UiText(state.language, "Remove BP", "删除断点", "刪除中斷點")))
                RemoveBreakpointAtAddress(state);
            ImGui::SameLine();
            if (ImGui::Button(UiText(state.language, "Enable BP", "启用断点", "啟用中斷點")))
                ToggleBreakpointAtAddress(state, "software", true);
            ImGui::SameLine();
            if (ImGui::Button(UiText(state.language, "Disable BP", "禁用断点", "停用中斷點")))
                ToggleBreakpointAtAddress(state, "software", false);
            if (ImGui::Button(UiText(state.language, "BP Break", "断点中断", "中斷點暫停")))
                ToggleSoftwareBreakpointBreakOnHit(state, true);
            ImGui::SameLine();
            if (ImGui::Button(UiText(state.language, "BP Log", "断点日志", "中斷點記錄")))
                ToggleSoftwareBreakpointBreakOnHit(state, false);
            ImGui::SameLine();
            ImGui::SetNextItemWidth(120);
            ImGui::InputInt(UiText(state.language, "Hit#", "命中次数", "命中次數"), &state.breakpoint_hit_condition);
            state.breakpoint_hit_condition = std::max(0, state.breakpoint_hit_condition);
            ImGui::SameLine();
            if (ImGui::Button(UiText(state.language, "Set Hit#", "设置命中", "設定命中")))
                SetSoftwareBreakpointHitCondition(state);
            if (ImGui::Button(UiText(state.language, "Set HWBP", "设置硬件断点", "設定硬體中斷點")))
                SetHardwareBreakpointAtAddress(state);
            ImGui::SameLine();
            if (ImGui::Button(UiText(state.language, "Remove HWBP", "删除硬件断点", "刪除硬體中斷點")))
                RemoveHardwareBreakpointAtAddress(state);
            ImGui::SameLine();
            if (ImGui::Button(UiText(state.language, "Set MemBP", "设置内存断点", "設定記憶體中斷點")))
                SetMemoryBreakpointAtAddress(state);
            ImGui::SameLine();
            if (ImGui::Button(UiText(state.language, "Remove MemBP", "删除内存断点", "刪除記憶體中斷點")))
                RemoveMemoryBreakpointAtAddress(state);
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
    ImGui::Separator();
    ImGui::InputText(UiText(state.language, "Address", "地址", "位址"), state.address, IM_ARRAYSIZE(state.address), ImGuiInputTextFlags_CharsHexadecimal);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Decode", "解码", "解碼")))
        RefreshDisassembly(state);
    ImGui::Text("%s: %s PID=%lu %s", t.debug_status, g_debug_running.load() ? t.debug_active : t.debug_inactive, static_cast<unsigned long>(g_debug_pid.load()), g_debug_paused.load() ? "paused" : "running");
    const uint64_t current_ip = g_debug_current_ip.load();
    if (current_ip != 0)
        ImGui::Text("%s: %s TID=%lu", UiText(state.language, "Current IP", "当前 IP", "目前 IP"), FormatHex(static_cast<uintptr_t>(current_ip)).c_str(), static_cast<unsigned long>(g_debug_paused_tid.load()));
    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        ImGui::Text("%s: %d", UiText(state.language, "Software breakpoints", "软件断点", "軟體中斷點"), static_cast<int>(g_software_breakpoints.size()));
        if (ImGui::BeginTable("software_breakpoint_table", 7, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable))
        {
            ImGui::TableSetupColumn("Address");
            ImGui::TableSetupColumn("PID");
            ImGui::TableSetupColumn(UiText(state.language, "Enabled", "启用", "啟用"));
            ImGui::TableSetupColumn(UiText(state.language, "Policy", "策略", "策略"));
            ImGui::TableSetupColumn(UiText(state.language, "Hits", "命中", "命中"));
            ImGui::TableSetupColumn(UiText(state.language, "Condition", "条件", "條件"));
            ImGui::TableSetupColumn(UiText(state.language, "Temp", "临时", "暫時"));
            ImGui::TableHeadersRow();
            for (const SoftwareBreakpoint& bp : g_software_breakpoints)
            {
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(FormatHex(bp.address).c_str());
                ImGui::TableSetColumnIndex(1); ImGui::Text("%lu", static_cast<unsigned long>(bp.pid));
                ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(bp.enabled ? "yes" : "no");
                ImGui::TableSetColumnIndex(3); ImGui::TextUnformatted(bp.break_on_hit ? "break" : "log");
                ImGui::TableSetColumnIndex(4); ImGui::Text("%u", bp.hit_count);
                ImGui::TableSetColumnIndex(5); ImGui::Text("%u", bp.hit_condition);
                ImGui::TableSetColumnIndex(6); ImGui::TextUnformatted(bp.temporary ? "yes" : "no");
            }
            ImGui::EndTable();
        }
        ImGui::Text("%s: %d", UiText(state.language, "Hardware breakpoints", "硬件断点", "硬體中斷點"), static_cast<int>(g_hardware_breakpoints.size()));
        if (ImGui::BeginTable("hardware_breakpoint_table", 7, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable))
        {
            ImGui::TableSetupColumn("Slot");
            ImGui::TableSetupColumn("Address");
            ImGui::TableSetupColumn("PID");
            ImGui::TableSetupColumn("Kind");
            ImGui::TableSetupColumn("Size");
            ImGui::TableSetupColumn(UiText(state.language, "Hits", "命中", "命中"));
            ImGui::TableSetupColumn(UiText(state.language, "Enabled", "启用", "啟用"));
            ImGui::TableHeadersRow();
            for (const HardwareBreakpoint& bp : g_hardware_breakpoints)
            {
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0); ImGui::Text("DR%d", bp.slot);
                ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(FormatHex(bp.address).c_str());
                ImGui::TableSetColumnIndex(2); ImGui::Text("%lu", static_cast<unsigned long>(bp.pid));
                ImGui::TableSetColumnIndex(3); ImGui::TextUnformatted(HardwareBreakpointKindName(bp.kind));
                ImGui::TableSetColumnIndex(4); ImGui::Text("%d", bp.size);
                ImGui::TableSetColumnIndex(5); ImGui::Text("%u", bp.hit_count);
                ImGui::TableSetColumnIndex(6); ImGui::TextUnformatted(bp.enabled ? "yes" : "no");
            }
            ImGui::EndTable();
        }
        ImGui::Text("%s: %d", UiText(state.language, "Memory breakpoints", "内存断点", "記憶體中斷點"), static_cast<int>(g_memory_breakpoints.size()));
        if (ImGui::BeginTable("memory_breakpoint_table", 7, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable))
        {
            ImGui::TableSetupColumn("Address");
            ImGui::TableSetupColumn("Size");
            ImGui::TableSetupColumn("Page");
            ImGui::TableSetupColumn("Kind");
            ImGui::TableSetupColumn(UiText(state.language, "Hits", "命中", "命中"));
            ImGui::TableSetupColumn(UiText(state.language, "Enabled", "启用", "啟用"));
            ImGui::TableSetupColumn(UiText(state.language, "Rearm", "重装", "重設"));
            ImGui::TableHeadersRow();
            for (const MemoryBreakpoint& bp : g_memory_breakpoints)
            {
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(FormatHex(bp.address).c_str());
                ImGui::TableSetColumnIndex(1); ImGui::Text("%zu", bp.size);
                ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(FormatHex(bp.page_base).c_str());
                ImGui::TableSetColumnIndex(3); ImGui::TextUnformatted(HardwareBreakpointKindName(bp.kind));
                ImGui::TableSetColumnIndex(4); ImGui::Text("%u", bp.hit_count);
                ImGui::TableSetColumnIndex(5); ImGui::TextUnformatted(bp.enabled ? "yes" : "no");
                ImGui::TableSetColumnIndex(6); ImGui::TextUnformatted(bp.rearm_pending ? "pending" : "-");
            }
            ImGui::EndTable();
        }
    }
    ImGui::SeparatorText(t.disassembly);
    if (ImGui::BeginTable("disasm_table", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable))
    {
        ImGui::TableSetupColumn("Address");
        ImGui::TableSetupColumn("Bytes");
        ImGui::TableSetupColumn("Instruction");
        ImGui::TableHeadersRow();
        for (const DecodedInstruction& ins : g_disassembly)
        {
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            const std::string address = FormatHex(ins.address);
            if (ImGui::Selectable(address.c_str(), false, ImGuiSelectableFlags_SpanAllColumns))
                std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(ins.address));
            if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left))
                ToggleSoftwareBreakpointAtAddress(state, ins.address);
            if (ImGui::BeginPopupContextItem(("disasm_context_" + std::to_string(ins.address)).c_str()))
            {
                std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(ins.address));
                ImGui::Text("%s", address.c_str());
                ImGui::TextDisabled("%s", ins.text.c_str());
                ImGui::Separator();
                if (ImGui::MenuItem(t.breakpoint))
                    SetBreakpointAtAddress(state);
                if (ImGui::MenuItem(UiText(state.language, "Toggle Breakpoint", "切换断点", "切換中斷點")))
                    ToggleSoftwareBreakpointAtAddress(state, ins.address);
                if (ImGui::MenuItem(UiText(state.language, "Open Hex", "打开 Hex", "開啟 Hex")))
                {
                    state.show_hex = true;
                    ReadMemoryAtAddress(state);
                }
                if (ImGui::MenuItem(UiText(state.language, "Copy Address", "复制地址", "複製位址")))
                    ImGui::SetClipboardText(address.c_str());
                ImGui::EndPopup();
            }
            ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(FormatBytes(ins.bytes, 16).c_str());
            ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(ins.text.c_str());
        }
        ImGui::EndTable();
    }
    ImGui::TextDisabled("%s", IsCapstoneAvailable() ? "Capstone decoder active." : "Built-in light decoder active. Put capstone.dll beside the executable to enable the full decoder backend.");
    ImGui::SeparatorText(t.debug_events);
    for (const std::string& line : g_debug_event_history)
        ImGui::TextUnformatted(line.c_str());
    ImGui::End();
}

void ShowModules(ToolState& state)
{
    const Text& t = Tr(state.language);
    const std::string title = WindowLabel(t.modules, "ModulesPanel");
    ImGui::Begin(title.c_str(), &state.show_modules);
    if (ImGui::Button(t.refresh))
        RefreshModules(state);
    ImGui::SameLine();
    if (ImGui::Button(t.dump_module))
        DumpSelectedModule(state);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Exception Table", "异常表", "例外表")))
        RefreshExceptionTable(state);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Imports / Exports", "导入 / 导出", "匯入 / 匯出")))
        RefreshImportsExports(state);
    ImGui::InputText(UiText(state.language, "DLL Path", "DLL 路径", "DLL 路徑"), state.inject_dll_path, IM_ARRAYSIZE(state.inject_dll_path));
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "LoadLibrary DLL", "加载 DLL", "載入 DLL")))
        InjectDllIntoAttachedProcess(state);
    if (ImGui::BeginTable("module_table", 4, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY, ImVec2(0, 220)))
    {
        ImGui::TableSetupColumn(t.base);
        ImGui::TableSetupColumn(t.size);
        ImGui::TableSetupColumn(t.name);
        ImGui::TableSetupColumn(t.path);
        ImGui::TableHeadersRow();
        for (int i = 0; i < static_cast<int>(g_modules.size()); ++i)
        {
            const ModuleInfo& module = g_modules[i];
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            const std::string base = FormatHex(module.base);
            if (ImGui::Selectable(base.c_str(), state.selected_module == i, ImGuiSelectableFlags_SpanAllColumns))
            {
                state.selected_module = i;
                std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(module.base));
            }
            if (ImGui::BeginPopupContextItem(("module_context_" + std::to_string(i)).c_str()))
            {
                state.selected_module = i;
                std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(module.base));
                ImGui::Text("%s", module.name.c_str());
                ImGui::TextDisabled("%s", module.path.c_str());
                ImGui::Separator();
                if (ImGui::MenuItem(UiText(state.language, "Open Hex", "打开 Hex", "開啟 Hex")))
                {
                    state.show_hex = true;
                    ReadMemoryAtAddress(state);
                }
                if (ImGui::MenuItem(UiText(state.language, "Disassemble Base", "反汇编基址", "反組譯基址")))
                {
                    state.show_disasm = true;
                    RefreshDisassembly(state);
                }
                if (ImGui::MenuItem(t.dump_module))
                    DumpSelectedModule(state);
                if (ImGui::MenuItem(UiText(state.language, "PE Dump", "PE Dump", "PE Dump")))
                    DumpSelectedModulePeImage(state);
                if (ImGui::MenuItem(UiText(state.language, "Exception Table", "异常表", "例外表")))
                    RefreshExceptionTable(state);
                if (ImGui::MenuItem(UiText(state.language, "Imports / Exports", "导入 / 导出", "匯入 / 匯出")))
                    RefreshImportsExports(state);
                if (ImGui::MenuItem(UiText(state.language, "Copy Path", "复制路径", "複製路徑"), nullptr, false, !module.path.empty()))
                    ImGui::SetClipboardText(module.path.c_str());
                ImGui::EndPopup();
            }
            ImGui::TableSetColumnIndex(1); ImGui::Text("%lu", static_cast<unsigned long>(module.size));
            ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(module.name.c_str());
            ImGui::TableSetColumnIndex(3); ImGui::TextUnformatted(module.path.c_str());
        }
        ImGui::EndTable();
    }
    ImGui::SeparatorText(UiText(state.language, "x64 Exception Table", "x64 异常表", "x64 例外表"));
    ImGui::TextDisabled("%s", UiText(state.language, "RUNTIME_FUNCTION entries from the selected module PE exception directory.", "所选模块 PE 异常目录中的 RUNTIME_FUNCTION 条目。", "所選模組 PE 例外目錄中的 RUNTIME_FUNCTION 項目。"));
    if (ImGui::BeginTable("runtime_function_table", 11, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable))
    {
        ImGui::TableSetupColumn("#");
        ImGui::TableSetupColumn("Begin");
        ImGui::TableSetupColumn("End");
        ImGui::TableSetupColumn("UnwindInfo");
        ImGui::TableSetupColumn("Ver");
        ImGui::TableSetupColumn("Flags");
        ImGui::TableSetupColumn("Prolog");
        ImGui::TableSetupColumn("Codes");
        ImGui::TableSetupColumn("Frame");
        ImGui::TableSetupColumn("Handler/Chain");
        ImGui::TableSetupColumn("Unwind Codes");
        ImGui::TableHeadersRow();
        for (int i = 0; i < static_cast<int>(g_runtime_functions.size()); ++i)
        {
            const RuntimeFunctionInfo& item = g_runtime_functions[i];
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0); ImGui::Text("%d", i);
            ImGui::TableSetColumnIndex(1);
            const std::string begin = FormatHex(item.begin);
            if (ImGui::Selectable(begin.c_str(), false, ImGuiSelectableFlags_SpanAllColumns))
                std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(item.begin));
            ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(FormatHex(item.end).c_str());
            ImGui::TableSetColumnIndex(3); ImGui::TextUnformatted(FormatHex(item.unwind_info).c_str());
            ImGui::TableSetColumnIndex(4); ImGui::Text("%u", static_cast<unsigned>(item.unwind_version));
            ImGui::TableSetColumnIndex(5); ImGui::Text("0x%02X", static_cast<unsigned>(item.unwind_flags));
            ImGui::TableSetColumnIndex(6); ImGui::Text("%u", static_cast<unsigned>(item.prolog_size));
            ImGui::TableSetColumnIndex(7); ImGui::Text("%u", static_cast<unsigned>(item.unwind_code_count));
            ImGui::TableSetColumnIndex(8); ImGui::Text("%u:%u", static_cast<unsigned>(item.frame_register), static_cast<unsigned>(item.frame_offset));
            ImGui::TableSetColumnIndex(9); ImGui::TextUnformatted(item.handler_or_chain ? FormatHex(item.handler_or_chain).c_str() : "-");
            ImGui::TableSetColumnIndex(10); ImGui::TextUnformatted(FormatUnwindCodeSummary(item.unwind_codes).c_str());
        }
        ImGui::EndTable();
    }
    ImGui::SeparatorText(UiText(state.language, "Imports", "导入", "匯入"));
    if (ImGui::BeginTable("import_table", 5, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable))
    {
        ImGui::TableSetupColumn("DLL");
        ImGui::TableSetupColumn("Name");
        ImGui::TableSetupColumn("Ordinal");
        ImGui::TableSetupColumn("Thunk");
        ImGui::TableSetupColumn("Address");
        ImGui::TableHeadersRow();
        for (const ImportEntryInfo& item : g_imports)
        {
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(item.dll.c_str());
            ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(item.name.empty() ? "-" : item.name.c_str());
            ImGui::TableSetColumnIndex(2); ImGui::Text("%u", static_cast<unsigned>(item.ordinal));
            ImGui::TableSetColumnIndex(3); ImGui::TextUnformatted(FormatHex(item.thunk).c_str());
            ImGui::TableSetColumnIndex(4); ImGui::TextUnformatted(FormatHex(item.address).c_str());
        }
        ImGui::EndTable();
    }
    ImGui::SeparatorText(UiText(state.language, "Exports", "导出", "匯出"));
    if (ImGui::BeginTable("export_table", 5, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable))
    {
        ImGui::TableSetupColumn("Name");
        ImGui::TableSetupColumn("Ordinal");
        ImGui::TableSetupColumn("RVA");
        ImGui::TableSetupColumn("Address");
        ImGui::TableSetupColumn("Forwarder");
        ImGui::TableHeadersRow();
        for (const ExportEntryInfo& item : g_exports)
        {
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(item.name.empty() ? "-" : item.name.c_str());
            ImGui::TableSetColumnIndex(1); ImGui::Text("%u", static_cast<unsigned>(item.ordinal));
            ImGui::TableSetColumnIndex(2); ImGui::Text("%08lX", static_cast<unsigned long>(item.rva));
            ImGui::TableSetColumnIndex(3); ImGui::TextUnformatted(FormatHex(item.address).c_str());
            ImGui::TableSetColumnIndex(4); ImGui::TextUnformatted(item.forwarded ? item.forwarder.c_str() : "-");
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void ShowRegisters(ToolState& state)
{
    const Text& t = Tr(state.language);
    const std::string title = WindowLabel(t.registers, "RegistersPanel");
    ImGui::Begin(title.c_str(), &state.show_registers);
    if (ImGui::Button(t.refresh))
        RefreshRegisters(state);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(70.0f);
    ImGui::InputText(UiText(state.language, "Reg", "寄存器", "暫存器"), state.register_name, IM_ARRAYSIZE(state.register_name));
    ImGui::SameLine();
    ImGui::SetNextItemWidth(180.0f);
    ImGui::InputText(UiText(state.language, "Value", "数值", "數值"), state.register_value, IM_ARRAYSIZE(state.register_value), ImGuiInputTextFlags_CharsHexadecimal);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Set Reg", "设置寄存器", "設定暫存器")))
        ApplyRegisterEdit(state);
    ImGui::Separator();
    if (!g_registers.valid)
    {
        ImGui::TextDisabled("%s", UiText(state.language, "Select a thread and refresh.", "选择线程后刷新。", "選擇執行緒後重新整理。"));
    }
    else if (g_registers.is_x64)
    {
        ImGui::Text("RAX %s", FormatHex(static_cast<uintptr_t>(g_registers.ax)).c_str());
        ImGui::Text("RBX %s", FormatHex(static_cast<uintptr_t>(g_registers.bx)).c_str());
        ImGui::Text("RCX %s", FormatHex(static_cast<uintptr_t>(g_registers.cx)).c_str());
        ImGui::Text("RDX %s", FormatHex(static_cast<uintptr_t>(g_registers.dx)).c_str());
        ImGui::Text("RSI %s", FormatHex(static_cast<uintptr_t>(g_registers.si)).c_str());
        ImGui::Text("RDI %s", FormatHex(static_cast<uintptr_t>(g_registers.di)).c_str());
        ImGui::Text("R8  %s", FormatHex(static_cast<uintptr_t>(g_registers.r8)).c_str());
        ImGui::Text("R9  %s", FormatHex(static_cast<uintptr_t>(g_registers.r9)).c_str());
        ImGui::Text("R10 %s", FormatHex(static_cast<uintptr_t>(g_registers.r10)).c_str());
        ImGui::Text("R11 %s", FormatHex(static_cast<uintptr_t>(g_registers.r11)).c_str());
        ImGui::Text("R12 %s", FormatHex(static_cast<uintptr_t>(g_registers.r12)).c_str());
        ImGui::Text("R13 %s", FormatHex(static_cast<uintptr_t>(g_registers.r13)).c_str());
        ImGui::Text("R14 %s", FormatHex(static_cast<uintptr_t>(g_registers.r14)).c_str());
        ImGui::Text("R15 %s", FormatHex(static_cast<uintptr_t>(g_registers.r15)).c_str());
        ImGui::Text("RSP %s", FormatHex(static_cast<uintptr_t>(g_registers.sp)).c_str());
        ImGui::Text("RBP %s", FormatHex(static_cast<uintptr_t>(g_registers.bp)).c_str());
        ImGui::Text("RIP %s", FormatHex(static_cast<uintptr_t>(g_registers.ip)).c_str());
        ImGui::Text("EFLAGS %s", FormatHex(static_cast<uintptr_t>(g_registers.flags)).c_str());
    }
    else
    {
        ImGui::Text("EAX %s", FormatHex(static_cast<uintptr_t>(g_registers.ax)).c_str());
        ImGui::Text("EBX %s", FormatHex(static_cast<uintptr_t>(g_registers.bx)).c_str());
        ImGui::Text("ECX %s", FormatHex(static_cast<uintptr_t>(g_registers.cx)).c_str());
        ImGui::Text("EDX %s", FormatHex(static_cast<uintptr_t>(g_registers.dx)).c_str());
        ImGui::Text("ESI %s", FormatHex(static_cast<uintptr_t>(g_registers.si)).c_str());
        ImGui::Text("EDI %s", FormatHex(static_cast<uintptr_t>(g_registers.di)).c_str());
        ImGui::Text("ESP %s", FormatHex(static_cast<uintptr_t>(g_registers.sp)).c_str());
        ImGui::Text("EBP %s", FormatHex(static_cast<uintptr_t>(g_registers.bp)).c_str());
        ImGui::Text("EIP %s", FormatHex(static_cast<uintptr_t>(g_registers.ip)).c_str());
        ImGui::Text("EFLAGS %s", FormatHex(static_cast<uintptr_t>(g_registers.flags)).c_str());
    }
    ImGui::End();
}

void ShowCallStack(ToolState& state)
{
    const std::string title = WindowLabel(UiText(state.language, "Call Stack", "调用栈", "呼叫堆疊"), "CallStackPanel");
    ImGui::Begin(title.c_str(), &state.show_callstack);
    if (ImGui::Button(UiText(state.language, "Refresh", "刷新", "重新整理")))
        RefreshCallStack(state);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Refresh SEH", "刷新 SEH", "重新整理 SEH")))
        RefreshSehView(state);
    ImGui::Separator();
    if (ImGui::BeginTable("callstack_table", 5, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable))
    {
        ImGui::TableSetupColumn("#");
        ImGui::TableSetupColumn("PC");
        ImGui::TableSetupColumn(UiText(state.language, "Symbol", "符号", "符號"));
        ImGui::TableSetupColumn("SP");
        ImGui::TableSetupColumn("Frame");
        ImGui::TableHeadersRow();
        for (int i = 0; i < static_cast<int>(g_callstack.size()); ++i)
        {
            const CallStackFrame& frame = g_callstack[i];
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0); ImGui::Text("%d", i);
            ImGui::TableSetColumnIndex(1);
            const std::string pc = FormatHex(static_cast<uintptr_t>(frame.pc));
            if (ImGui::Selectable(pc.c_str(), false, ImGuiSelectableFlags_SpanAllColumns))
                std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(frame.pc));
            ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(frame.symbol.empty() ? "-" : frame.symbol.c_str());
            ImGui::TableSetColumnIndex(3); ImGui::TextUnformatted(FormatHex(static_cast<uintptr_t>(frame.sp)).c_str());
            ImGui::TableSetColumnIndex(4); ImGui::TextUnformatted(FormatHex(static_cast<uintptr_t>(frame.frame)).c_str());
        }
        ImGui::EndTable();
    }
    ImGui::SeparatorText("SEH");
    if (ImGui::BeginTable("seh_table", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable))
    {
        ImGui::TableSetupColumn("#");
        ImGui::TableSetupColumn(UiText(state.language, "Record", "记录", "記錄"));
        ImGui::TableSetupColumn(UiText(state.language, "Handler", "处理器", "處理器"));
        ImGui::TableHeadersRow();
        for (int i = 0; i < static_cast<int>(g_seh_frames.size()); ++i)
        {
            const SehFrame& frame = g_seh_frames[i];
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0); ImGui::Text("%d", i);
            ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(FormatHex(frame.address).c_str());
            ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(FormatHex(frame.handler).c_str());
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void ShowThreads(ToolState& state)
{
    const Text& t = Tr(state.language);
    const std::string title = WindowLabel(t.threads, "ThreadsPanel");
    ImGui::Begin(title.c_str(), &state.show_threads);
    if (ImGui::Button(t.refresh))
        RefreshThreads(state);
    ImGui::SameLine();
    if (ImGui::Button(t.suspend))
        SuspendSelectedThread(state);
    ImGui::SameLine();
    if (ImGui::Button(t.resume))
        ResumeSelectedThread(state);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Suspend All", "暂停全部", "暫停全部")))
        SuspendAllTargetThreads(state);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Resume All", "恢复全部", "恢復全部")))
        ResumeAllTargetThreads(state);
    if (ImGui::BeginTable("thread_table", 7, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable))
    {
        ImGui::TableSetupColumn("TID");
        ImGui::TableSetupColumn("PID");
        ImGui::TableSetupColumn(UiText(state.language, "Base Priority", "基础优先级", "基礎優先級"));
        ImGui::TableSetupColumn(UiText(state.language, "Usage", "使用计数", "使用計數"));
        ImGui::TableSetupColumn("TEB");
        ImGui::TableSetupColumn(UiText(state.language, "Start", "起始地址", "起始位址"));
        ImGui::TableSetupColumn(UiText(state.language, "Module", "模块", "模組"));
        ImGui::TableHeadersRow();
        for (int i = 0; i < static_cast<int>(g_threads.size()); ++i)
        {
            const ThreadInfo& thread = g_threads[i];
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            char tid[32];
            std::snprintf(tid, sizeof(tid), "%lu", static_cast<unsigned long>(thread.tid));
            if (ImGui::Selectable(tid, state.selected_thread == i, ImGuiSelectableFlags_SpanAllColumns))
            {
                state.selected_thread = i;
                g_registers.valid = false;
                if (thread.start_address_known)
                    std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(thread.start_address));
            }
            ImGui::TableSetColumnIndex(1); ImGui::Text("%lu", static_cast<unsigned long>(thread.owner_pid));
            ImGui::TableSetColumnIndex(2); ImGui::Text("%ld", static_cast<long>(thread.base_priority));
            ImGui::TableSetColumnIndex(3); ImGui::Text("%lu", static_cast<unsigned long>(thread.usage_count));
            ImGui::TableSetColumnIndex(4); ImGui::TextUnformatted(thread.teb_address_known ? FormatHex(thread.teb_address).c_str() : "-");
            ImGui::TableSetColumnIndex(5); ImGui::TextUnformatted(thread.start_address_known ? FormatHex(thread.start_address).c_str() : "-");
            ImGui::TableSetColumnIndex(6); ImGui::TextUnformatted(thread.start_address_known ? ModuleNameForAddress(thread.start_address, g_modules).c_str() : "-");
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void ShowWindows(ToolState& state)
{
    const Text& t = Tr(state.language);
    const std::string title = WindowLabel(t.windows, "WindowsPanel");
    ImGui::Begin(title.c_str(), &state.show_windows);
    if (ImGui::Button(t.enum_windows))
        RefreshWindows(state);
    ImGui::SameLine();
    if (ImGui::Button(t.show))
        SetSelectedWindowVisibility(state, SW_SHOW);
    ImGui::SameLine();
    if (ImGui::Button(t.hide))
        SetSelectedWindowVisibility(state, SW_HIDE);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Minimize", "最小化", "最小化")))
        SetSelectedWindowVisibility(state, SW_MINIMIZE);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Restore", "恢复", "還原")))
        SetSelectedWindowVisibility(state, SW_RESTORE);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "TopMost", "置顶", "置頂")))
        SetSelectedWindowTopMost(state, true);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "NoTopMost", "取消置顶", "取消置頂")))
        SetSelectedWindowTopMost(state, false);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Enable", "启用", "啟用")))
        SetSelectedWindowEnabled(state, true);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Disable", "禁用", "停用")))
        SetSelectedWindowEnabled(state, false);
    ImGui::InputText(UiText(state.language, "Title", "标题", "標題"), state.window_title, IM_ARRAYSIZE(state.window_title));
    ImGui::SameLine();
    if (ImGui::Button(t.set_title))
        ApplyWindowTitle(state);
    ImGui::InputInt("X", &state.window_x);
    ImGui::SameLine(); ImGui::InputInt("Y", &state.window_y);
    ImGui::InputInt("W", &state.window_w);
    ImGui::SameLine(); ImGui::InputInt("H", &state.window_h);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Set Pos", "设置位置", "設定位置")))
        ApplyWindowPosition(state);
    ImGui::SetNextItemWidth(140.0f);
    ImGui::SliderInt(UiText(state.language, "Alpha", "透明度", "透明度"), &state.window_alpha, 0, 255);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Set Alpha", "设置透明度", "設定透明度")))
        SetSelectedWindowAlpha(state);
    ImGui::InputText(UiText(state.language, "Style", "样式", "樣式"), state.window_style, IM_ARRAYSIZE(state.window_style), ImGuiInputTextFlags_CharsHexadecimal);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Set Style", "设置样式", "設定樣式")))
        ApplyWindowStyle(state, false);
    ImGui::InputText(UiText(state.language, "ExStyle", "扩展样式", "擴展樣式"), state.window_ex_style, IM_ARRAYSIZE(state.window_ex_style), ImGuiInputTextFlags_CharsHexadecimal);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Set ExStyle", "设置扩展样式", "設定擴展樣式")))
        ApplyWindowStyle(state, true);
    ImGui::Separator();
    ImGui::TextWrapped("%s", t.hwnd_note);
    if (ImGui::BeginTable("window_table", 12, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable))
    {
        ImGui::TableSetupColumn("HWND");
        ImGui::TableSetupColumn(UiText(state.language, "Parent", "父窗口", "父視窗"));
        ImGui::TableSetupColumn("PID");
        ImGui::TableSetupColumn("TID");
        ImGui::TableSetupColumn(UiText(state.language, "Class", "类名", "類別"));
        ImGui::TableSetupColumn(UiText(state.language, "Title", "标题", "標題"));
        ImGui::TableSetupColumn("Rect");
        ImGui::TableSetupColumn("Style");
        ImGui::TableSetupColumn("ExStyle");
        ImGui::TableSetupColumn(UiText(state.language, "Visible", "可见", "可見"));
        ImGui::TableSetupColumn(UiText(state.language, "Enabled", "启用", "啟用"));
        ImGui::TableSetupColumn(UiText(state.language, "Alpha", "透明度", "透明度"));
        ImGui::TableHeadersRow();
        for (int i = 0; i < static_cast<int>(g_windows.size()); ++i)
        {
            const WindowInfo& w = g_windows[i];
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            const std::string hwnd = FormatHex(reinterpret_cast<uintptr_t>(w.hwnd));
            if (ImGui::Selectable(hwnd.c_str(), state.selected_window == i, ImGuiSelectableFlags_SpanAllColumns))
            {
                state.selected_window = i;
                std::snprintf(state.window_title, sizeof(state.window_title), "%s", w.title.c_str());
                state.window_x = w.rect.left;
                state.window_y = w.rect.top;
                state.window_w = w.rect.right - w.rect.left;
                state.window_h = w.rect.bottom - w.rect.top;
                std::snprintf(state.window_style, sizeof(state.window_style), "%llX", static_cast<unsigned long long>(w.style));
                std::snprintf(state.window_ex_style, sizeof(state.window_ex_style), "%llX", static_cast<unsigned long long>(w.ex_style));
                state.window_alpha = w.alpha;
            }
            ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(w.parent ? FormatHex(reinterpret_cast<uintptr_t>(w.parent)).c_str() : "-");
            ImGui::TableSetColumnIndex(2); ImGui::Text("%lu", static_cast<unsigned long>(w.pid));
            ImGui::TableSetColumnIndex(3); ImGui::Text("%lu", static_cast<unsigned long>(w.tid));
            ImGui::TableSetColumnIndex(4); ImGui::TextUnformatted(w.class_name.c_str());
            ImGui::TableSetColumnIndex(5); ImGui::TextUnformatted(w.title.c_str());
            ImGui::TableSetColumnIndex(6); ImGui::Text("%ld,%ld %ldx%ld", w.rect.left, w.rect.top, w.rect.right - w.rect.left, w.rect.bottom - w.rect.top);
            ImGui::TableSetColumnIndex(7); ImGui::Text("%llX", static_cast<unsigned long long>(w.style));
            ImGui::TableSetColumnIndex(8); ImGui::Text("%llX", static_cast<unsigned long long>(w.ex_style));
            ImGui::TableSetColumnIndex(9); ImGui::TextUnformatted(w.visible ? (w.child ? "child yes" : "yes") : (w.child ? "child no" : "no"));
            ImGui::TableSetColumnIndex(10); ImGui::TextUnformatted(w.enabled ? "yes" : "no");
            ImGui::TableSetColumnIndex(11);
            if (w.layered)
                ImGui::Text("%d", w.alpha);
            else
                ImGui::TextUnformatted("-");
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void ShowDump(ToolState& state)
{
    const Text& t = Tr(state.language);
    const std::string title = WindowLabel(t.dump, "DumpPanel");
    ImGui::Begin(title.c_str(), &state.show_dump);
    ImGui::InputText(t.path, state.dump_path, IM_ARRAYSIZE(state.dump_path));
    if (ImGui::Button(t.dump_region))
        DumpSelectedRegion(state);
    ImGui::SameLine();
    if (ImGui::Button(t.dump_module))
        DumpSelectedModule(state);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Dump PE Image", "Dump PE 镜像", "Dump PE 映像")))
        DumpSelectedModulePeImage(state);
    ImGui::SameLine();
    if (ImGui::Button(t.dump_process))
        DumpProcessMemoryMap(state);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "MiniDump", "小型转储", "小型傾印")))
        DumpProcessMiniDump(state);
    ImGui::End();
}

void ShowMcp(ToolState& state)
{
    const Text& t = Tr(state.language);
    const std::string title = WindowLabel(t.mcp, "McpPanel");
    ImGui::Begin(title.c_str(), &state.show_mcp);
    ImGui::InputText(t.endpoint, state.mcp_endpoint, IM_ARRAYSIZE(state.mcp_endpoint));
    ImGui::SameLine();
    if (ImGui::Button(t.start))
        StartMcpServer(state);
    ImGui::SameLine();
    if (ImGui::Button(t.stop))
        StopMcpServer(state);
    ImGui::Separator();
    ImGui::Text("%s: %s", UiText(state.language, "Status", "状态", "狀態"), g_mcp_running.load() ? UiText(state.language, "running", "运行中", "執行中") : UiText(state.language, "stopped", "已停止", "已停止"));
    bool allow_mutations = g_mcp_allow_mutations.load();
    if (ImGui::Checkbox(UiText(state.language, "Allow MCP mutating operations", "允许 MCP 修改操作", "允許 MCP 修改操作"), &allow_mutations))
        g_mcp_allow_mutations = allow_mutations;
    ImGui::TextDisabled("%s", UiText(state.language, "Read-only commands stay available. Writes, debugging control, window edits, and dumps require this permission.", "只读命令始终可用；写入、调试控制、窗口编辑和 Dump 需要此权限。", "唯讀命令始終可用；寫入、偵錯控制、視窗編輯與 Dump 需要此權限。"));
    ImGui::BulletText("process.list / process.attach");
    ImGui::BulletText("memory.regions / memory.read / memory.write / memory.scan.write / memory.alloc");
    ImGui::BulletText("watch.list / watch.add / watch.write / watch.freeze / watch.export");
    ImGui::BulletText("thread.list / thread.context / thread.set_context / debug.callstack / debug.seh");
    ImGui::BulletText("debug.attach / debug.pause / debug.run / debug.terminate / debug.detach / breakpoints");
    ImGui::BulletText("window.list / window.show / window.enable / window.set_alpha / window.set_style");
    ImGui::End();
}

void ShowScript(ToolState& state)
{
    const Text& t = Tr(state.language);
    const std::string title = WindowLabel(t.script, "ScriptPanel");
    ImGui::Begin(title.c_str(), &state.show_script);
    ImGui::InputTextMultiline(
        UiText(state.language, "Commands", "命令", "命令"),
        state.script_text,
        IM_ARRAYSIZE(state.script_text),
        ImVec2(-FLT_MIN, ImGui::GetTextLineHeight() * 12.0f));
    if (ImGui::Button(UiText(state.language, "Run Script", "运行脚本", "執行腳本")))
    {
        const std::string output = RunCommandScript(state.script_text);
        std::istringstream lines(output);
        std::string line;
        while (std::getline(lines, line))
        {
            if (!line.empty())
                AddLog(state, line.c_str());
        }
    }
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Clear Script", "清空脚本", "清空腳本")))
        state.script_text[0] = '\0';
    ImGui::TextDisabled("%s", UiText(state.language, "One MCP command per line. Empty lines and # comments are skipped.", "每行一个 MCP 命令，空行和 # 注释会跳过。", "每行一個 MCP 命令，空行與 # 註解會略過。"));
    ImGui::End();
}

void ShowPlugins(ToolState& state)
{
    const Text& t = Tr(state.language);
    const std::string title = WindowLabel(t.plugins, "PluginsPanel");
    ImGui::Begin(title.c_str(), &state.show_plugins);
    ImGui::TextUnformatted(UiText(state.language, "Native DLL Plugins", "原生 DLL 插件", "原生 DLL 外掛"));
    ImGui::InputText(UiText(state.language, "DLL Path", "DLL 路径", "DLL 路徑"), state.native_plugin_path, IM_ARRAYSIZE(state.native_plugin_path));
    if (ImGui::Button(UiText(state.language, "Load DLL Plugin", "加载 DLL 插件", "載入 DLL 外掛")))
        LoadNativePluginFromPath(state, state.native_plugin_path);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Unload Selected DLL", "卸载选中 DLL", "卸載選取 DLL")))
        UnloadSelectedNativePlugin(state);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Unload All DLLs", "卸载全部 DLL", "卸載全部 DLL")))
        UnloadAllNativePlugins();
    ImGui::TextDisabled("%s", UiText(state.language, "Native plugins run inside this UI process. Export LdtPluginInit and use LightDebugToolPlugin.h.", "原生插件运行在本 UI 进程内；需导出 LdtPluginInit 并使用 LightDebugToolPlugin.h。", "原生外掛執行於本 UI 行程內；需匯出 LdtPluginInit 並使用 LightDebugToolPlugin.h。"));
    if (ImGui::BeginTable("native_plugin_table", 5, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable))
    {
        ImGui::TableSetupColumn("#");
        ImGui::TableSetupColumn("Name");
        ImGui::TableSetupColumn("Author");
        ImGui::TableSetupColumn("Description");
        ImGui::TableSetupColumn("Path");
        ImGui::TableHeadersRow();
        std::lock_guard<std::mutex> lock(g_native_plugin_mutex);
        for (int i = 0; i < static_cast<int>(g_native_plugins.size()); ++i)
        {
            const NativePlugin& plugin = g_native_plugins[i];
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            char index_label[32];
            std::snprintf(index_label, sizeof(index_label), "%d", i);
            if (ImGui::Selectable(index_label, state.selected_native_plugin == i, ImGuiSelectableFlags_SpanAllColumns))
                state.selected_native_plugin = i;
            ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(plugin.name.c_str());
            ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(plugin.author.c_str());
            ImGui::TableSetColumnIndex(3); ImGui::TextUnformatted(plugin.description.c_str());
            ImGui::TableSetColumnIndex(4); ImGui::TextUnformatted(plugin.path.c_str());
        }
        ImGui::EndTable();
    }
    ImGui::Separator();
    ImGui::TextUnformatted("Script Plugins");
    if (ImGui::Button(t.refresh))
        RefreshPlugins(state);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Run Plugin", "运行插件", "執行外掛")))
        RunSelectedPlugin(state);
    ImGui::SameLine();
    if (ImGui::Button(UiText(state.language, "Edit Script", "编辑脚本", "編輯腳本")) && state.selected_plugin >= 0 && state.selected_plugin < static_cast<int>(g_plugins.size()))
        std::snprintf(state.script_text, sizeof(state.script_text), "%s", g_plugins[state.selected_plugin].script.c_str());
    ImGui::TextDisabled("%s", UiText(state.language, "Script plugins are .ldt files in ./plugins. They run through the same MCP command dispatcher and permission gate.", "脚本插件是 ./plugins 中的 .ldt 文件，会通过同一个 MCP 命令分发器和权限开关运行。", "腳本外掛是 ./plugins 中的 .ldt 檔案，會透過同一個 MCP 命令分派器與權限開關執行。"));
    if (ImGui::BeginTable("plugin_table", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable))
    {
        ImGui::TableSetupColumn("#");
        ImGui::TableSetupColumn("Name");
        ImGui::TableSetupColumn("Path");
        ImGui::TableHeadersRow();
        for (int i = 0; i < static_cast<int>(g_plugins.size()); ++i)
        {
            const ScriptPlugin& plugin = g_plugins[i];
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            char index_label[32];
            std::snprintf(index_label, sizeof(index_label), "%d", i);
            if (ImGui::Selectable(index_label, state.selected_plugin == i, ImGuiSelectableFlags_SpanAllColumns))
                state.selected_plugin = i;
            ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(plugin.name.c_str());
            ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(plugin.path.c_str());
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void ShowLog(ToolState& state)
{
    const Text& t = Tr(state.language);
    const std::string title = WindowLabel(t.log, "LogPanel");
    ImGui::Begin(title.c_str(), &state.show_log);
    ImGui::TextDisabled("%s", t.status_ready);
    ImGui::TextDisabled("%s", t.authorized_only);
    ImGui::Separator();
    for (const std::string& line : state.logs)
        ImGui::TextUnformatted(line.c_str());
    ImGui::End();
}

unsigned short ParseEndpointPort(const char* endpoint)
{
    std::string value = endpoint ? endpoint : "";
    const size_t colon = value.rfind(':');
    if (colon != std::string::npos)
        value = value.substr(colon + 1);
    const int port = std::atoi(value.c_str());
    if (port <= 0 || port > 65535)
        return 8765;
    return static_cast<unsigned short>(port);
}

void PushDebugLog(const std::string& message)
{
    std::lock_guard<std::mutex> lock(g_debug_log_mutex);
    g_debug_log_queue.push_back(message);
}

void LDT_PLUGIN_CALL PluginHostLog(const char* message_utf8)
{
    if (message_utf8 && message_utf8[0])
        PushDebugLog(std::string("plugin.log ") + message_utf8);
}

int LDT_PLUGIN_CALL PluginHostRunMcpCommand(const char* command_utf8, char* output_utf8, uint32_t output_capacity)
{
    if (!command_utf8 || !command_utf8[0])
        return 0;
    std::string output = HandleMcpCommand(command_utf8);
    if (output_utf8 && output_capacity > 0)
    {
        const size_t copy_count = std::min<size_t>(output.size(), static_cast<size_t>(output_capacity - 1));
        std::memcpy(output_utf8, output.data(), copy_count);
        output_utf8[copy_count] = '\0';
    }
    return output.find("\"error\"") == std::string::npos ? 1 : 0;
}

void DispatchPluginEvent(uint32_t type, DWORD pid, DWORD tid, uintptr_t address, uint64_t count, const std::string& message)
{
    std::vector<LdtPluginCallbacks> callbacks;
    {
        std::lock_guard<std::mutex> lock(g_native_plugin_mutex);
        callbacks.reserve(g_native_plugins.size());
        for (const NativePlugin& plugin : g_native_plugins)
        {
            if (plugin.callbacks.on_event)
                callbacks.push_back(plugin.callbacks);
        }
    }

    LdtPluginEvent event = {};
    event.size = sizeof(event);
    event.type = type;
    event.pid = pid;
    event.tid = tid;
    event.address = static_cast<uint64_t>(address);
    event.count = count;
    event.message_utf8 = message.c_str();

    for (const LdtPluginCallbacks& callback : callbacks)
    {
        callback.on_event(&event);
    }
}

void DispatchPluginEventAsync(uint32_t type, DWORD pid, DWORD tid, uintptr_t address, uint64_t count, const std::string& message)
{
    std::thread([type, pid, tid, address, count, message]() {
        DispatchPluginEvent(type, pid, tid, address, count, message);
    }).detach();
}

void DrainDebugEvents(ToolState& state)
{
    std::vector<std::string> pending;
    {
        std::lock_guard<std::mutex> lock(g_debug_log_mutex);
        pending.swap(g_debug_log_queue);
    }

    for (const std::string& line : pending)
    {
        AddLog(state, line.c_str());
        g_debug_event_history.push_back(line);
        if (g_debug_event_history.size() > 300)
            g_debug_event_history.erase(g_debug_event_history.begin());
    }

    if (g_debug_ip_dirty.exchange(false))
    {
        const uint64_t ip = g_debug_current_ip.load();
        if (ip != 0)
        {
            std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(ip));
            RefreshDisassembly(state);
        }
    }
}

const char* ExceptionCodeName(DWORD code)
{
    switch (code)
    {
    case EXCEPTION_ACCESS_VIOLATION: return "ACCESS_VIOLATION";
    case EXCEPTION_BREAKPOINT: return "BREAKPOINT";
    case EXCEPTION_DATATYPE_MISALIGNMENT: return "DATATYPE_MISALIGNMENT";
    case EXCEPTION_SINGLE_STEP: return "SINGLE_STEP";
    case EXCEPTION_ARRAY_BOUNDS_EXCEEDED: return "ARRAY_BOUNDS_EXCEEDED";
    case EXCEPTION_FLT_DENORMAL_OPERAND: return "FLT_DENORMAL_OPERAND";
    case EXCEPTION_FLT_DIVIDE_BY_ZERO: return "FLT_DIVIDE_BY_ZERO";
    case EXCEPTION_FLT_INEXACT_RESULT: return "FLT_INEXACT_RESULT";
    case EXCEPTION_FLT_INVALID_OPERATION: return "FLT_INVALID_OPERATION";
    case EXCEPTION_FLT_OVERFLOW: return "FLT_OVERFLOW";
    case EXCEPTION_FLT_STACK_CHECK: return "FLT_STACK_CHECK";
    case EXCEPTION_FLT_UNDERFLOW: return "FLT_UNDERFLOW";
    case EXCEPTION_INT_DIVIDE_BY_ZERO: return "INT_DIVIDE_BY_ZERO";
    case EXCEPTION_INT_OVERFLOW: return "INT_OVERFLOW";
    case EXCEPTION_PRIV_INSTRUCTION: return "PRIV_INSTRUCTION";
    case EXCEPTION_IN_PAGE_ERROR: return "IN_PAGE_ERROR";
    case EXCEPTION_ILLEGAL_INSTRUCTION: return "ILLEGAL_INSTRUCTION";
    case EXCEPTION_NONCONTINUABLE_EXCEPTION: return "NONCONTINUABLE_EXCEPTION";
    case EXCEPTION_STACK_OVERFLOW: return "STACK_OVERFLOW";
    case DBG_CONTROL_C: return "DBG_CONTROL_C";
    default: return "UNKNOWN_EXCEPTION";
    }
}

const char* DebugEventCodeName(DWORD code)
{
    switch (code)
    {
    case EXCEPTION_DEBUG_EVENT: return "EXCEPTION";
    case CREATE_THREAD_DEBUG_EVENT: return "CREATE_THREAD";
    case CREATE_PROCESS_DEBUG_EVENT: return "CREATE_PROCESS";
    case EXIT_THREAD_DEBUG_EVENT: return "EXIT_THREAD";
    case EXIT_PROCESS_DEBUG_EVENT: return "EXIT_PROCESS";
    case LOAD_DLL_DEBUG_EVENT: return "LOAD_DLL";
    case UNLOAD_DLL_DEBUG_EVENT: return "UNLOAD_DLL";
    case OUTPUT_DEBUG_STRING_EVENT: return "OUTPUT_DEBUG_STRING";
    case RIP_EVENT: return "RIP";
    default: return "UNKNOWN";
    }
}

std::string DebugEventToString(const DEBUG_EVENT& event)
{
    std::ostringstream out;
    out << "debug.event pid=" << event.dwProcessId
        << " tid=" << event.dwThreadId
        << " type=" << DebugEventCodeName(event.dwDebugEventCode);
    if (event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT)
    {
        const EXCEPTION_DEBUG_INFO& ex = event.u.Exception;
        out << " code=" << ExceptionCodeName(ex.ExceptionRecord.ExceptionCode)
            << " first=" << (ex.dwFirstChance ? "true" : "false")
            << " addr=" << FormatHex(reinterpret_cast<uintptr_t>(ex.ExceptionRecord.ExceptionAddress));
        if (ex.ExceptionRecord.ExceptionCode == EXCEPTION_GUARD_PAGE && ex.ExceptionRecord.NumberParameters > 1)
            out << " access=" << FormatHex(static_cast<uintptr_t>(ex.ExceptionRecord.ExceptionInformation[1]));
    }
    else if (event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT)
    {
        out << " exit_code=" << event.u.ExitProcess.dwExitCode;
    }
    return out.str();
}

bool StartDebugAttachPid(DWORD pid, std::string& message)
{
    if (pid == 0)
    {
        message = "Invalid PID.";
        return false;
    }
    if (g_debug_running.load())
    {
        message = "Debug session already running.";
        return false;
    }
    if (g_debug_thread.joinable())
        g_debug_thread.join();

    std::promise<std::pair<bool, std::string>> result;
    std::future<std::pair<bool, std::string>> future = result.get_future();
    g_debug_thread = std::thread(DebugAttachThread, pid, std::move(result));
    const std::pair<bool, std::string> started = future.get();
    message = started.second;
    if (!started.first && g_debug_thread.joinable())
        g_debug_thread.join();
    return started.first;
}

bool StartDebugLaunchCommand(const std::string& command, DWORD& pid, std::string& message)
{
    pid = 0;
    if (command.empty())
    {
        message = "Launch command is empty.";
        return false;
    }
    if (g_debug_running.load())
    {
        message = "Debug session already running.";
        return false;
    }
    if (g_debug_thread.joinable())
        g_debug_thread.join();

    std::wstring command_line = Utf8ToWide(command);
    if (command_line.empty())
    {
        message = "Invalid launch command.";
        return false;
    }

    std::promise<std::tuple<bool, DWORD, std::string>> result;
    std::future<std::tuple<bool, DWORD, std::string>> future = result.get_future();
    g_debug_thread = std::thread(DebugLaunchThread, command, std::move(result));
    const auto started = future.get();
    const bool ok = std::get<0>(started);
    pid = std::get<1>(started);
    message = std::get<2>(started);
    if (!ok && g_debug_thread.joinable())
        g_debug_thread.join();
    return ok;
}

bool InjectDllLoadLibraryPid(DWORD pid, const std::string& dll_path, DWORD& remote_exit_code, std::string& message)
{
    remote_exit_code = 0;
    if (pid == 0 || dll_path.empty())
    {
        message = "Invalid DLL injection target.";
        return false;
    }

    std::wstring wide_path = Utf8ToWide(dll_path);
    if (wide_path.empty())
    {
        message = "Invalid DLL path.";
        return false;
    }

    HANDLE process = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE,
        pid);
    if (!process)
    {
        message = "OpenProcess for DLL injection failed.";
        return false;
    }

#if defined(_M_X64)
    USHORT process_machine = 0;
    USHORT native_machine = 0;
    if (IsWow64Process2(process, &process_machine, &native_machine) && process_machine == IMAGE_FILE_MACHINE_I386)
    {
        CloseHandle(process);
        message = "Use the Win32 build to inject into a WOW64 target.";
        return false;
    }
#else
    BOOL wow64 = FALSE;
    if (IsWow64Process(process, &wow64) && !wow64)
    {
        CloseHandle(process);
        message = "Use the x64 build to inject into a 64-bit target.";
        return false;
    }
#endif

    const SIZE_T byte_count = (wide_path.size() + 1) * sizeof(wchar_t);
    void* remote_path = VirtualAllocEx(process, nullptr, byte_count, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_path)
    {
        CloseHandle(process);
        message = "VirtualAllocEx for DLL path failed.";
        return false;
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(process, remote_path, wide_path.c_str(), byte_count, &written) || written != byte_count)
    {
        VirtualFreeEx(process, remote_path, 0, MEM_RELEASE);
        CloseHandle(process);
        message = "WriteProcessMemory for DLL path failed.";
        return false;
    }

    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    FARPROC load_library = kernel32 ? GetProcAddress(kernel32, "LoadLibraryW") : nullptr;
    if (!load_library)
    {
        VirtualFreeEx(process, remote_path, 0, MEM_RELEASE);
        CloseHandle(process);
        message = "LoadLibraryW address unavailable.";
        return false;
    }

    HANDLE thread = CreateRemoteThread(
        process,
        nullptr,
        0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(load_library),
        remote_path,
        0,
        nullptr);
    if (!thread)
    {
        VirtualFreeEx(process, remote_path, 0, MEM_RELEASE);
        CloseHandle(process);
        message = "CreateRemoteThread for LoadLibraryW failed.";
        return false;
    }

    const DWORD wait = WaitForSingleObject(thread, 15000);
    if (wait == WAIT_OBJECT_0)
        GetExitCodeThread(thread, &remote_exit_code);
    CloseHandle(thread);
    VirtualFreeEx(process, remote_path, 0, MEM_RELEASE);
    CloseHandle(process);

    if (wait != WAIT_OBJECT_0)
    {
        message = "LoadLibraryW remote thread timed out.";
        return false;
    }
    if (remote_exit_code == 0)
    {
        message = "LoadLibraryW failed in the target process.";
        return false;
    }

    message = "DLL loaded with LoadLibraryW.";
    return true;
}

void InjectDllIntoAttachedProcess(ToolState& state)
{
    const DWORD pid = state.attached_pid != 0 ? state.attached_pid : g_debug_pid.load();
    DWORD exit_code = 0;
    std::string message;
    if (!InjectDllLoadLibraryPid(pid, state.inject_dll_path, exit_code, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    RefreshModules(state);
    AddLog(state, message.c_str());
}

void LaunchDebugProcess(ToolState& state)
{
    DWORD pid = 0;
    std::string message;
    if (!StartDebugLaunchCommand(state.launch_command, pid, message))
    {
        AddLog(state, message.c_str());
        return;
    }

    if (state.process_handle)
        CloseHandle(state.process_handle);
    state.process_handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pid);
    state.attached_pid = pid;
    state.selected_pid = static_cast<int>(pid);
    RefreshMemoryRegions(state);
    RefreshModules(state);
    RefreshThreads(state);
    OpenDefaultDebugViews(state);
    if (g_debug_current_ip.load() != 0)
        RefreshDisassembly(state);
    AddLog(state, message.c_str());
}

void StartDebugAttach(ToolState& state, DWORD pid)
{
    std::string message;
    if (!StartDebugAttachPid(pid, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    if (state.process_handle)
        CloseHandle(state.process_handle);
    state.process_handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pid);
    state.attached_pid = pid;
    state.selected_pid = static_cast<int>(pid);
    if (state.process_handle)
    {
        RefreshMemoryRegions(state);
        RefreshModules(state);
        RefreshThreads(state);
    }
    OpenDefaultDebugViews(state);
    AddLog(state, message.c_str());
}

bool PauseDebuggeePid(DWORD pid, std::string& message)
{
    if (!g_debug_running.load())
    {
        message = "No active debug session.";
        return false;
    }
    if (pid == 0)
        pid = g_debug_pid.load();
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD, FALSE, pid);
    if (!process)
    {
        message = "OpenProcess for DebugBreakProcess failed.";
        return false;
    }
    const BOOL ok = DebugBreakProcess(process);
    CloseHandle(process);
    message = ok ? "Debug break requested." : "DebugBreakProcess failed.";
    if (ok)
        PushDebugLog(message);
    return ok == TRUE;
}

void PauseDebuggee(ToolState& state)
{
    std::string message;
    if (!PauseDebuggeePid(state.attached_pid != 0 ? state.attached_pid : g_debug_pid.load(), message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, message.c_str());
}

bool StopDebugSessionPid(std::string& message)
{
    if (!g_debug_running.load() && !g_debug_thread.joinable())
    {
        message = "No active debug session.";
        return false;
    }

    const DWORD pid = g_debug_pid.load();
    g_debug_running = false;
    if (pid != 0 && g_debug_attached.exchange(false))
        DebugActiveProcessStop(pid);
    g_debug_paused = false;
    g_debug_user_step = false;
    g_debug_paused_tid = 0;
    if (g_debug_thread.joinable())
        g_debug_thread.join();

    g_debug_pid = 0;
    g_debug_user_step = false;
    g_debug_paused_tid = 0;
    g_debug_current_ip = 0;
    g_debug_ip_dirty = false;
    if (pid != 0)
    {
        ClearHardwareBreakpointsForPid(pid);
        ClearMemoryBreakpointsForPid(pid);
    }
    message = "Debug session detached.";
    PushDebugLog(message);
    DispatchPluginEventAsync(LDT_PLUGIN_EVENT_DETACH, pid, 0, 0, 0, message);
    return true;
}

bool TerminateDebuggeeSession(std::string& message)
{
    const DWORD pid = g_debug_pid.load();
    if (pid == 0 || (!g_debug_running.load() && !g_debug_thread.joinable()))
    {
        message = "No active debug session.";
        return false;
    }

    HANDLE process = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process)
    {
        message = "OpenProcess for TerminateProcess failed.";
        return false;
    }

    const BOOL ok = TerminateProcess(process, 1);
    if (!ok)
    {
        CloseHandle(process);
        message = "TerminateProcess failed.";
        return false;
    }

    g_debug_running = false;
    g_debug_paused = false;
    g_debug_user_step = false;
    g_debug_paused_tid = 0;
    WaitForSingleObject(process, 5000);
    CloseHandle(process);

    if (g_debug_thread.joinable())
        g_debug_thread.join();

    g_debug_running = false;
    g_debug_attached = false;
    g_debug_pid = 0;
    g_debug_current_ip = 0;
    g_debug_ip_dirty = false;
    ClearHardwareBreakpointsForPid(pid);
    ClearMemoryBreakpointsForPid(pid);

    message = "Debuggee terminated.";
    PushDebugLog(message);
    DispatchPluginEventAsync(LDT_PLUGIN_EVENT_DETACH, pid, 0, 0, 0, message);
    return true;
}

bool ContinueDebuggeeSession(std::string& message)
{
    if (!g_debug_running.load())
    {
        message = "No active debug session.";
        return false;
    }
    if (!g_debug_paused.load())
    {
        message = "Debuggee is not paused.";
        return false;
    }
    g_debug_paused = false;
    g_debug_user_step = false;
    g_debug_paused_tid = 0;
    g_debug_ip_dirty = false;
    message = "Debuggee continued.";
    PushDebugLog(message);
    return true;
}

bool StepIntoDebuggeeSession(std::string& message)
{
    if (!g_debug_running.load() || !g_debug_paused.load())
    {
        message = "Debuggee is not paused.";
        return false;
    }

    const DWORD pid = g_debug_pid.load();
    const DWORD tid = g_debug_paused_tid.load();
    if (pid == 0 || tid == 0)
    {
        message = "No paused debug thread.";
        return false;
    }

    if (!SetTrapFlagForThread(pid, tid))
    {
        message = "Setting trap flag failed.";
        return false;
    }

    g_debug_user_step = true;
    g_debug_paused = false;
    g_debug_paused_tid = 0;
    message = "Step into requested.";
    PushDebugLog(message);
    return true;
}

bool StepOverDebuggeeSession(std::string& message)
{
    if (!g_debug_running.load() || !g_debug_paused.load())
    {
        message = "Debuggee is not paused.";
        return false;
    }

    const DWORD pid = g_debug_pid.load();
    const DWORD tid = g_debug_paused_tid.load();
    uintptr_t ip = 0;
    if (pid == 0 || tid == 0 || !GetThreadInstructionPointer(pid, tid, ip))
    {
        message = "Cannot read current instruction pointer.";
        return false;
    }

    HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!process)
    {
        message = "OpenProcess for step over failed.";
        return false;
    }

    unsigned char instruction_bytes[16] = {};
    SIZE_T read = 0;
    const BOOL read_ok = ReadProcessMemory(process, reinterpret_cast<LPCVOID>(ip), instruction_bytes, sizeof(instruction_bytes), &read);
    bool is_x64 = sizeof(void*) == 8;
#if defined(_M_X64)
    USHORT process_machine = 0;
    USHORT native_machine = 0;
    if (IsWow64Process2(process, &process_machine, &native_machine))
        is_x64 = process_machine != IMAGE_FILE_MACHINE_I386;
#else
    is_x64 = false;
#endif
    CloseHandle(process);
    if (!read_ok || read == 0)
    {
        message = "ReadProcessMemory for step over failed.";
        return false;
    }

    DecodedInstruction decoded;
    if (!DecodeSingleInstructionWithCapstone(ip, instruction_bytes, read, is_x64, decoded))
        decoded = DecodeInstruction(ip, instruction_bytes, read, is_x64);
    if (!decoded.bytes.empty() && decoded.text.rfind("call ", 0) == 0)
    {
        const uintptr_t next_ip = ip + decoded.bytes.size();
        if (!SetSoftwareBreakpointPid(pid, next_ip, true, message))
            return false;
        g_debug_paused = false;
        g_debug_user_step = false;
        g_debug_paused_tid = 0;
        message = "Step over requested.";
        PushDebugLog(message);
        return true;
    }

    return StepIntoDebuggeeSession(message);
}

bool GetThreadStackPointer(DWORD pid, DWORD tid, uintptr_t& sp)
{
    sp = 0;
    HANDLE thread = OpenThread(THREAD_GET_CONTEXT, FALSE, tid);
    if (!thread)
        return false;

#if defined(_M_X64)
    bool target_wow64 = false;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process)
    {
        USHORT process_machine = 0;
        USHORT native_machine = 0;
        if (IsWow64Process2(process, &process_machine, &native_machine))
            target_wow64 = process_machine == IMAGE_FILE_MACHINE_I386;
        CloseHandle(process);
    }

    if (target_wow64)
    {
        WOW64_CONTEXT context = {};
        context.ContextFlags = WOW64_CONTEXT_CONTROL;
        if (!Wow64GetThreadContext(thread, &context))
        {
            CloseHandle(thread);
            return false;
        }
        sp = static_cast<uintptr_t>(context.Esp);
        CloseHandle(thread);
        return true;
    }

    CONTEXT context = {};
    context.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(thread, &context))
    {
        CloseHandle(thread);
        return false;
    }
    sp = static_cast<uintptr_t>(context.Rsp);
#else
    CONTEXT context = {};
    context.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(thread, &context))
    {
        CloseHandle(thread);
        return false;
    }
    sp = static_cast<uintptr_t>(context.Esp);
#endif
    CloseHandle(thread);
    return true;
}

bool RunUntilReturnDebuggeeSession(std::string& message)
{
    if (!g_debug_running.load() || !g_debug_paused.load())
    {
        message = "Debuggee is not paused.";
        return false;
    }

    const DWORD pid = g_debug_pid.load();
    const DWORD tid = g_debug_paused_tid.load();
    if (pid == 0 || tid == 0)
    {
        message = "No paused debug thread.";
        return false;
    }

    uintptr_t ip = 0;
    uintptr_t sp = 0;
    if (!GetThreadInstructionPointer(pid, tid, ip) || !GetThreadStackPointer(pid, tid, sp))
    {
        message = "Cannot read current thread context.";
        return false;
    }

    HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!process)
    {
        message = "OpenProcess for run until return failed.";
        return false;
    }

    bool target_wow64 = false;
#if defined(_M_X64)
    USHORT process_machine = 0;
    USHORT native_machine = 0;
    if (IsWow64Process2(process, &process_machine, &native_machine))
        target_wow64 = process_machine == IMAGE_FILE_MACHINE_I386;
#endif

    unsigned char opcode = 0;
    SIZE_T transferred = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(ip), &opcode, sizeof(opcode), &transferred) || transferred != sizeof(opcode))
    {
        CloseHandle(process);
        message = "ReadProcessMemory for current opcode failed.";
        return false;
    }

    if ((opcode >= 0xC2 && opcode <= 0xC3) || (opcode >= 0xCA && opcode <= 0xCB))
    {
        CloseHandle(process);
        return StepIntoDebuggeeSession(message);
    }

    uintptr_t return_address = 0;
    transferred = 0;
    if (target_wow64 || sizeof(void*) == 4)
    {
        uint32_t return32 = 0;
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(sp), &return32, sizeof(return32), &transferred) || transferred != sizeof(return32))
        {
            CloseHandle(process);
            message = "Cannot read return address from stack.";
            return false;
        }
        return_address = return32;
    }
    else if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(sp), &return_address, sizeof(return_address), &transferred) || transferred != sizeof(return_address))
    {
        CloseHandle(process);
        message = "Cannot read return address from stack.";
        return false;
    }
    CloseHandle(process);
    if (return_address == 0)
    {
        message = "Return address is zero.";
        return false;
    }

    if (!SetSoftwareBreakpointPid(pid, return_address, true, message))
        return false;

    g_debug_paused = false;
    g_debug_user_step = false;
    g_debug_paused_tid = 0;
    message = "Run until return requested.";
    PushDebugLog(message + " return=" + FormatHex(return_address));
    return true;
}

bool SetSoftwareBreakpointPid(DWORD pid, uintptr_t address, std::string& message)
{
    return SetSoftwareBreakpointPid(pid, address, false, message);
}

bool SetSoftwareBreakpointPid(DWORD pid, uintptr_t address, bool temporary, std::string& message)
{
    if (pid == 0 || address == 0)
    {
        message = "Invalid breakpoint target.";
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (const SoftwareBreakpoint& bp : g_software_breakpoints)
        {
            if (bp.pid == pid && bp.address == address && bp.enabled)
            {
                message = "Breakpoint already exists.";
                return false;
            }
        }
    }

    HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!process)
    {
        message = "OpenProcess for breakpoint failed.";
        return false;
    }

    unsigned char original = 0;
    SIZE_T transferred = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), &original, sizeof(original), &transferred) || transferred != sizeof(original))
    {
        CloseHandle(process);
        message = "ReadProcessMemory for breakpoint failed.";
        return false;
    }

    const unsigned char int3 = 0xCC;
    transferred = 0;
    if (!WriteProcessMemory(process, reinterpret_cast<LPVOID>(address), &int3, sizeof(int3), &transferred) || transferred != sizeof(int3))
    {
        CloseHandle(process);
        message = "WriteProcessMemory for breakpoint failed.";
        return false;
    }
    FlushInstructionCache(process, reinterpret_cast<LPCVOID>(address), sizeof(int3));
    CloseHandle(process);

    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        g_software_breakpoints.push_back(SoftwareBreakpoint{ pid, address, original, true, 0, false, 0, temporary, true, 0 });
    }

    message = temporary ? "Temporary software breakpoint set." : "Software breakpoint set.";
    PushDebugLog(message + " " + FormatHex(address));
    return true;
}

bool RemoveSoftwareBreakpointPid(DWORD pid, uintptr_t address, std::string& message)
{
    SoftwareBreakpoint removed;
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (auto it = g_software_breakpoints.begin(); it != g_software_breakpoints.end(); ++it)
        {
            if (it->pid == pid && it->address == address)
            {
                removed = *it;
                g_software_breakpoints.erase(it);
                found = true;
                break;
            }
        }
    }
    if (!found)
    {
        message = "Breakpoint not found.";
        return false;
    }

    HANDLE process = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!process)
    {
        message = "OpenProcess for breakpoint restore failed.";
        return false;
    }
    SIZE_T written = 0;
    const BOOL ok = WriteProcessMemory(process, reinterpret_cast<LPVOID>(address), &removed.original_byte, sizeof(removed.original_byte), &written);
    FlushInstructionCache(process, reinterpret_cast<LPCVOID>(address), sizeof(removed.original_byte));
    CloseHandle(process);
    if (!ok || written != sizeof(removed.original_byte))
    {
        message = "Restoring breakpoint byte failed.";
        return false;
    }

    message = "Software breakpoint removed.";
    PushDebugLog(message + " " + FormatHex(address));
    return true;
}

bool SetSoftwareBreakpointEnabledPid(DWORD pid, uintptr_t address, bool enabled, std::string& message)
{
    SoftwareBreakpoint target;
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (const SoftwareBreakpoint& bp : g_software_breakpoints)
        {
            if (bp.pid == pid && bp.address == address)
            {
                target = bp;
                found = true;
                break;
            }
        }
    }
    if (!found)
    {
        message = "Software breakpoint not found.";
        return false;
    }
    if (target.enabled == enabled)
    {
        message = enabled ? "Software breakpoint already enabled." : "Software breakpoint already disabled.";
        return true;
    }

    HANDLE process = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!process)
    {
        message = "OpenProcess for breakpoint toggle failed.";
        return false;
    }

    const unsigned char value = enabled ? 0xCC : target.original_byte;
    SIZE_T written = 0;
    const BOOL ok = WriteProcessMemory(process, reinterpret_cast<LPVOID>(address), &value, sizeof(value), &written);
    FlushInstructionCache(process, reinterpret_cast<LPCVOID>(address), sizeof(value));
    CloseHandle(process);
    if (!ok || written != sizeof(value))
    {
        message = "Writing breakpoint byte failed.";
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (SoftwareBreakpoint& bp : g_software_breakpoints)
        {
            if (bp.pid == pid && bp.address == address)
            {
                bp.enabled = enabled;
                bp.rearm_pending = false;
                bp.rearm_tid = 0;
                break;
            }
        }
    }

    message = enabled ? "Software breakpoint enabled." : "Software breakpoint disabled.";
    PushDebugLog(message + " " + FormatHex(address));
    return true;
}

bool SetSoftwareBreakpointBreakOnHitPid(DWORD pid, uintptr_t address, bool break_on_hit, std::string& message)
{
    std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
    for (SoftwareBreakpoint& bp : g_software_breakpoints)
    {
        if (bp.pid == pid && bp.address == address)
        {
            bp.break_on_hit = break_on_hit;
            message = break_on_hit ? "Software breakpoint will pause on hit." : "Software breakpoint is log-only.";
            PushDebugLog(message + " " + FormatHex(address));
            return true;
        }
    }
    message = "Software breakpoint not found.";
    return false;
}

bool SetSoftwareBreakpointHitConditionPid(DWORD pid, uintptr_t address, unsigned int hit_condition, std::string& message)
{
    std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
    for (SoftwareBreakpoint& bp : g_software_breakpoints)
    {
        if (bp.pid == pid && bp.address == address)
        {
            bp.hit_condition = hit_condition;
            message = hit_condition == 0 ? "Software breakpoint hit condition cleared." : "Software breakpoint hit condition set.";
            PushDebugLog(message + " " + FormatHex(address) + " count=" + std::to_string(hit_condition));
            return true;
        }
    }
    message = "Software breakpoint not found.";
    return false;
}

void SetBreakpointAtAddress(ToolState& state)
{
    uintptr_t address = 0;
    std::string message;
    if (!ParseHexAddress(state.address, address))
    {
        AddLog(state, "Invalid breakpoint address.");
        return;
    }
    if (!SetSoftwareBreakpointPid(state.attached_pid, address, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, message.c_str());
}

void RemoveBreakpointAtAddress(ToolState& state)
{
    uintptr_t address = 0;
    std::string message;
    if (!ParseHexAddress(state.address, address))
    {
        AddLog(state, "Invalid breakpoint address.");
        return;
    }
    if (!RemoveSoftwareBreakpointPid(state.attached_pid, address, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, message.c_str());
}

void ToggleSoftwareBreakpointAtAddress(ToolState& state, uintptr_t address)
{
    if (address == 0)
    {
        AddLog(state, "Invalid breakpoint address.");
        return;
    }

    const DWORD pid = state.attached_pid != 0 ? state.attached_pid : g_debug_pid.load();
    if (pid == 0)
    {
        AddLog(state, "Attach or start debugging before setting a breakpoint.");
        return;
    }

    std::string message;
    bool exists = false;
    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (const SoftwareBreakpoint& bp : g_software_breakpoints)
        {
            if (bp.pid == pid && bp.address == address)
            {
                exists = true;
                break;
            }
        }
    }

    if (exists)
        RemoveSoftwareBreakpointPid(pid, address, message);
    else
        SetSoftwareBreakpointPid(pid, address, message);
    if (!message.empty())
        AddLog(state, message.c_str());
}

std::vector<DWORD> EnumerateThreadIdsForPid(DWORD pid)
{
    std::vector<DWORD> tids;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return tids;

    THREADENTRY32 entry = {};
    entry.dwSize = sizeof(entry);
    if (Thread32First(snapshot, &entry))
    {
        do
        {
            if (entry.th32OwnerProcessID == pid)
                tids.push_back(entry.th32ThreadID);
        } while (Thread32Next(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return tids;
}

bool QueryThreadStartAddress(DWORD tid, uintptr_t& start_address)
{
    start_address = 0;
    HANDLE thread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
    if (!thread)
        thread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid);
    if (!thread)
        return false;

    using NtQueryInformationThreadFn = NTSTATUS (NTAPI*)(HANDLE, THREADINFOCLASS, PVOID, ULONG, PULONG);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto query_thread = ntdll ? reinterpret_cast<NtQueryInformationThreadFn>(GetProcAddress(ntdll, "NtQueryInformationThread")) : nullptr;
    if (!query_thread)
    {
        CloseHandle(thread);
        return false;
    }

    PVOID address = nullptr;
    constexpr THREADINFOCLASS ThreadQuerySetWin32StartAddressClass = static_cast<THREADINFOCLASS>(9);
    const NTSTATUS status = query_thread(thread, ThreadQuerySetWin32StartAddressClass, &address, sizeof(address), nullptr);
    CloseHandle(thread);
    if (status < 0 || !address)
        return false;
    start_address = reinterpret_cast<uintptr_t>(address);
    return true;
}

bool QueryThreadTebAddress(DWORD tid, uintptr_t& teb_address)
{
    teb_address = 0;
    HANDLE thread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
    if (!thread)
        thread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid);
    if (!thread)
        return false;

    using NtQueryInformationThreadFn = NTSTATUS (NTAPI*)(HANDLE, THREADINFOCLASS, PVOID, ULONG, PULONG);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto query_thread = ntdll ? reinterpret_cast<NtQueryInformationThreadFn>(GetProcAddress(ntdll, "NtQueryInformationThread")) : nullptr;
    if (!query_thread)
    {
        CloseHandle(thread);
        return false;
    }

    ThreadBasicInformationLocal basic = {};
    const NTSTATUS status = query_thread(thread, static_cast<THREADINFOCLASS>(0), &basic, sizeof(basic), nullptr);
    CloseHandle(thread);
    if (status < 0 || !basic.TebBaseAddress)
        return false;
    teb_address = reinterpret_cast<uintptr_t>(basic.TebBaseAddress);
    return true;
}

std::string ModuleNameForAddress(uintptr_t address, const std::vector<ModuleInfo>& modules)
{
    for (const ModuleInfo& module : modules)
    {
        const uintptr_t end = module.base + static_cast<uintptr_t>(module.size);
        if (address >= module.base && address < end)
            return module.name.empty() ? FormatHex(module.base) : module.name;
    }
    return "-";
}

const char* HardwareBreakpointKindName(HardwareBreakpointKind kind)
{
    switch (kind)
    {
    case HardwareBreakpointKind::Execute: return "execute";
    case HardwareBreakpointKind::Write: return "write";
    case HardwareBreakpointKind::Access: return "access";
    default: return "unknown";
    }
}

bool ParseHardwareBreakpointKind(const std::string& text, HardwareBreakpointKind& kind)
{
    std::string lower = text;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower == "execute" || lower == "exec" || lower == "x")
    {
        kind = HardwareBreakpointKind::Execute;
        return true;
    }
    if (lower == "write" || lower == "w")
    {
        kind = HardwareBreakpointKind::Write;
        return true;
    }
    if (lower == "access" || lower == "rw" || lower == "readwrite")
    {
        kind = HardwareBreakpointKind::Access;
        return true;
    }
    return false;
}

static bool IsValidHardwareBreakpointSize(int size)
{
    return size == 1 || size == 2 || size == 4 || size == 8;
}

static DWORD HardwareBreakpointTypeBits(HardwareBreakpointKind kind)
{
    switch (kind)
    {
    case HardwareBreakpointKind::Execute: return 0;
    case HardwareBreakpointKind::Write: return 1;
    case HardwareBreakpointKind::Access: return 3;
    default: return 0;
    }
}

static DWORD HardwareBreakpointSizeBits(int size)
{
    switch (size)
    {
    case 1: return 0;
    case 2: return 1;
    case 4: return 3;
    case 8: return 2;
    default: return 0;
    }
}

bool ApplyHardwareBreakpointsToThread(DWORD pid, DWORD tid)
{
    std::vector<HardwareBreakpoint> breakpoints;
    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (const HardwareBreakpoint& bp : g_hardware_breakpoints)
        {
            if (bp.pid == pid && bp.enabled)
                breakpoints.push_back(bp);
        }
    }

    HANDLE thread = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, tid);
    if (!thread)
        return false;

#if defined(_M_X64)
    bool target_wow64 = false;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process)
    {
        USHORT process_machine = 0;
        USHORT native_machine = 0;
        if (IsWow64Process2(process, &process_machine, &native_machine))
            target_wow64 = process_machine == IMAGE_FILE_MACHINE_I386;
        CloseHandle(process);
    }

    if (target_wow64)
    {
        WOW64_CONTEXT context = {};
        context.ContextFlags = WOW64_CONTEXT_DEBUG_REGISTERS;
        if (!Wow64GetThreadContext(thread, &context))
        {
            CloseHandle(thread);
            return false;
        }
        context.Dr0 = context.Dr1 = context.Dr2 = context.Dr3 = 0;
        context.Dr6 = 0;
        context.Dr7 = 0;
        for (const HardwareBreakpoint& bp : breakpoints)
        {
            const DWORD address = static_cast<DWORD>(bp.address);
            if (bp.slot == 0) context.Dr0 = address;
            else if (bp.slot == 1) context.Dr1 = address;
            else if (bp.slot == 2) context.Dr2 = address;
            else if (bp.slot == 3) context.Dr3 = address;
            context.Dr7 |= (1u << (bp.slot * 2));
            const DWORD control = HardwareBreakpointTypeBits(bp.kind) | (HardwareBreakpointSizeBits(bp.size) << 2);
            context.Dr7 |= (control << (16 + bp.slot * 4));
        }
        const BOOL ok = Wow64SetThreadContext(thread, &context);
        CloseHandle(thread);
        return ok == TRUE;
    }

    CONTEXT context = {};
    context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(thread, &context))
    {
        CloseHandle(thread);
        return false;
    }
    context.Dr0 = context.Dr1 = context.Dr2 = context.Dr3 = 0;
    context.Dr6 = 0;
    context.Dr7 = 0;
    for (const HardwareBreakpoint& bp : breakpoints)
    {
        const DWORD64 address = static_cast<DWORD64>(bp.address);
        if (bp.slot == 0) context.Dr0 = address;
        else if (bp.slot == 1) context.Dr1 = address;
        else if (bp.slot == 2) context.Dr2 = address;
        else if (bp.slot == 3) context.Dr3 = address;
        context.Dr7 |= (1ull << (bp.slot * 2));
        const DWORD64 control = HardwareBreakpointTypeBits(bp.kind) | (HardwareBreakpointSizeBits(bp.size) << 2);
        context.Dr7 |= (control << (16 + bp.slot * 4));
    }
    const BOOL ok = SetThreadContext(thread, &context);
#else
    CONTEXT context = {};
    context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(thread, &context))
    {
        CloseHandle(thread);
        return false;
    }
    context.Dr0 = context.Dr1 = context.Dr2 = context.Dr3 = 0;
    context.Dr6 = 0;
    context.Dr7 = 0;
    for (const HardwareBreakpoint& bp : breakpoints)
    {
        const DWORD address = static_cast<DWORD>(bp.address);
        if (bp.slot == 0) context.Dr0 = address;
        else if (bp.slot == 1) context.Dr1 = address;
        else if (bp.slot == 2) context.Dr2 = address;
        else if (bp.slot == 3) context.Dr3 = address;
        context.Dr7 |= (1u << (bp.slot * 2));
        const DWORD control = HardwareBreakpointTypeBits(bp.kind) | (HardwareBreakpointSizeBits(bp.size) << 2);
        context.Dr7 |= (control << (16 + bp.slot * 4));
    }
    const BOOL ok = SetThreadContext(thread, &context);
#endif
    CloseHandle(thread);
    return ok == TRUE;
}

bool SetHardwareBreakpointPid(DWORD pid, uintptr_t address, HardwareBreakpointKind kind, int size, std::string& message)
{
    if (pid == 0 || address == 0 || !IsValidHardwareBreakpointSize(size))
    {
        message = "Invalid hardware breakpoint target.";
        return false;
    }
    if (kind == HardwareBreakpointKind::Execute && size != 1)
    {
        message = "Execute hardware breakpoints must use size 1.";
        return false;
    }
#if !defined(_M_X64)
    if (size == 8)
    {
        message = "8-byte hardware breakpoints require the x64 build.";
        return false;
    }
#endif

    int slot = -1;
    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (const HardwareBreakpoint& bp : g_hardware_breakpoints)
        {
            if (bp.pid == pid && bp.address == address && bp.enabled)
            {
                message = "Hardware breakpoint already exists.";
                return false;
            }
        }
        for (int candidate = 0; candidate < 4; ++candidate)
        {
            bool used = false;
            for (const HardwareBreakpoint& bp : g_hardware_breakpoints)
            {
                if (bp.pid == pid && bp.slot == candidate && bp.enabled)
                {
                    used = true;
                    break;
                }
            }
            if (!used)
            {
                slot = candidate;
                break;
            }
        }
        if (slot < 0)
        {
            message = "No free hardware breakpoint slot.";
            return false;
        }
        g_hardware_breakpoints.push_back(HardwareBreakpoint{ pid, address, slot, kind, size, true, 0 });
    }

    bool all_applied = true;
    const std::vector<DWORD> tids = EnumerateThreadIdsForPid(pid);
    for (DWORD tid : tids)
    {
        if (!ApplyHardwareBreakpointsToThread(pid, tid))
            all_applied = false;
    }

    message = all_applied ? "Hardware breakpoint set." : "Hardware breakpoint set, but some threads could not be updated.";
    PushDebugLog(message + " DR" + std::to_string(slot) + " " + FormatHex(address));
    return true;
}

bool RemoveHardwareBreakpointPid(DWORD pid, uintptr_t address, std::string& message)
{
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (auto it = g_hardware_breakpoints.begin(); it != g_hardware_breakpoints.end(); ++it)
        {
            if (it->pid == pid && it->address == address)
            {
                g_hardware_breakpoints.erase(it);
                found = true;
                break;
            }
        }
    }
    if (!found)
    {
        message = "Hardware breakpoint not found.";
        return false;
    }

    bool all_applied = true;
    const std::vector<DWORD> tids = EnumerateThreadIdsForPid(pid);
    for (DWORD tid : tids)
    {
        if (!ApplyHardwareBreakpointsToThread(pid, tid))
            all_applied = false;
    }

    message = all_applied ? "Hardware breakpoint removed." : "Hardware breakpoint removed, but some threads could not be updated.";
    PushDebugLog(message + " " + FormatHex(address));
    return true;
}

bool SetHardwareBreakpointEnabledPid(DWORD pid, uintptr_t address, bool enabled, std::string& message)
{
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (HardwareBreakpoint& bp : g_hardware_breakpoints)
        {
            if (bp.pid == pid && bp.address == address)
            {
                bp.enabled = enabled;
                found = true;
                break;
            }
        }
    }
    if (!found)
    {
        message = "Hardware breakpoint not found.";
        return false;
    }

    bool all_applied = true;
    const std::vector<DWORD> tids = EnumerateThreadIdsForPid(pid);
    for (DWORD tid : tids)
    {
        if (!ApplyHardwareBreakpointsToThread(pid, tid))
            all_applied = false;
    }

    message = enabled
        ? (all_applied ? "Hardware breakpoint enabled." : "Hardware breakpoint enabled, but some threads could not be updated.")
        : (all_applied ? "Hardware breakpoint disabled." : "Hardware breakpoint disabled, but some threads could not be updated.");
    PushDebugLog(message + " " + FormatHex(address));
    return true;
}

void ClearHardwareBreakpointsForPid(DWORD pid)
{
    std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
    g_hardware_breakpoints.erase(
        std::remove_if(g_hardware_breakpoints.begin(), g_hardware_breakpoints.end(), [pid](const HardwareBreakpoint& bp) {
            return bp.pid == pid;
        }),
        g_hardware_breakpoints.end());
}

bool HandleHardwareBreakpointHit(DWORD pid, DWORD tid, uintptr_t address)
{
    HANDLE thread = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, tid);
    if (!thread)
        return false;

    bool matched = false;
#if defined(_M_X64)
    bool target_wow64 = false;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process)
    {
        USHORT process_machine = 0;
        USHORT native_machine = 0;
        if (IsWow64Process2(process, &process_machine, &native_machine))
            target_wow64 = process_machine == IMAGE_FILE_MACHINE_I386;
        CloseHandle(process);
    }

    if (target_wow64)
    {
        WOW64_CONTEXT context = {};
        context.ContextFlags = WOW64_CONTEXT_DEBUG_REGISTERS;
        if (Wow64GetThreadContext(thread, &context))
        {
            const DWORD dr6 = context.Dr6;
            context.Dr6 = 0;
            Wow64SetThreadContext(thread, &context);
            std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
            for (HardwareBreakpoint& bp : g_hardware_breakpoints)
            {
                if (bp.pid == pid && bp.enabled && ((dr6 & (1u << bp.slot)) || bp.address == address))
                {
                    ++bp.hit_count;
                    matched = true;
                    PushDebugLog("Hardware breakpoint hit DR" + std::to_string(bp.slot) + " at " + FormatHex(bp.address));
                }
            }
        }
        CloseHandle(thread);
        return matched;
    }

    CONTEXT context = {};
    context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(thread, &context))
    {
        const DWORD64 dr6 = context.Dr6;
        context.Dr6 = 0;
        SetThreadContext(thread, &context);
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (HardwareBreakpoint& bp : g_hardware_breakpoints)
        {
            if (bp.pid == pid && bp.enabled && ((dr6 & (1ull << bp.slot)) || bp.address == address))
            {
                ++bp.hit_count;
                matched = true;
                PushDebugLog("Hardware breakpoint hit DR" + std::to_string(bp.slot) + " at " + FormatHex(bp.address));
            }
        }
    }
#else
    CONTEXT context = {};
    context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(thread, &context))
    {
        const DWORD dr6 = context.Dr6;
        context.Dr6 = 0;
        SetThreadContext(thread, &context);
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (HardwareBreakpoint& bp : g_hardware_breakpoints)
        {
            if (bp.pid == pid && bp.enabled && ((dr6 & (1u << bp.slot)) || bp.address == address))
            {
                ++bp.hit_count;
                matched = true;
                PushDebugLog("Hardware breakpoint hit DR" + std::to_string(bp.slot) + " at " + FormatHex(bp.address));
            }
        }
    }
#endif
    CloseHandle(thread);
    return matched;
}

void SetHardwareBreakpointAtAddress(ToolState& state)
{
    uintptr_t address = 0;
    std::string message;
    if (!ParseHexAddress(state.address, address))
    {
        AddLog(state, "Invalid hardware breakpoint address.");
        return;
    }
    const DWORD pid = state.attached_pid != 0 ? state.attached_pid : g_debug_pid.load();
    if (!SetHardwareBreakpointPid(pid, address, HardwareBreakpointKind::Execute, 1, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, message.c_str());
}

void RemoveHardwareBreakpointAtAddress(ToolState& state)
{
    uintptr_t address = 0;
    std::string message;
    if (!ParseHexAddress(state.address, address))
    {
        AddLog(state, "Invalid hardware breakpoint address.");
        return;
    }
    const DWORD pid = state.attached_pid != 0 ? state.attached_pid : g_debug_pid.load();
    if (!RemoveHardwareBreakpointPid(pid, address, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, message.c_str());
}

static bool SetGuardOnMemoryBreakpointPage(DWORD pid, const MemoryBreakpoint& bp)
{
    HANDLE process = OpenProcess(PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!process)
        return false;
    DWORD old_protect = 0;
    const BOOL ok = VirtualProtectEx(
        process,
        reinterpret_cast<LPVOID>(bp.page_base),
        bp.page_size,
        bp.original_protect | PAGE_GUARD,
        &old_protect);
    CloseHandle(process);
    return ok == TRUE;
}

bool SetMemoryBreakpointPid(DWORD pid, uintptr_t address, size_t size, HardwareBreakpointKind kind, std::string& message)
{
    if (pid == 0 || address == 0 || size == 0)
    {
        message = "Invalid memory breakpoint target.";
        return false;
    }
    if (kind == HardwareBreakpointKind::Execute)
    {
        message = "Guard memory breakpoints support write/access in this MVP.";
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (const MemoryBreakpoint& bp : g_memory_breakpoints)
        {
            if (bp.pid == pid && bp.address == address && bp.enabled)
            {
                message = "Memory breakpoint already exists.";
                return false;
            }
        }
    }

    HANDLE process = OpenProcess(PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!process)
    {
        message = "OpenProcess for memory breakpoint failed.";
        return false;
    }

    MEMORY_BASIC_INFORMATION mbi = {};
    if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) != sizeof(mbi) || mbi.State != MEM_COMMIT)
    {
        CloseHandle(process);
        message = "VirtualQueryEx for memory breakpoint failed.";
        return false;
    }

    const DWORD base_protect = mbi.Protect & 0xff;
    if (base_protect == PAGE_NOACCESS || (mbi.Protect & PAGE_GUARD))
    {
        CloseHandle(process);
        message = "Region is not suitable for a guard memory breakpoint.";
        return false;
    }

    MemoryBreakpoint bp;
    bp.pid = pid;
    bp.address = address;
    bp.size = size;
    bp.page_base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
    bp.page_size = mbi.RegionSize;
    bp.original_protect = base_protect;
    bp.kind = kind;
    bp.enabled = true;

    DWORD old_protect = 0;
    const BOOL ok = VirtualProtectEx(
        process,
        reinterpret_cast<LPVOID>(bp.page_base),
        bp.page_size,
        bp.original_protect | PAGE_GUARD,
        &old_protect);
    CloseHandle(process);
    if (!ok)
    {
        message = "VirtualProtectEx PAGE_GUARD failed.";
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        g_memory_breakpoints.push_back(bp);
    }
    message = "Memory breakpoint set.";
    PushDebugLog(message + " " + FormatHex(address));
    return true;
}

bool RemoveMemoryBreakpointPid(DWORD pid, uintptr_t address, std::string& message)
{
    MemoryBreakpoint removed;
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (auto it = g_memory_breakpoints.begin(); it != g_memory_breakpoints.end(); ++it)
        {
            if (it->pid == pid && it->address == address)
            {
                removed = *it;
                g_memory_breakpoints.erase(it);
                found = true;
                break;
            }
        }
    }
    if (!found)
    {
        message = "Memory breakpoint not found.";
        return false;
    }

    HANDLE process = OpenProcess(PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (process)
    {
        DWORD old_protect = 0;
        VirtualProtectEx(process, reinterpret_cast<LPVOID>(removed.page_base), removed.page_size, removed.original_protect, &old_protect);
        CloseHandle(process);
    }
    message = "Memory breakpoint removed.";
    PushDebugLog(message + " " + FormatHex(address));
    return true;
}

bool SetMemoryBreakpointEnabledPid(DWORD pid, uintptr_t address, bool enabled, std::string& message)
{
    MemoryBreakpoint target;
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (const MemoryBreakpoint& bp : g_memory_breakpoints)
        {
            if (bp.pid == pid && bp.address == address)
            {
                target = bp;
                found = true;
                break;
            }
        }
    }
    if (!found)
    {
        message = "Memory breakpoint not found.";
        return false;
    }
    if (target.enabled == enabled)
    {
        message = enabled ? "Memory breakpoint already enabled." : "Memory breakpoint already disabled.";
        return true;
    }

    HANDLE process = OpenProcess(PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!process)
    {
        message = "OpenProcess for memory breakpoint toggle failed.";
        return false;
    }
    DWORD old_protect = 0;
    const DWORD protect = enabled ? (target.original_protect | PAGE_GUARD) : target.original_protect;
    const BOOL ok = VirtualProtectEx(process, reinterpret_cast<LPVOID>(target.page_base), target.page_size, protect, &old_protect);
    CloseHandle(process);
    if (!ok)
    {
        message = "VirtualProtectEx for memory breakpoint toggle failed.";
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (MemoryBreakpoint& bp : g_memory_breakpoints)
        {
            if (bp.pid == pid && bp.address == address)
            {
                bp.enabled = enabled;
                bp.rearm_pending = false;
                bp.rearm_tid = 0;
                break;
            }
        }
    }

    message = enabled ? "Memory breakpoint enabled." : "Memory breakpoint disabled.";
    PushDebugLog(message + " " + FormatHex(address));
    return true;
}

void ClearMemoryBreakpointsForPid(DWORD pid)
{
    std::vector<MemoryBreakpoint> removed;
    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (const MemoryBreakpoint& bp : g_memory_breakpoints)
        {
            if (bp.pid == pid)
                removed.push_back(bp);
        }
        g_memory_breakpoints.erase(
            std::remove_if(g_memory_breakpoints.begin(), g_memory_breakpoints.end(), [pid](const MemoryBreakpoint& bp) {
                return bp.pid == pid;
            }),
            g_memory_breakpoints.end());
    }

    HANDLE process = OpenProcess(PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!process)
        return;
    for (const MemoryBreakpoint& bp : removed)
    {
        DWORD old_protect = 0;
        VirtualProtectEx(process, reinterpret_cast<LPVOID>(bp.page_base), bp.page_size, bp.original_protect, &old_protect);
    }
    CloseHandle(process);
}

bool HandleMemoryBreakpointHit(DWORD pid, DWORD tid, uintptr_t address, ULONG_PTR access_type)
{
    bool matched = false;
    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (MemoryBreakpoint& bp : g_memory_breakpoints)
        {
            const uintptr_t end = bp.address + bp.size;
            const bool type_matches = bp.kind == HardwareBreakpointKind::Access || (bp.kind == HardwareBreakpointKind::Write && access_type == 1);
            if (bp.pid == pid && bp.enabled && type_matches && address >= bp.address && address < end)
            {
                ++bp.hit_count;
                bp.rearm_pending = true;
                bp.rearm_tid = tid;
                matched = true;
                PushDebugLog("Memory breakpoint hit at " + FormatHex(address));
            }
        }
    }
    if (matched)
        SetTrapFlagForThread(pid, tid);
    return matched;
}

bool HandleMemoryBreakpointSingleStep(DWORD pid, DWORD tid)
{
    std::vector<MemoryBreakpoint> rearm;
    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (MemoryBreakpoint& bp : g_memory_breakpoints)
        {
            if (bp.pid == pid && bp.rearm_pending && bp.rearm_tid == tid)
            {
                bp.rearm_pending = false;
                bp.rearm_tid = 0;
                rearm.push_back(bp);
            }
        }
    }

    if (rearm.empty())
        return false;

    bool all_ok = true;
    for (const MemoryBreakpoint& bp : rearm)
    {
        if (!SetGuardOnMemoryBreakpointPage(pid, bp))
            all_ok = false;
    }
    ClearTrapFlagForThread(pid, tid);
    PushDebugLog(all_ok ? "Memory breakpoint guard re-armed." : "Memory breakpoint guard re-arm partially failed.");
    return true;
}

void SetMemoryBreakpointAtAddress(ToolState& state)
{
    uintptr_t address = 0;
    std::string message;
    if (!ParseHexAddress(state.address, address))
    {
        AddLog(state, "Invalid memory breakpoint address.");
        return;
    }
    const DWORD pid = state.attached_pid != 0 ? state.attached_pid : g_debug_pid.load();
    if (!SetMemoryBreakpointPid(pid, address, 1, HardwareBreakpointKind::Access, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, message.c_str());
}

void RemoveMemoryBreakpointAtAddress(ToolState& state)
{
    uintptr_t address = 0;
    std::string message;
    if (!ParseHexAddress(state.address, address))
    {
        AddLog(state, "Invalid memory breakpoint address.");
        return;
    }
    const DWORD pid = state.attached_pid != 0 ? state.attached_pid : g_debug_pid.load();
    if (!RemoveMemoryBreakpointPid(pid, address, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, message.c_str());
}

void ToggleBreakpointAtAddress(ToolState& state, const char* kind, bool enabled)
{
    uintptr_t address = 0;
    std::string message;
    if (!ParseHexAddress(state.address, address))
    {
        AddLog(state, "Invalid breakpoint address.");
        return;
    }

    const DWORD pid = state.attached_pid != 0 ? state.attached_pid : g_debug_pid.load();
    bool ok = false;
    if (std::strcmp(kind, "software") == 0)
        ok = SetSoftwareBreakpointEnabledPid(pid, address, enabled, message);
    else if (std::strcmp(kind, "hardware") == 0)
        ok = SetHardwareBreakpointEnabledPid(pid, address, enabled, message);
    else if (std::strcmp(kind, "memory") == 0)
        ok = SetMemoryBreakpointEnabledPid(pid, address, enabled, message);
    else
        message = "Unknown breakpoint kind.";

    (void)ok;
    AddLog(state, message.c_str());
}

void ToggleSoftwareBreakpointBreakOnHit(ToolState& state, bool break_on_hit)
{
    uintptr_t address = 0;
    std::string message;
    if (!ParseHexAddress(state.address, address))
    {
        AddLog(state, "Invalid breakpoint address.");
        return;
    }
    const DWORD pid = state.attached_pid != 0 ? state.attached_pid : g_debug_pid.load();
    if (!SetSoftwareBreakpointBreakOnHitPid(pid, address, break_on_hit, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, message.c_str());
}

void SetSoftwareBreakpointHitCondition(ToolState& state)
{
    uintptr_t address = 0;
    std::string message;
    if (!ParseHexAddress(state.address, address))
    {
        AddLog(state, "Invalid breakpoint address.");
        return;
    }
    const DWORD pid = state.attached_pid != 0 ? state.attached_pid : g_debug_pid.load();
    const unsigned int hit_condition = static_cast<unsigned int>(std::max(0, state.breakpoint_hit_condition));
    if (!SetSoftwareBreakpointHitConditionPid(pid, address, hit_condition, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, message.c_str());
}

bool PrepareSingleStepForBreakpoint(DWORD pid, DWORD tid, uintptr_t address)
{
    HANDLE thread = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, tid);
    if (!thread)
        return false;

#if defined(_M_X64)
    bool target_wow64 = false;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process)
    {
        USHORT process_machine = 0;
        USHORT native_machine = 0;
        if (IsWow64Process2(process, &process_machine, &native_machine))
            target_wow64 = process_machine == IMAGE_FILE_MACHINE_I386;
        CloseHandle(process);
    }

    if (target_wow64)
    {
        WOW64_CONTEXT context = {};
        context.ContextFlags = WOW64_CONTEXT_CONTROL;
        if (!Wow64GetThreadContext(thread, &context))
        {
            CloseHandle(thread);
            return false;
        }
        context.Eip = static_cast<DWORD>(address);
        context.EFlags |= 0x100;
        const BOOL ok = Wow64SetThreadContext(thread, &context);
        CloseHandle(thread);
        return ok == TRUE;
    }

    CONTEXT context = {};
    context.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(thread, &context))
    {
        CloseHandle(thread);
        return false;
    }
    context.Rip = static_cast<DWORD64>(address);
    context.EFlags |= 0x100;
    const BOOL ok = SetThreadContext(thread, &context);
#else
    CONTEXT context = {};
    context.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(thread, &context))
    {
        CloseHandle(thread);
        return false;
    }
    context.Eip = static_cast<DWORD>(address);
    context.EFlags |= 0x100;
    const BOOL ok = SetThreadContext(thread, &context);
#endif
    CloseHandle(thread);
    return ok == TRUE;
}

bool SetTrapFlagForThread(DWORD pid, DWORD tid)
{
    HANDLE thread = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, tid);
    if (!thread)
        return false;

#if defined(_M_X64)
    bool target_wow64 = false;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process)
    {
        USHORT process_machine = 0;
        USHORT native_machine = 0;
        if (IsWow64Process2(process, &process_machine, &native_machine))
            target_wow64 = process_machine == IMAGE_FILE_MACHINE_I386;
        CloseHandle(process);
    }

    if (target_wow64)
    {
        bool ok_any = false;
        WOW64_CONTEXT context = {};
        context.ContextFlags = WOW64_CONTEXT_CONTROL;
        if (Wow64GetThreadContext(thread, &context))
        {
            context.EFlags |= 0x100;
            ok_any = Wow64SetThreadContext(thread, &context) == TRUE;
        }

        CONTEXT native_context = {};
        native_context.ContextFlags = CONTEXT_CONTROL;
        if (GetThreadContext(thread, &native_context))
        {
            native_context.EFlags |= 0x100;
            ok_any = (SetThreadContext(thread, &native_context) == TRUE) || ok_any;
        }

        CloseHandle(thread);
        return ok_any;
    }

    CONTEXT context = {};
    context.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(thread, &context))
    {
        CloseHandle(thread);
        return false;
    }
    context.EFlags |= 0x100;
    const BOOL ok = SetThreadContext(thread, &context);
#else
    CONTEXT context = {};
    context.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(thread, &context))
    {
        CloseHandle(thread);
        return false;
    }
    context.EFlags |= 0x100;
    const BOOL ok = SetThreadContext(thread, &context);
#endif
    CloseHandle(thread);
    return ok == TRUE;
}

bool GetThreadInstructionPointer(DWORD pid, DWORD tid, uintptr_t& ip)
{
    ip = 0;
    HANDLE thread = OpenThread(THREAD_GET_CONTEXT, FALSE, tid);
    if (!thread)
        return false;

#if defined(_M_X64)
    bool target_wow64 = false;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process)
    {
        USHORT process_machine = 0;
        USHORT native_machine = 0;
        if (IsWow64Process2(process, &process_machine, &native_machine))
            target_wow64 = process_machine == IMAGE_FILE_MACHINE_I386;
        CloseHandle(process);
    }

    if (target_wow64)
    {
        WOW64_CONTEXT context = {};
        context.ContextFlags = WOW64_CONTEXT_CONTROL;
        if (!Wow64GetThreadContext(thread, &context))
        {
            CloseHandle(thread);
            return false;
        }
        ip = static_cast<uintptr_t>(context.Eip);
        CloseHandle(thread);
        return true;
    }

    CONTEXT context = {};
    context.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(thread, &context))
    {
        CloseHandle(thread);
        return false;
    }
    ip = static_cast<uintptr_t>(context.Rip);
#else
    CONTEXT context = {};
    context.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(thread, &context))
    {
        CloseHandle(thread);
        return false;
    }
    ip = static_cast<uintptr_t>(context.Eip);
#endif
    CloseHandle(thread);
    return true;
}

bool HandleSoftwareBreakpointHit(DWORD pid, DWORD tid, uintptr_t address, bool* handled)
{
    if (handled)
        *handled = false;
    unsigned char original_byte = 0;
    bool found = false;
    bool temporary = false;
    bool break_on_hit = true;
    unsigned int hit_count = 0;
    unsigned int hit_condition = 0;
    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (auto it = g_software_breakpoints.begin(); it != g_software_breakpoints.end(); ++it)
        {
            SoftwareBreakpoint& bp = *it;
            if (bp.pid == pid && bp.address == address && bp.enabled)
            {
                ++bp.hit_count;
                hit_count = bp.hit_count;
                hit_condition = bp.hit_condition;
                original_byte = bp.original_byte;
                temporary = bp.temporary;
                break_on_hit = bp.break_on_hit;
                if (bp.temporary)
                    g_software_breakpoints.erase(it);
                else
                {
                    bp.rearm_pending = true;
                    bp.rearm_tid = tid;
                }
                found = true;
                break;
            }
        }
    }
    if (!found)
        return false;
    if (handled)
        *handled = true;

    HANDLE process = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (process)
    {
        SIZE_T written = 0;
        WriteProcessMemory(process, reinterpret_cast<LPVOID>(address), &original_byte, sizeof(original_byte), &written);
        FlushInstructionCache(process, reinterpret_cast<LPCVOID>(address), sizeof(original_byte));
        CloseHandle(process);
    }
    if (!temporary)
        PrepareSingleStepForBreakpoint(pid, tid, address);
    if (hit_condition != 0 && hit_count < hit_condition)
        break_on_hit = false;
    PushDebugLog(std::string(temporary ? "Temporary breakpoint hit at " : (break_on_hit ? "Software breakpoint hit at " : "Log breakpoint hit at ")) + FormatHex(address));
    DispatchPluginEventAsync(LDT_PLUGIN_EVENT_BREAKPOINT_HIT, pid, tid, address, 0, temporary ? "Temporary software breakpoint hit." : (break_on_hit ? "Software breakpoint hit." : "Log-only software breakpoint hit."));
    return break_on_hit || temporary;
}

bool HandleSoftwareBreakpointSingleStep(DWORD pid, DWORD tid)
{
    std::vector<uintptr_t> rearm_addresses;
    {
        std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
        for (SoftwareBreakpoint& bp : g_software_breakpoints)
        {
            if (bp.pid == pid && bp.rearm_pending && bp.rearm_tid == tid)
            {
                bp.rearm_pending = false;
                bp.rearm_tid = 0;
                rearm_addresses.push_back(bp.address);
            }
        }
    }

    if (rearm_addresses.empty())
        return false;

    HANDLE process = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!process)
        return false;

    const unsigned char int3 = 0xCC;
    for (uintptr_t address : rearm_addresses)
    {
        SIZE_T written = 0;
        WriteProcessMemory(process, reinterpret_cast<LPVOID>(address), &int3, sizeof(int3), &written);
        FlushInstructionCache(process, reinterpret_cast<LPCVOID>(address), sizeof(int3));
        PushDebugLog("Software breakpoint re-armed at " + FormatHex(address));
    }
    CloseHandle(process);
    ClearTrapFlagForThread(pid, tid);
    return true;
}

bool ClearTrapFlagForThread(DWORD pid, DWORD tid)
{
    HANDLE thread = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, tid);
    if (!thread)
        return false;

#if defined(_M_X64)
    bool target_wow64 = false;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process)
    {
        USHORT process_machine = 0;
        USHORT native_machine = 0;
        if (IsWow64Process2(process, &process_machine, &native_machine))
            target_wow64 = process_machine == IMAGE_FILE_MACHINE_I386;
        CloseHandle(process);
    }

    if (target_wow64)
    {
        bool ok_any = false;
        WOW64_CONTEXT context = {};
        context.ContextFlags = WOW64_CONTEXT_CONTROL;
        if (Wow64GetThreadContext(thread, &context))
        {
            context.EFlags &= ~0x100u;
            ok_any = Wow64SetThreadContext(thread, &context) == TRUE;
        }

        CONTEXT native_context = {};
        native_context.ContextFlags = CONTEXT_CONTROL;
        if (GetThreadContext(thread, &native_context))
        {
            native_context.EFlags &= ~0x100u;
            ok_any = (SetThreadContext(thread, &native_context) == TRUE) || ok_any;
        }

        CloseHandle(thread);
        return ok_any;
    }

    CONTEXT context = {};
    context.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(thread, &context))
    {
        CloseHandle(thread);
        return false;
    }
    context.EFlags &= ~0x100u;
    const BOOL ok = SetThreadContext(thread, &context);
#else
    CONTEXT context = {};
    context.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(thread, &context))
    {
        CloseHandle(thread);
        return false;
    }
    context.EFlags &= ~0x100u;
    const BOOL ok = SetThreadContext(thread, &context);
#endif
    CloseHandle(thread);
    return ok == TRUE;
}

void ContinueDebuggee(ToolState& state)
{
    std::string message;
    if (!ContinueDebuggeeSession(message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, message.c_str());
}

void StepIntoDebuggee(ToolState& state)
{
    std::string message;
    if (!StepIntoDebuggeeSession(message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, message.c_str());
}

void StepOverDebuggee(ToolState& state)
{
    std::string message;
    if (!StepOverDebuggeeSession(message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, message.c_str());
}

void RunUntilReturnDebuggee(ToolState& state)
{
    std::string message;
    if (!RunUntilReturnDebuggeeSession(message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, message.c_str());
}

void StopDebugSession(ToolState& state)
{
    std::string message;
    if (!StopDebugSessionPid(message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, message.c_str());
}

void TerminateDebuggee(ToolState& state)
{
    std::string message;
    if (!TerminateDebuggeeSession(message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, message.c_str());
}

void DebugAttachThread(DWORD pid, std::promise<std::pair<bool, std::string>> result)
{
    if (!DebugActiveProcess(pid))
    {
        result.set_value({ false, "DebugActiveProcess failed." });
        return;
    }

    DebugSetProcessKillOnExit(FALSE);
    g_debug_pid = pid;
    g_debug_attached = true;
    g_debug_paused = false;
    g_debug_running = true;
    const std::string message = "Debug session attached.";
    PushDebugLog(message);
    DispatchPluginEventAsync(LDT_PLUGIN_EVENT_ATTACH, pid, 0, 0, 0, message);
    result.set_value({ true, message });
    DebugEventLoop(pid);
}

void DebugLaunchThread(std::string command, std::promise<std::tuple<bool, DWORD, std::string>> result)
{
    std::wstring command_line = Utf8ToWide(command);
    if (command_line.empty())
    {
        result.set_value({ false, 0, "Invalid launch command." });
        return;
    }

    STARTUPINFOW startup = {};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process_info = {};
    const BOOL ok = CreateProcessW(
        nullptr,
        command_line.data(),
        nullptr,
        nullptr,
        FALSE,
        DEBUG_ONLY_THIS_PROCESS | CREATE_NEW_CONSOLE,
        nullptr,
        nullptr,
        &startup,
        &process_info);
    if (!ok)
    {
        result.set_value({ false, 0, "CreateProcess debug launch failed." });
        return;
    }

    DebugSetProcessKillOnExit(FALSE);
    const DWORD pid = process_info.dwProcessId;
    if (process_info.hThread)
        CloseHandle(process_info.hThread);
    if (process_info.hProcess)
        CloseHandle(process_info.hProcess);

    g_debug_pid = pid;
    g_debug_attached = true;
    g_debug_paused = false;
    g_debug_running = true;
    const std::string message = "Debug process launched.";
    PushDebugLog(message);
    DispatchPluginEventAsync(LDT_PLUGIN_EVENT_ATTACH, pid, 0, 0, 0, message);
    result.set_value({ true, pid, message });
    DebugEventLoop(pid);
}

void DebugEventLoop(DWORD pid)
{
    PushDebugLog("Debug event loop started.");
    while (g_debug_running.load())
    {
        DEBUG_EVENT event = {};
        if (!WaitForDebugEvent(&event, 100))
            continue;

        PushDebugLog(DebugEventToString(event));

        if (event.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT)
            ApplyHardwareBreakpointsToThread(event.dwProcessId, event.dwThreadId);
        else if (event.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT)
            ApplyHardwareBreakpointsToThread(event.dwProcessId, event.dwThreadId);

        DWORD continue_status = DBG_CONTINUE;
        if (event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT)
        {
            const DWORD code = event.u.Exception.ExceptionRecord.ExceptionCode;
            if (code != EXCEPTION_BREAKPOINT && code != EXCEPTION_SINGLE_STEP && code != EXCEPTION_GUARD_PAGE)
                continue_status = DBG_EXCEPTION_NOT_HANDLED;
        }

        if (event.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && event.u.CreateProcessInfo.hFile)
            CloseHandle(event.u.CreateProcessInfo.hFile);
        if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && event.u.LoadDll.hFile)
            CloseHandle(event.u.LoadDll.hFile);

        if (event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT)
        {
            const DWORD code = event.u.Exception.ExceptionRecord.ExceptionCode;
            if (code == EXCEPTION_BREAKPOINT || code == EXCEPTION_SINGLE_STEP || code == EXCEPTION_GUARD_PAGE)
            {
                bool pause_for_user = true;
                if (code == EXCEPTION_BREAKPOINT)
                {
                    const uintptr_t exception_address = reinterpret_cast<uintptr_t>(event.u.Exception.ExceptionRecord.ExceptionAddress);
                    const uintptr_t bp_address = exception_address > 0 ? exception_address - 1 : exception_address;
                    bool handled_breakpoint = false;
                    pause_for_user = HandleSoftwareBreakpointHit(event.dwProcessId, event.dwThreadId, bp_address, &handled_breakpoint);
                    if (!handled_breakpoint)
                        pause_for_user = true;
                }
                else if (code == EXCEPTION_GUARD_PAGE)
                {
                    uintptr_t access_address = reinterpret_cast<uintptr_t>(event.u.Exception.ExceptionRecord.ExceptionAddress);
                    ULONG_PTR access_type = 0;
                    if (event.u.Exception.ExceptionRecord.NumberParameters > 1)
                    {
                        access_type = event.u.Exception.ExceptionRecord.ExceptionInformation[0];
                        access_address = static_cast<uintptr_t>(event.u.Exception.ExceptionRecord.ExceptionInformation[1]);
                    }
                    const bool memory_hit = HandleMemoryBreakpointHit(event.dwProcessId, event.dwThreadId, access_address, access_type);
                    pause_for_user = memory_hit;
                    if (!memory_hit)
                        continue_status = DBG_EXCEPTION_NOT_HANDLED;
                }
                else if (code == EXCEPTION_SINGLE_STEP)
                {
                    const bool user_step = g_debug_user_step.exchange(false);
                    const uintptr_t exception_address = reinterpret_cast<uintptr_t>(event.u.Exception.ExceptionRecord.ExceptionAddress);
                    const bool hardware_hit = HandleHardwareBreakpointHit(event.dwProcessId, event.dwThreadId, exception_address);
                    const bool rearmed_breakpoint = HandleSoftwareBreakpointSingleStep(event.dwProcessId, event.dwThreadId);
                    const bool rearmed_memory = HandleMemoryBreakpointSingleStep(event.dwProcessId, event.dwThreadId);
                    if (user_step)
                        ClearTrapFlagForThread(event.dwProcessId, event.dwThreadId);
                    pause_for_user = hardware_hit || user_step || (!rearmed_breakpoint && !rearmed_memory);
                }

                if (pause_for_user)
                {
                    uintptr_t ip = reinterpret_cast<uintptr_t>(event.u.Exception.ExceptionRecord.ExceptionAddress);
                    GetThreadInstructionPointer(event.dwProcessId, event.dwThreadId, ip);
                    g_debug_current_ip = static_cast<uint64_t>(ip);
                    g_debug_ip_dirty = true;
                    g_debug_paused = true;
                    g_debug_paused_tid = event.dwThreadId;
                    PushDebugLog("Debuggee paused on debug exception. Press Run to continue.");
                    while (g_debug_running.load() && g_debug_paused.load())
                        Sleep(10);
                    if (!g_debug_paused.load())
                        g_debug_paused_tid = 0;
                }
            }
        }

        ContinueDebugEvent(event.dwProcessId, event.dwThreadId, continue_status);
        if (event.dwProcessId == pid && event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT)
        {
            g_debug_running = false;
            g_debug_attached = false;
            g_debug_pid = 0;
            g_debug_user_step = false;
            g_debug_paused_tid = 0;
            PushDebugLog("Debuggee exited.");
            break;
        }
    }
    PushDebugLog("Debug event loop stopped.");
}

void StartMcpServer(ToolState& state)
{
    if (g_mcp_running.load())
    {
        AddLog(state, "MCP server already running.");
        return;
    }

    WSADATA wsa = {};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
    {
        AddLog(state, "WSAStartup failed.");
        return;
    }

    const unsigned short port = ParseEndpointPort(state.mcp_endpoint);
    g_mcp_running = true;
    g_mcp_thread = std::thread(McpServerLoop, port);
    state.mcp_enabled = true;
    AddLog(state, "MCP loopback server started.");
}

void StopMcpServer(ToolState& state)
{
    if (!g_mcp_running.load())
    {
        AddLog(state, "MCP server is not running.");
        return;
    }

    g_mcp_running = false;
    if (g_mcp_listen_socket != INVALID_SOCKET)
    {
        closesocket(g_mcp_listen_socket);
        g_mcp_listen_socket = INVALID_SOCKET;
    }
    if (g_mcp_thread.joinable())
        g_mcp_thread.join();
    WSACleanup();
    state.mcp_enabled = false;
    AddLog(state, "MCP loopback server stopped.");
}

std::string JsonEscape(const std::string& value)
{
    std::string result;
    result.reserve(value.size() + 8);
    for (char ch : value)
    {
        switch (ch)
        {
        case '\\': result += "\\\\"; break;
        case '"': result += "\\\""; break;
        case '\n': result += "\\n"; break;
        case '\r': result += "\\r"; break;
        case '\t': result += "\\t"; break;
        default: result += ch; break;
        }
    }
    return result;
}

StartupOptions ParseStartupOptions(PWSTR command_line)
{
    StartupOptions options;
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(command_line ? command_line : L"", &argc);
    if (!argv)
        return options;

    for (int i = 0; i < argc; ++i)
    {
        const std::wstring arg = argv[i] ? argv[i] : L"";
        if (arg == L"--mcp")
        {
            options.auto_start_mcp = true;
        }
        else if (arg == L"--mcp-allow-mutations")
        {
            options.allow_mcp_mutations = true;
        }
        else if ((arg == L"--mcp-port" || arg == L"/mcp-port") && i + 1 < argc)
        {
            wchar_t* end = nullptr;
            const unsigned long port = std::wcstoul(argv[++i], &end, 10);
            if (end && *end == L'\0' && port > 0 && port <= 65535)
            {
                options.auto_start_mcp = true;
                options.mcp_port = static_cast<unsigned short>(port);
            }
        }
    }

    LocalFree(argv);
    return options;
}

void AppendMcpWindowJson(std::ostringstream& out, bool& first, DWORD filter_pid, HWND hwnd, bool child)
{
    DWORD pid = 0;
    DWORD tid = GetWindowThreadProcessId(hwnd, &pid);
    if (filter_pid != 0 && pid != filter_pid)
        return;

    wchar_t title[256] = {};
    wchar_t class_name[256] = {};
    RECT rect = {};
    GetWindowTextW(hwnd, title, IM_ARRAYSIZE(title));
    GetClassNameW(hwnd, class_name, IM_ARRAYSIZE(class_name));
    GetWindowRect(hwnd, &rect);

    const LONG_PTR style = GetWindowLongPtrW(hwnd, GWL_STYLE);
    const LONG_PTR ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    const bool layered = (ex_style & WS_EX_LAYERED) != 0;
    BYTE alpha = 255;
    DWORD layered_flags = 0;
    const bool has_alpha = layered &&
        GetLayeredWindowAttributes(hwnd, nullptr, &alpha, &layered_flags) &&
        ((layered_flags & LWA_ALPHA) != 0);

    if (!first)
        out << ",";
    first = false;
    out << "{\"hwnd\":\"" << FormatHex(reinterpret_cast<uintptr_t>(hwnd))
        << "\",\"parent\":\"" << FormatHex(reinterpret_cast<uintptr_t>(GetParent(hwnd)))
        << "\",\"pid\":" << pid
        << ",\"tid\":" << tid
        << ",\"visible\":" << (IsWindowVisible(hwnd) ? "true" : "false")
        << ",\"enabled\":" << (IsWindowEnabled(hwnd) ? "true" : "false")
        << ",\"child\":" << ((child || (style & WS_CHILD)) ? "true" : "false")
        << ",\"layered\":" << (layered ? "true" : "false")
        << ",\"alpha\":" << (has_alpha ? std::to_string(static_cast<int>(alpha)) : "null")
        << ",\"rect\":{\"left\":" << rect.left << ",\"top\":" << rect.top << ",\"right\":" << rect.right << ",\"bottom\":" << rect.bottom << "}"
        << ",\"style\":\"" << FormatHex(static_cast<uintptr_t>(style))
        << "\",\"ex_style\":\"" << FormatHex(static_cast<uintptr_t>(ex_style))
        << "\",\"class\":\"" << JsonEscape(WideToUtf8(class_name))
        << "\",\"title\":\"" << JsonEscape(WideToUtf8(title)) << "\"}";
}

std::string CsvEscape(const std::string& value)
{
    bool needs_quotes = false;
    for (char ch : value)
    {
        if (ch == ',' || ch == '"' || ch == '\n' || ch == '\r')
        {
            needs_quotes = true;
            break;
        }
    }
    if (!needs_quotes)
        return value;
    std::string result = "\"";
    for (char ch : value)
    {
        if (ch == '"')
            result += "\"\"";
        else
            result += ch;
    }
    result += "\"";
    return result;
}

bool ParseCsvLine(const std::string& line, std::vector<std::string>& fields)
{
    fields.clear();
    std::string field;
    bool in_quotes = false;
    for (size_t i = 0; i < line.size(); ++i)
    {
        const char ch = line[i];
        if (in_quotes)
        {
            if (ch == '"')
            {
                if (i + 1 < line.size() && line[i + 1] == '"')
                {
                    field += '"';
                    ++i;
                }
                else
                {
                    in_quotes = false;
                }
            }
            else
            {
                field += ch;
            }
            continue;
        }

        if (ch == '"')
            in_quotes = true;
        else if (ch == ',')
        {
            fields.push_back(field);
            field.clear();
        }
        else
            field += ch;
    }
    if (in_quotes)
        return false;
    fields.push_back(field);
    return true;
}

bool McpAttachProcess(DWORD pid, std::string& message)
{
    if (pid == 0)
    {
        message = "Invalid PID.";
        return false;
    }

    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pid);
    if (!process)
    {
        message = "OpenProcess failed.";
        return false;
    }

    std::lock_guard<std::mutex> lock(g_mcp_process_mutex);
    if (g_mcp_process_handle)
        CloseHandle(g_mcp_process_handle);
    g_mcp_process_handle = process;
    g_mcp_attached_pid = pid;
    message = "MCP process attached.";
    DispatchPluginEventAsync(LDT_PLUGIN_EVENT_ATTACH, pid, 0, 0, 0, message);
    return true;
}

bool McpDetachProcess(std::string& message)
{
    std::lock_guard<std::mutex> lock(g_mcp_process_mutex);
    if (!g_mcp_process_handle)
    {
        message = "No MCP process attached.";
        return false;
    }

    const DWORD pid = g_mcp_attached_pid;
    CloseHandle(g_mcp_process_handle);
    g_mcp_process_handle = nullptr;
    g_mcp_attached_pid = 0;
    message = "MCP process detached.";
    DispatchPluginEventAsync(LDT_PLUGIN_EVENT_DETACH, pid, 0, 0, 0, message);
    return true;
}

bool McpAddWatch(uintptr_t address, size_t size, std::string& message)
{
    HANDLE process = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_mcp_process_mutex);
        process = g_mcp_process_handle;
    }
    if (!process)
    {
        message = "No MCP process attached.";
        return false;
    }
    size = std::clamp<size_t>(size, 1, 64);
    WatchItem item;
    item.address = address;
    item.value.resize(size);
    SIZE_T read = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), item.value.data(), item.value.size(), &read) || read == 0)
    {
        message = "ReadProcessMemory for watch failed.";
        return false;
    }
    item.value.resize(read);
    item.current = item.value;
    g_watch_items.push_back(std::move(item));
    message = "Watch item added.";
    return true;
}

bool McpRefreshWatchList(std::string& message)
{
    HANDLE process = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_mcp_process_mutex);
        process = g_mcp_process_handle;
    }
    if (!process)
    {
        message = "No MCP process attached.";
        return false;
    }
    for (WatchItem& item : g_watch_items)
    {
        item.current.resize(item.value.size());
        SIZE_T read = 0;
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(item.address), item.current.data(), item.current.size(), &read))
            item.current.clear();
        else
            item.current.resize(read);
    }
    message = "Watch values refreshed.";
    return true;
}

bool McpSetWatchFrozen(uintptr_t address, bool frozen, std::string& message)
{
    for (WatchItem& item : g_watch_items)
    {
        if (item.address == address)
        {
            item.frozen = frozen;
            message = frozen ? "Watch item frozen." : "Watch item unfrozen.";
            return true;
        }
    }
    message = "Watch item not found.";
    return false;
}

bool McpRemoveWatch(uintptr_t address, std::string& message)
{
    const size_t old_size = g_watch_items.size();
    g_watch_items.erase(
        std::remove_if(g_watch_items.begin(), g_watch_items.end(), [address](const WatchItem& item) {
            return item.address == address;
        }),
        g_watch_items.end());
    if (old_size == g_watch_items.size())
    {
        message = "Watch item not found.";
        return false;
    }
    message = "Watch item removed.";
    return true;
}

std::string JsonRpcId(const std::string& request)
{
    const size_t id_pos = request.find("\"id\"");
    if (id_pos == std::string::npos)
        return "null";
    const size_t colon = request.find(':', id_pos);
    if (colon == std::string::npos)
        return "null";
    size_t begin = colon + 1;
    while (begin < request.size() && std::isspace(static_cast<unsigned char>(request[begin])))
        ++begin;
    if (begin >= request.size())
        return "null";
    if (request[begin] == '"')
    {
        size_t end = begin + 1;
        bool escaped = false;
        for (; end < request.size(); ++end)
        {
            if (escaped)
            {
                escaped = false;
                continue;
            }
            if (request[end] == '\\')
            {
                escaped = true;
                continue;
            }
            if (request[end] == '"')
                break;
        }
        return request.substr(begin, end - begin + 1);
    }
    size_t end = begin;
    while (end < request.size() && request[end] != ',' && request[end] != '}')
        ++end;
    return request.substr(begin, end - begin);
}

static int JsonHexDigit(char ch)
{
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F')
        return ch - 'A' + 10;
    return -1;
}

static bool JsonParseHex4(const std::string& json, size_t pos, size_t limit, uint32_t& value)
{
    if (pos + 4 > limit)
        return false;
    value = 0;
    for (size_t i = 0; i < 4; ++i)
    {
        const int digit = JsonHexDigit(json[pos + i]);
        if (digit < 0)
            return false;
        value = (value << 4) | static_cast<uint32_t>(digit);
    }
    return true;
}

static void JsonAppendUtf8(std::string& output, uint32_t codepoint)
{
    if (codepoint <= 0x7f)
    {
        output.push_back(static_cast<char>(codepoint));
    }
    else if (codepoint <= 0x7ff)
    {
        output.push_back(static_cast<char>(0xc0 | (codepoint >> 6)));
        output.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
    }
    else if (codepoint <= 0xffff)
    {
        output.push_back(static_cast<char>(0xe0 | (codepoint >> 12)));
        output.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
        output.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
    }
    else if (codepoint <= 0x10ffff)
    {
        output.push_back(static_cast<char>(0xf0 | (codepoint >> 18)));
        output.push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3f)));
        output.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
        output.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
    }
}

static bool JsonReadStringToken(const std::string& json, size_t& pos, size_t limit, std::string& value)
{
    value.clear();
    if (pos >= limit || json[pos] != '"')
        return false;
    ++pos;
    while (pos < limit)
    {
        const char ch = json[pos++];
        if (ch == '"')
            return true;
        if (ch != '\\')
        {
            value += ch;
            continue;
        }
        if (pos >= limit)
            return false;
        const char escaped = json[pos++];
        switch (escaped)
        {
        case '"': value += '"'; break;
        case '\\': value += '\\'; break;
        case '/': value += '/'; break;
        case 'b': value += '\b'; break;
        case 'f': value += '\f'; break;
        case 'n': value += '\n'; break;
        case 'r': value += '\r'; break;
        case 't': value += '\t'; break;
        case 'u':
        {
            uint32_t codepoint = 0;
            if (!JsonParseHex4(json, pos, limit, codepoint))
                return false;
            pos += 4;
            if (codepoint >= 0xd800 && codepoint <= 0xdbff && pos + 6 <= limit && json[pos] == '\\' && json[pos + 1] == 'u')
            {
                uint32_t low = 0;
                if (JsonParseHex4(json, pos + 2, limit, low) && low >= 0xdc00 && low <= 0xdfff)
                {
                    codepoint = 0x10000u + ((codepoint - 0xd800u) << 10) + (low - 0xdc00u);
                    pos += 6;
                }
            }
            JsonAppendUtf8(value, codepoint);
            break;
        }
        default:
            value += escaped;
            break;
        }
    }
    return false;
}

bool JsonExtractString(const std::string& json, const std::string& key, std::string& value)
{
    value.clear();
    const std::string needle = "\"" + key + "\"";
    const size_t key_pos = json.find(needle);
    if (key_pos == std::string::npos)
        return false;
    const size_t colon = json.find(':', key_pos + needle.size());
    if (colon == std::string::npos)
        return false;
    size_t begin = json.find('"', colon + 1);
    if (begin == std::string::npos)
        return false;
    return JsonReadStringToken(json, begin, json.size(), value);
}

bool JsonExtractParamsCommand(const std::string& json, const std::string& method, std::string& command)
{
    command = method;
    const size_t params_pos = json.find("\"params\"");
    if (params_pos == std::string::npos)
        return true;
    const size_t array_begin = json.find('[', params_pos);
    if (array_begin == std::string::npos)
        return false;
    size_t i = array_begin + 1;
    while (i < json.size())
    {
        while (i < json.size() && (std::isspace(static_cast<unsigned char>(json[i])) || json[i] == ','))
            ++i;
        if (i >= json.size() || json[i] == ']')
            break;
        std::string token;
        if (json[i] == '"')
        {
            if (!JsonReadStringToken(json, i, json.size(), token))
                return false;
        }
        else
        {
            while (i < json.size() && json[i] != ',' && json[i] != ']')
                token += json[i++];
            while (!token.empty() && std::isspace(static_cast<unsigned char>(token.back())))
                token.pop_back();
        }
        if (!token.empty())
        {
            command += " ";
            command += token;
        }
    }
    return true;
}

bool JsonExtractObjectScalars(const std::string& json, const std::string& key, std::unordered_map<std::string, std::string>& values)
{
    values.clear();
    const size_t key_pos = json.find("\"" + key + "\"");
    if (key_pos == std::string::npos)
        return false;
    const size_t object_begin = json.find('{', key_pos);
    if (object_begin == std::string::npos)
        return false;

    int depth = 0;
    bool in_string = false;
    bool escaped = false;
    size_t object_end = std::string::npos;
    for (size_t i = object_begin; i < json.size(); ++i)
    {
        const char ch = json[i];
        if (escaped)
        {
            escaped = false;
            continue;
        }
        if (ch == '\\' && in_string)
        {
            escaped = true;
            continue;
        }
        if (ch == '"')
        {
            in_string = !in_string;
            continue;
        }
        if (in_string)
            continue;
        if (ch == '{')
            ++depth;
        else if (ch == '}')
        {
            --depth;
            if (depth == 0)
            {
                object_end = i;
                break;
            }
        }
    }
    if (object_end == std::string::npos)
        return false;

    size_t i = object_begin + 1;
    while (i < object_end)
    {
        while (i < object_end && (std::isspace(static_cast<unsigned char>(json[i])) || json[i] == ','))
            ++i;
        if (i >= object_end || json[i] != '"')
            break;
        ++i;
        std::string name;
        for (; i < object_end && json[i] != '"'; ++i)
            name += json[i];
        if (i >= object_end)
            break;
        ++i;
        while (i < object_end && (std::isspace(static_cast<unsigned char>(json[i])) || json[i] == ':'))
            ++i;
        std::string value;
        if (i < object_end && json[i] == '"')
        {
            if (!JsonReadStringToken(json, i, object_end, value))
                return false;
        }
        else
        {
            while (i < object_end && json[i] != ',' && json[i] != '}')
                value += json[i++];
            while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back())))
                value.pop_back();
            while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front())))
                value.erase(value.begin());
        }
        if (!name.empty())
            values[name] = value;
    }
    return true;
}

static std::string ArgValue(const std::unordered_map<std::string, std::string>& args, const char* primary, const char* fallback = nullptr)
{
    auto it = args.find(primary);
    if (it != args.end())
        return it->second;
    if (fallback)
    {
        it = args.find(fallback);
        if (it != args.end())
            return it->second;
    }
    return {};
}

static bool ReadMcpToken(std::istream& input, std::string& token);

struct McpPage
{
    size_t offset = 0;
    size_t limit = 100;
};

static size_t ParseSizeValue(const std::string& text, size_t fallback)
{
    if (text.empty())
        return fallback;
    char* end = nullptr;
    const int base = (text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) ? 16 : 10;
    const unsigned long long value = std::strtoull(text.c_str(), &end, base);
    if (end == text.c_str() || *end != '\0')
        return fallback;
    return static_cast<size_t>(value);
}

static uint64_t ParseUint64Value(const std::string& text, uint64_t fallback)
{
    if (text.empty())
        return fallback;
    char* end = nullptr;
    const int base = (text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) ? 16 : 10;
    const unsigned long long value = std::strtoull(text.c_str(), &end, base);
    if (end == text.c_str() || *end != '\0')
        return fallback;
    return static_cast<uint64_t>(value);
}

static McpPage ParseMcpPageArgs(std::istream& input, size_t default_limit = 100, size_t max_limit = 1000)
{
    McpPage page;
    page.limit = std::clamp(default_limit, static_cast<size_t>(1), max_limit);
    size_t positional = 0;
    size_t page_number = 0;
    size_t page_size = 0;
    std::string token;
    while (ReadMcpToken(input, token))
    {
        if (token.empty())
            continue;
        const size_t eq = token.find('=');
        if (eq != std::string::npos)
        {
            const std::string key = token.substr(0, eq);
            const std::string value = token.substr(eq + 1);
            if (key == "offset")
                page.offset = ParseSizeValue(value, page.offset);
            else if (key == "limit")
                page.limit = ParseSizeValue(value, page.limit);
            else if (key == "page")
                page_number = ParseSizeValue(value, page_number);
            else if (key == "page_size")
                page_size = ParseSizeValue(value, page_size);
            continue;
        }

        if (positional == 0)
            page.offset = ParseSizeValue(token, page.offset);
        else if (positional == 1)
            page.limit = ParseSizeValue(token, page.limit);
        ++positional;
    }

    if (page_size != 0)
        page.limit = page_size;
    page.limit = std::clamp(page.limit, static_cast<size_t>(1), max_limit);
    if (page_number != 0)
        page.offset = (page_number - 1) * page.limit;
    return page;
}

static bool McpPageContains(const McpPage& page, size_t index)
{
    return index >= page.offset && index < page.offset + page.limit;
}

static void AppendMcpPageMeta(std::ostringstream& out, size_t returned_count, size_t total_count, const McpPage& page)
{
    out << ",\"count\":" << returned_count
        << ",\"total\":" << total_count
        << ",\"offset\":" << page.offset
        << ",\"limit\":" << page.limit
        << ",\"truncated\":" << ((page.offset + returned_count) < total_count ? "true" : "false");
}

static bool ReadMcpToken(std::istream& input, std::string& token)
{
    token.clear();
    input >> std::ws;
    if (!input.good())
        return false;

    if (input.peek() == '"')
    {
        input.get();
        bool escaped = false;
        char ch = 0;
        while (input.get(ch))
        {
            if (escaped)
            {
                token += ch;
                escaped = false;
                continue;
            }
            if (ch == '\\')
            {
                escaped = true;
                continue;
            }
            if (ch == '"')
                return true;
            token += ch;
        }
        return true;
    }

    input >> token;
    return !token.empty();
}

static std::string ReadMcpRest(std::istream& input)
{
    std::string value;
    std::getline(input, value, '\0');
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front())))
        value.erase(value.begin());
    if (value.size() >= 2 && value.front() == '"' && value.back() == '"')
    {
        std::string unquoted;
        bool escaped = false;
        for (size_t i = 1; i + 1 < value.size(); ++i)
        {
            const char ch = value[i];
            if (escaped)
            {
                unquoted += ch;
                escaped = false;
            }
            else if (ch == '\\')
            {
                escaped = true;
            }
            else
            {
                unquoted += ch;
            }
        }
        return unquoted;
    }
    return value;
}

static std::string QuoteMcpArgument(const std::string& value)
{
    if (value.empty())
        return {};
    bool needs_quotes = false;
    for (unsigned char ch : value)
    {
        if (std::isspace(ch) || ch == '"' || ch == '\\')
        {
            needs_quotes = true;
            break;
        }
    }
    if (!needs_quotes)
        return value;

    std::string quoted = "\"";
    for (char ch : value)
    {
        if (ch == '"' || ch == '\\')
            quoted += '\\';
        quoted += ch;
    }
    quoted += "\"";
    return quoted;
}

bool BuildMcpCommandFromArguments(const std::string& tool_name, const std::unordered_map<std::string, std::string>& args, std::string& command)
{
    const std::string internal_tool_name = McpInternalToolName(tool_name);
    command = internal_tool_name;
    auto append = [&](const std::string& value) {
        if (!value.empty())
        {
            command += " ";
            command += QuoteMcpArgument(value);
        }
    };
    auto append_named = [&](const char* key, const std::string& value) {
        if (!value.empty())
        {
            command += " ";
            command += key;
            command += "=";
            command += QuoteMcpArgument(value);
        }
    };
    auto append_page_args = [&]() {
        append_named("offset", ArgValue(args, "offset"));
        append_named("limit", ArgValue(args, "limit"));
        append_named("page", ArgValue(args, "page"));
        append_named("page_size", ArgValue(args, "page_size"));
    };

    const std::string& internal_name = internal_tool_name;
    if (internal_name == "process.list" || internal_name == "tools/list" || internal_name == "tools/list_full" ||
        internal_name == "debug.events" || internal_name == "debug.breakpoint.list" || internal_name == "debug.hwbreakpoint.list" ||
        internal_name == "debug.membreakpoint.list" || internal_name == "watch.list" || internal_name == "patch.list" ||
        internal_name == "plugin.list")
    {
        append_page_args();
        return true;
    }

    if (internal_name == "process.detach" || internal_name == "process.status" ||
        internal_name == "debug.run" || internal_name == "debug.step_into" || internal_name == "debug.step_over" ||
        internal_name == "debug.run_until_return" || internal_name == "debug.terminate" || internal_name == "debug.detach" ||
        internal_name == "debug.status" ||
        internal_name == "watch.refresh" || internal_name == "watch.clear")
        return true;

    if (internal_name == "process.attach") { append(ArgValue(args, "pid")); return true; }
    if (internal_name == "module.list") { append(ArgValue(args, "pid")); append_page_args(); return true; }
    if (internal_name == "module.imports" || internal_name == "module.exports") { append(ArgValue(args, "pid")); append(ArgValue(args, "base", "module_base")); append_page_args(); return true; }
    if (internal_name == "memory.regions") { append(ArgValue(args, "pid")); append_page_args(); return true; }
    if (internal_name == "memory.read") { append(ArgValue(args, "pid")); append(ArgValue(args, "address")); append(ArgValue(args, "size")); return true; }
    if (internal_name == "memory.structure") { append(ArgValue(args, "pid")); append(ArgValue(args, "address")); append(ArgValue(args, "size")); append(ArgValue(args, "stride")); return true; }
    if (internal_name == "memory.write") { append(ArgValue(args, "pid")); append(ArgValue(args, "address")); append(ArgValue(args, "bytes")); return true; }
    if (internal_name == "memory.fill") { append(ArgValue(args, "pid")); append(ArgValue(args, "address")); append(ArgValue(args, "size")); append(ArgValue(args, "pattern", "bytes")); return true; }
    if (internal_name == "memory.copy") { append(ArgValue(args, "pid")); append(ArgValue(args, "source")); append(ArgValue(args, "target", "destination")); append(ArgValue(args, "size")); return true; }
    if (internal_name == "memory.protect") { append(ArgValue(args, "pid")); append(ArgValue(args, "address")); append(ArgValue(args, "size")); append(ArgValue(args, "protect")); return true; }
    if (internal_name == "memory.alloc") { append(ArgValue(args, "pid")); append(ArgValue(args, "size")); append(ArgValue(args, "protect")); return true; }
    if (internal_name == "memory.free") { append(ArgValue(args, "pid")); append(ArgValue(args, "address")); return true; }
    if (internal_name == "memory.scan.start")
    {
        const std::string start = ArgValue(args, "start", "address");
        const std::string scan_size = ArgValue(args, "size");
        const std::string max_results = ArgValue(args, "max_results", "limit");
        if (!start.empty() && !scan_size.empty())
        {
            command = "memory.scan.range";
            append(ArgValue(args, "pid"));
            append(ArgValue(args, "type"));
            append(start);
            append(scan_size);
            append(ArgValue(args, "value"));
            append_named("max_results", max_results);
            return true;
        }
        append(ArgValue(args, "pid")); append(ArgValue(args, "type")); append(ArgValue(args, "value")); append_named("max_results", max_results); return true;
    }
    if (internal_name == "memory.scan.next")
    {
        append(ArgValue(args, "filter"));
        append(ArgValue(args, "value"));
        append_named("max_results", ArgValue(args, "max_results", "limit"));
        append_page_args();
        return true;
    }
    if (internal_name == "memory.scan.write") { append(ArgValue(args, "index")); append(ArgValue(args, "value")); return true; }
    if (internal_name == "memory.scan.export") { append(ArgValue(args, "path")); return true; }
    if (internal_name == "memory.strings")
    {
        append(ArgValue(args, "pid"));
        append_named("min_length", ArgValue(args, "min_length"));
        append_named("filter", ArgValue(args, "filter"));
        append_named("max_results", ArgValue(args, "max_results", "limit"));
        append_named("start", ArgValue(args, "start", "address"));
        append_named("size", ArgValue(args, "size"));
        append_named("max_bytes", ArgValue(args, "max_bytes"));
        append_named("timeout_ms", ArgValue(args, "timeout_ms"));
        return true;
    }
    if (internal_name == "watch.export") { append(ArgValue(args, "path")); return true; }
    if (internal_name == "watch.add") { append(ArgValue(args, "address")); append(ArgValue(args, "size")); return true; }
    if (internal_name == "watch.write") { append(ArgValue(args, "address")); append(ArgValue(args, "bytes", "value")); return true; }
    if (internal_name == "watch.freeze") { append(ArgValue(args, "address")); append(ArgValue(args, "frozen")); return true; }
    if (internal_name == "watch.remove") { append(ArgValue(args, "address")); return true; }
    if (internal_name == "patch.revert") { append(ArgValue(args, "index")); return true; }
    if (internal_name == "script.run") { append(ArgValue(args, "script", "text")); return true; }
    if (internal_name == "plugin.run") { append(ArgValue(args, "name")); return true; }
    if (internal_name == "plugin.native_load") { append(ArgValue(args, "path")); return true; }
    if (internal_name == "plugin.native_unload") { append(ArgValue(args, "name")); return true; }
    if (internal_name == "memory.pointer_scan") { append(ArgValue(args, "pid")); append(ArgValue(args, "target", "address")); append_named("width", ArgValue(args, "width")); append_named("max_results", ArgValue(args, "max_results", "limit")); return true; }
    if (internal_name == "memory.pointer_scan_multi") { append(ArgValue(args, "pid")); append(ArgValue(args, "target", "address")); append_named("depth", ArgValue(args, "depth")); append_named("width", ArgValue(args, "width")); append_named("max_results", ArgValue(args, "max_results", "limit")); return true; }
    if (internal_name == "debug.launch") { append(ArgValue(args, "command")); return true; }
    if (internal_name == "debug.inject_dll") { append(ArgValue(args, "pid")); append(ArgValue(args, "path", "dll_path")); return true; }
    if (internal_name == "debug.attach" || internal_name == "debug.pause") { append(ArgValue(args, "pid")); return true; }
    if (internal_name == "debug.status" || internal_name == "debug.events") { return true; }
    if (internal_name == "debug.terminate") { return true; }
    if (internal_name == "debug.disassemble") { append(ArgValue(args, "pid")); append(ArgValue(args, "address")); append(ArgValue(args, "size")); append(ArgValue(args, "count")); return true; }
    if (internal_name == "debug.search_disasm") { append(ArgValue(args, "pid")); append(ArgValue(args, "address")); append(ArgValue(args, "size")); append(ArgValue(args, "query")); return true; }
    if (internal_name == "thread.list") { append(ArgValue(args, "pid")); append_page_args(); return true; }
    if (internal_name == "thread.suspend" || internal_name == "thread.resume") { append(ArgValue(args, "tid")); return true; }
    if (internal_name == "thread.suspend_all" || internal_name == "thread.resume_all") { append(ArgValue(args, "pid")); return true; }
    if (internal_name == "thread.context") { append(ArgValue(args, "pid")); append(ArgValue(args, "tid")); return true; }
    if (internal_name == "debug.callstack" || internal_name == "debug.seh") { append(ArgValue(args, "pid")); append(ArgValue(args, "tid")); append_page_args(); return true; }
    if (internal_name == "thread.set_context") { append(ArgValue(args, "pid")); append(ArgValue(args, "tid")); append(ArgValue(args, "register", "reg")); append(ArgValue(args, "value")); return true; }
    if (internal_name == "debug.exception_table") { append(ArgValue(args, "pid")); append(ArgValue(args, "base", "module_base")); append_page_args(); return true; }
    if (internal_name == "debug.breakpoint.set" || internal_name == "debug.breakpoint.remove" || internal_name == "debug.breakpoint.enable" || internal_name == "debug.breakpoint.disable") { append(ArgValue(args, "pid")); append(ArgValue(args, "address")); return true; }
    if (internal_name == "debug.breakpoint.policy") { append(ArgValue(args, "pid")); append(ArgValue(args, "address")); append(ArgValue(args, "break_on_hit")); return true; }
    if (internal_name == "debug.breakpoint.hit_condition") { append(ArgValue(args, "pid")); append(ArgValue(args, "address")); append(ArgValue(args, "count", "hit_condition")); return true; }
    if (internal_name == "debug.hwbreakpoint.set") { append(ArgValue(args, "pid")); append(ArgValue(args, "address")); append(ArgValue(args, "kind")); append(ArgValue(args, "size")); return true; }
    if (internal_name == "debug.hwbreakpoint.remove" || internal_name == "debug.hwbreakpoint.enable" || internal_name == "debug.hwbreakpoint.disable") { append(ArgValue(args, "pid")); append(ArgValue(args, "address")); return true; }
    if (internal_name == "debug.membreakpoint.set") { append(ArgValue(args, "pid")); append(ArgValue(args, "address")); append(ArgValue(args, "size")); append(ArgValue(args, "kind")); return true; }
    if (internal_name == "debug.membreakpoint.remove" || internal_name == "debug.membreakpoint.enable" || internal_name == "debug.membreakpoint.disable") { append(ArgValue(args, "pid")); append(ArgValue(args, "address")); return true; }
    if (internal_name == "window.list") { append(ArgValue(args, "pid")); append_page_args(); return true; }
    if (internal_name == "window.set_title") { append(ArgValue(args, "hwnd")); append(ArgValue(args, "title")); return true; }
    if (internal_name == "window.show" || internal_name == "window.hide" || internal_name == "window.minimize" || internal_name == "window.restore" || internal_name == "window.enable" || internal_name == "window.disable") { append(ArgValue(args, "hwnd")); return true; }
    if (internal_name == "window.set_position") { append(ArgValue(args, "hwnd")); append(ArgValue(args, "x")); append(ArgValue(args, "y")); append(ArgValue(args, "w")); append(ArgValue(args, "h")); return true; }
    if (internal_name == "window.set_topmost") { append(ArgValue(args, "hwnd")); append(ArgValue(args, "topmost")); return true; }
    if (internal_name == "window.set_alpha") { append(ArgValue(args, "hwnd")); append(ArgValue(args, "alpha")); return true; }
    if (internal_name == "window.set_style" || internal_name == "window.set_exstyle") { append(ArgValue(args, "hwnd")); append(ArgValue(args, "value", "style")); return true; }
    if (internal_name == "dump.region") { append(ArgValue(args, "pid")); append(ArgValue(args, "address")); append(ArgValue(args, "size")); append(ArgValue(args, "path")); return true; }
    if (internal_name == "dump.module" || internal_name == "dump.pe") { append(ArgValue(args, "pid")); append(ArgValue(args, "base", "module_base")); append(ArgValue(args, "path")); return true; }
    if (internal_name == "dump.process") { append(ArgValue(args, "pid")); append(ArgValue(args, "path")); return true; }
    if (internal_name == "dump.minidump") { append(ArgValue(args, "pid")); append(ArgValue(args, "path")); append(ArgValue(args, "type")); return true; }
    return false;
}

std::string HandleMcpJsonRpc(const std::string& request)
{
    std::string method;
    const std::string id = JsonRpcId(request);
    if (!JsonExtractString(request, "method", method))
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"error\":{\"code\":-32600,\"message\":\"missing method\"}}\n";

    if (method == "initialize")
    {
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"result\":{\"protocolVersion\":\"2024-11-05\",\"serverInfo\":{\"name\":\"light-debug-tool\",\"version\":\"0.1.0\"},\"capabilities\":{\"tools\":{\"listChanged\":false}},\"instructions\":\"Local authorized debugging and memory inspection only. Mutating tools require the in-app permission toggle.\"}}\n";
    }
    if (method == "notifications/initialized")
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"result\":{}}\n";
    if (method == "tools/list")
    {
        std::unordered_map<std::string, std::string> args;
        McpPage page;
        const bool paged = JsonExtractObjectScalars(request, "params", args) && (!ArgValue(args, "offset").empty() || !ArgValue(args, "limit").empty() || !ArgValue(args, "page").empty() || !ArgValue(args, "page_size").empty());
        if (paged)
        {
            page.offset = ParseSizeValue(ArgValue(args, "offset"), page.offset);
            page.limit = ParseSizeValue(ArgValue(args, "limit"), page.limit);
            const size_t page_size = ParseSizeValue(ArgValue(args, "page_size"), 0);
            if (page_size != 0)
                page.limit = page_size;
            page.limit = std::clamp<size_t>(page.limit, 1, 1000);
            const size_t page_number = ParseSizeValue(ArgValue(args, "page"), 0);
            if (page_number != 0)
                page.offset = (page_number - 1) * page.limit;
        }
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"result\":" + McpToolMetadataJson(paged ? &page : nullptr) + "}\n";
    }
    if (method == "tools/list_full")
    {
        std::unordered_map<std::string, std::string> args;
        McpPage page;
        const bool paged = JsonExtractObjectScalars(request, "params", args) && (!ArgValue(args, "offset").empty() || !ArgValue(args, "limit").empty() || !ArgValue(args, "page").empty() || !ArgValue(args, "page_size").empty());
        if (paged)
        {
            page.offset = ParseSizeValue(ArgValue(args, "offset"), page.offset);
            page.limit = ParseSizeValue(ArgValue(args, "limit"), page.limit);
            const size_t page_size = ParseSizeValue(ArgValue(args, "page_size"), 0);
            if (page_size != 0)
                page.limit = page_size;
            page.limit = std::clamp<size_t>(page.limit, 1, 1000);
            const size_t page_number = ParseSizeValue(ArgValue(args, "page"), 0);
            if (page_number != 0)
                page.offset = (page_number - 1) * page.limit;
        }
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"result\":" + McpToolMetadataJson(paged ? &page : nullptr) + "}\n";
    }
    if (method == "tools/call")
    {
        std::string tool_name;
        if (!JsonExtractString(request, "name", tool_name))
            return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"error\":{\"code\":-32602,\"message\":\"missing tool name\"}}\n";
        std::unordered_map<std::string, std::string> args;
        std::string command;
        if (JsonExtractObjectScalars(request, "arguments", args) && BuildMcpCommandFromArguments(tool_name, args, command))
        {
            std::string result = HandleMcpCommand(command);
            while (!result.empty() && (result.back() == '\n' || result.back() == '\r'))
                result.pop_back();
            if (result.find("\"error\"") != std::string::npos)
                return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"error\":{\"code\":-32000,\"message\":\"" + JsonEscape(result) + "\"}}\n";
            return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"" + JsonEscape(result) + "\"}],\"structuredContent\":" + result + "}}\n";
        }
        method = tool_name;
    }
    else if (method == "tools/list")
        method = "tools/list";

    std::string command;
    if (!JsonExtractParamsCommand(request, method, command))
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"error\":{\"code\":-32602,\"message\":\"invalid params\"}}\n";

    std::string result = HandleMcpCommand(command);
    while (!result.empty() && (result.back() == '\n' || result.back() == '\r'))
        result.pop_back();
    if (result.find("\"error\"") != std::string::npos)
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"error\":{\"code\":-32000,\"message\":\"" + JsonEscape(result) + "\"}}\n";
    return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"result\":" + result + "}\n";
}

std::string McpToolNamesJson()
{
    return "{\"tools\":[\"process_list\",\"process_attach\",\"process_detach\",\"process_status\",\"module_list\",\"module_imports\",\"module_exports\",\"thread_list\",\"thread_suspend\",\"thread_resume\",\"thread_suspend_all\",\"thread_resume_all\",\"thread_context\",\"thread_set_context\",\"memory_regions\",\"memory_read\",\"memory_structure\",\"memory_write\",\"memory_fill\",\"memory_copy\",\"memory_protect\",\"memory_alloc\",\"memory_free\",\"memory_scan_start\",\"memory_scan_next\",\"memory_scan_write\",\"memory_scan_export\",\"memory_strings\",\"watch_list\",\"watch_add\",\"watch_write\",\"watch_refresh\",\"watch_freeze\",\"watch_remove\",\"watch_clear\",\"watch_export\",\"patch_list\",\"patch_revert\",\"script_run\",\"plugin_list\",\"plugin_run\",\"plugin_native_load\",\"plugin_native_unload\",\"memory_pointer_scan\",\"memory_pointer_scan_multi\",\"debug_launch\",\"debug_inject_dll\",\"debug_attach\",\"debug_status\",\"debug_events\",\"debug_pause\",\"debug_run\",\"debug_step_into\",\"debug_step_over\",\"debug_run_until_return\",\"debug_terminate\",\"debug_disassemble\",\"debug_search_disasm\",\"debug_callstack\",\"debug_seh\",\"debug_exception_table\",\"debug_detach\",\"debug_breakpoint_list\",\"debug_breakpoint_set\",\"debug_breakpoint_remove\",\"debug_breakpoint_enable\",\"debug_breakpoint_disable\",\"debug_breakpoint_policy\",\"debug_breakpoint_hit_condition\",\"debug_hwbreakpoint_list\",\"debug_hwbreakpoint_set\",\"debug_hwbreakpoint_remove\",\"debug_hwbreakpoint_enable\",\"debug_hwbreakpoint_disable\",\"debug_membreakpoint_list\",\"debug_membreakpoint_set\",\"debug_membreakpoint_remove\",\"debug_membreakpoint_enable\",\"debug_membreakpoint_disable\",\"window_list\",\"window_set_title\",\"window_show\",\"window_hide\",\"window_minimize\",\"window_restore\",\"window_enable\",\"window_disable\",\"window_set_position\",\"window_set_topmost\",\"window_set_alpha\",\"window_set_style\",\"window_set_exstyle\",\"dump_region\",\"dump_module\",\"dump_pe\",\"dump_process\",\"dump_minidump\"]}";
}

std::string McpPublicToolName(const std::string& internal_name)
{
    std::string result = internal_name;
    std::replace(result.begin(), result.end(), '.', '_');
    return result;
}

std::string McpInternalToolName(const std::string& public_name)
{
    static const std::pair<const char*, const char*> aliases[] = {
        { "process_list", "process.list" },
        { "process_attach", "process.attach" },
        { "process_detach", "process.detach" },
        { "process_status", "process.status" },
        { "module_list", "module.list" },
        { "module_imports", "module.imports" },
        { "module_exports", "module.exports" },
        { "thread_list", "thread.list" },
        { "thread_suspend", "thread.suspend" },
        { "thread_resume", "thread.resume" },
        { "thread_suspend_all", "thread.suspend_all" },
        { "thread_resume_all", "thread.resume_all" },
        { "thread_context", "thread.context" },
        { "thread_set_context", "thread.set_context" },
        { "memory_regions", "memory.regions" },
        { "memory_read", "memory.read" },
        { "memory_structure", "memory.structure" },
        { "memory_write", "memory.write" },
        { "memory_fill", "memory.fill" },
        { "memory_copy", "memory.copy" },
        { "memory_protect", "memory.protect" },
        { "memory_alloc", "memory.alloc" },
        { "memory_free", "memory.free" },
        { "memory_scan_start", "memory.scan.start" },
        { "memory_scan_next", "memory.scan.next" },
        { "memory_scan_write", "memory.scan.write" },
        { "memory_scan_export", "memory.scan.export" },
        { "memory_strings", "memory.strings" },
        { "watch_list", "watch.list" },
        { "watch_add", "watch.add" },
        { "watch_write", "watch.write" },
        { "watch_refresh", "watch.refresh" },
        { "watch_freeze", "watch.freeze" },
        { "watch_remove", "watch.remove" },
        { "watch_clear", "watch.clear" },
        { "watch_export", "watch.export" },
        { "patch_list", "patch.list" },
        { "patch_revert", "patch.revert" },
        { "script_run", "script.run" },
        { "plugin_list", "plugin.list" },
        { "plugin_run", "plugin.run" },
        { "plugin_native_load", "plugin.native_load" },
        { "plugin_native_unload", "plugin.native_unload" },
        { "memory_pointer_scan", "memory.pointer_scan" },
        { "memory_pointer_scan_multi", "memory.pointer_scan_multi" },
        { "debug_launch", "debug.launch" },
        { "debug_inject_dll", "debug.inject_dll" },
        { "debug_attach", "debug.attach" },
        { "debug_status", "debug.status" },
        { "debug_events", "debug.events" },
        { "debug_pause", "debug.pause" },
        { "debug_run", "debug.run" },
        { "debug_step_into", "debug.step_into" },
        { "debug_step_over", "debug.step_over" },
        { "debug_run_until_return", "debug.run_until_return" },
        { "debug_terminate", "debug.terminate" },
        { "debug_disassemble", "debug.disassemble" },
        { "debug_search_disasm", "debug.search_disasm" },
        { "debug_callstack", "debug.callstack" },
        { "debug_seh", "debug.seh" },
        { "debug_exception_table", "debug.exception_table" },
        { "debug_detach", "debug.detach" },
        { "debug_breakpoint_list", "debug.breakpoint.list" },
        { "debug_breakpoint_set", "debug.breakpoint.set" },
        { "debug_breakpoint_remove", "debug.breakpoint.remove" },
        { "debug_breakpoint_enable", "debug.breakpoint.enable" },
        { "debug_breakpoint_disable", "debug.breakpoint.disable" },
        { "debug_breakpoint_policy", "debug.breakpoint.policy" },
        { "debug_breakpoint_hit_condition", "debug.breakpoint.hit_condition" },
        { "debug_hwbreakpoint_list", "debug.hwbreakpoint.list" },
        { "debug_hwbreakpoint_set", "debug.hwbreakpoint.set" },
        { "debug_hwbreakpoint_remove", "debug.hwbreakpoint.remove" },
        { "debug_hwbreakpoint_enable", "debug.hwbreakpoint.enable" },
        { "debug_hwbreakpoint_disable", "debug.hwbreakpoint.disable" },
        { "debug_membreakpoint_list", "debug.membreakpoint.list" },
        { "debug_membreakpoint_set", "debug.membreakpoint.set" },
        { "debug_membreakpoint_remove", "debug.membreakpoint.remove" },
        { "debug_membreakpoint_enable", "debug.membreakpoint.enable" },
        { "debug_membreakpoint_disable", "debug.membreakpoint.disable" },
        { "window_list", "window.list" },
        { "window_set_title", "window.set_title" },
        { "window_show", "window.show" },
        { "window_hide", "window.hide" },
        { "window_minimize", "window.minimize" },
        { "window_restore", "window.restore" },
        { "window_enable", "window.enable" },
        { "window_disable", "window.disable" },
        { "window_set_position", "window.set_position" },
        { "window_set_topmost", "window.set_topmost" },
        { "window_set_alpha", "window.set_alpha" },
        { "window_set_style", "window.set_style" },
        { "window_set_exstyle", "window.set_exstyle" },
        { "dump_region", "dump.region" },
        { "dump_module", "dump.module" },
        { "dump_pe", "dump.pe" },
        { "dump_process", "dump.process" },
        { "dump_minidump", "dump.minidump" },
    };
    for (const auto& alias : aliases)
    {
        if (public_name == alias.first)
            return alias.second;
    }
    return public_name;
}

std::string McpInputSchemaJson(const char* tool_name)
{
    const std::string name = McpInternalToolName(tool_name ? tool_name : "");
    auto schema = [](const char* properties, const char* required) {
        std::string out = "{\"type\":\"object\",\"properties\":{";
        out += properties;
        out += "},\"additionalProperties\":false,\"required\":[";
        out += required;
        out += "]}";
        return out;
    };
    constexpr const char* pid = "\"pid\":{\"type\":\"integer\",\"description\":\"Target process id.\"}";
    constexpr const char* tid = "\"tid\":{\"type\":\"integer\",\"description\":\"Target thread id.\"}";
    constexpr const char* address = "\"address\":{\"type\":\"string\",\"description\":\"Hex address, with or without 0x.\"}";
    constexpr const char* target = "\"target\":{\"type\":\"string\",\"description\":\"Target hex address.\"}";
    constexpr const char* size = "\"size\":{\"type\":\"integer\",\"description\":\"Byte size.\"}";
    constexpr const char* bytes = "\"bytes\":{\"type\":\"string\",\"description\":\"Hex bytes separated by spaces, for example: 90 90 CC.\"}";
    constexpr const char* path = "\"path\":{\"type\":\"string\",\"description\":\"Output file path.\"}";
    constexpr const char* base = "\"base\":{\"type\":\"string\",\"description\":\"Module base hex address.\"},\"module_base\":{\"type\":\"string\",\"description\":\"Alias for base.\"}";
    constexpr const char* hwnd = "\"hwnd\":{\"type\":\"string\",\"description\":\"Window handle as hex or decimal text.\"}";
    constexpr const char* page = "\"offset\":{\"type\":\"integer\",\"description\":\"Zero-based item offset for paged list output.\"},\"limit\":{\"type\":\"integer\",\"description\":\"Maximum items returned in this page.\"},\"page\":{\"type\":\"integer\",\"description\":\"One-based page number alias.\"},\"page_size\":{\"type\":\"integer\",\"description\":\"Page size alias for limit.\"}";

    if (name == "process.list" || name == "debug.events" || name == "debug.breakpoint.list" ||
        name == "debug.hwbreakpoint.list" || name == "debug.membreakpoint.list" ||
        name == "watch.list" || name == "patch.list" || name == "plugin.list")
        return schema(page, "");
    if (name == "process.detach" || name == "process.status" ||
        name == "debug.run" || name == "debug.step_into" || name == "debug.step_over" ||
        name == "debug.run_until_return" || name == "debug.terminate" || name == "debug.detach" ||
        name == "debug.status" || name == "watch.refresh" || name == "watch.clear" ||
        name == "tools/list" || name == "tools/list_full")
        return schema("", "");
    if (name == "process.attach" || name == "module.list" || name == "thread.list" || name == "memory.regions" ||
        name == "debug.attach" || name == "debug.pause")
    {
        if (name == "module.list" || name == "thread.list" || name == "memory.regions")
            return schema((std::string(pid) + "," + page).c_str(), "\"pid\"");
        return schema(pid, "\"pid\"");
    }
    if (name == "window.list")
        return schema((std::string(pid) + "," + page).c_str(), "");
    if (name == "thread.suspend" || name == "thread.resume")
        return schema(tid, "\"tid\"");
    if (name == "thread.suspend_all" || name == "thread.resume_all")
        return schema(pid, "\"pid\"");
    if (name == "module.imports" || name == "module.exports")
        return schema((std::string(pid) + "," + base + "," + page).c_str(), "\"pid\",\"base\"");
    if (name == "memory.read")
        return schema((std::string(pid) + "," + address + "," + size).c_str(), "\"pid\",\"address\",\"size\"");
    if (name == "memory.structure")
        return schema((std::string(pid) + "," + address + "," + size + ",\"stride\":{\"type\":\"integer\",\"description\":\"Bytes per row.\"}").c_str(), "\"pid\",\"address\",\"size\"");
    if (name == "memory.write")
        return schema((std::string(pid) + "," + address + "," + bytes).c_str(), "\"pid\",\"address\",\"bytes\"");
    if (name == "memory.fill")
        return schema((std::string(pid) + "," + address + "," + size + ",\"pattern\":{\"type\":\"string\",\"description\":\"Hex byte pattern repeated across the range.\"},\"bytes\":{\"type\":\"string\",\"description\":\"Alias for pattern.\"}").c_str(), "\"pid\",\"address\",\"size\",\"pattern\"");
    if (name == "memory.copy")
        return schema((std::string(pid) + ",\"source\":{\"type\":\"string\",\"description\":\"Source hex address.\"},\"target\":{\"type\":\"string\",\"description\":\"Target hex address.\"},\"destination\":{\"type\":\"string\",\"description\":\"Alias for target.\"}," + size).c_str(), "\"pid\",\"source\",\"target\",\"size\"");
    if (name == "memory.protect")
        return schema((std::string(pid) + "," + address + "," + size + ",\"protect\":{\"type\":\"string\",\"description\":\"Protection such as R, RW, X, XR, XRW, or PAGE_* name.\"}").c_str(), "\"pid\",\"address\",\"size\",\"protect\"");
    if (name == "memory.alloc")
        return schema((std::string(pid) + "," + size + ",\"protect\":{\"type\":\"string\",\"description\":\"Optional protection such as RW, XR, or XRW. Defaults to RW.\"}").c_str(), "\"pid\",\"size\"");
    if (name == "memory.free")
        return schema((std::string(pid) + "," + address).c_str(), "\"pid\",\"address\"");
    if (name == "memory.scan.start")
        return schema((std::string(pid) + ",\"type\":{\"type\":\"string\",\"description\":\"int8,int16,int32,int64,float,double,string,aob,unknown_int8,unknown_int16,unknown_int32,unknown_int64,unknown_float,unknown_double.\"},\"value\":{\"type\":\"string\",\"description\":\"Scan value or AOB pattern. Omit for unknown_* scans.\"},\"start\":{\"type\":\"string\",\"description\":\"Optional hex start address for bounded scans.\"},\"address\":{\"type\":\"string\",\"description\":\"Alias for start.\"},\"size\":{\"type\":\"integer\",\"description\":\"Optional byte size for bounded scans.\"},\"max_results\":{\"type\":\"integer\",\"description\":\"Maximum result count.\"},\"limit\":{\"type\":\"integer\",\"description\":\"Alias for max_results.\"}").c_str(), "\"pid\",\"type\"");
    if (name == "memory.scan.next")
        return schema((std::string("\"filter\":{\"type\":\"string\",\"description\":\"equal,changed,unchanged,increased,decreased.\"},\"value\":{\"type\":\"string\",\"description\":\"Optional new comparison value.\"},\"max_results\":{\"type\":\"integer\",\"description\":\"Maximum retained result count.\"},") + page).c_str(), "\"filter\"");
    if (name == "memory.scan.write")
        return schema("\"index\":{\"type\":\"integer\",\"description\":\"Result index in the active MCP scan result list.\"},\"value\":{\"type\":\"string\",\"description\":\"New value using the active scan type.\"}", "\"index\",\"value\"");
    if (name == "memory.strings")
        return schema((std::string(pid) + ",\"min_length\":{\"type\":\"integer\",\"description\":\"Minimum printable character count.\"},\"filter\":{\"type\":\"string\",\"description\":\"Optional case-sensitive substring filter.\"},\"max_results\":{\"type\":\"integer\",\"description\":\"Maximum result count.\"},\"limit\":{\"type\":\"integer\",\"description\":\"Alias for max_results.\"},\"start\":{\"type\":\"string\",\"description\":\"Optional hex start address for bounded string scan.\"},\"address\":{\"type\":\"string\",\"description\":\"Alias for start.\"},\"size\":{\"type\":\"integer\",\"description\":\"Optional byte size for bounded string scan.\"},\"max_bytes\":{\"type\":\"integer\",\"description\":\"Maximum bytes to read before returning partial results.\"},\"timeout_ms\":{\"type\":\"integer\",\"description\":\"Maximum scan time in milliseconds before returning partial results.\"}").c_str(), "\"pid\"");
    if (name == "memory.scan.export" || name == "watch.export")
        return schema(path, "\"path\"");
    if (name == "watch.add")
        return schema((std::string(address) + "," + size).c_str(), "\"address\",\"size\"");
    if (name == "watch.write")
        return schema((std::string(address) + "," + bytes + ",\"value\":{\"type\":\"string\",\"description\":\"Alias for bytes.\"}").c_str(), "\"address\",\"bytes\"");
    if (name == "watch.freeze")
        return schema((std::string(address) + ",\"frozen\":{\"type\":\"boolean\",\"description\":\"true to freeze, false to unfreeze.\"}").c_str(), "\"address\",\"frozen\"");
    if (name == "watch.remove")
        return schema(address, "\"address\"");
    if (name == "patch.revert")
        return schema("\"index\":{\"type\":\"integer\",\"description\":\"Patch record index from patch.list.\"}", "\"index\"");
    if (name == "script.run")
        return schema("\"script\":{\"type\":\"string\",\"description\":\"One MCP command per line.\"},\"text\":{\"type\":\"string\",\"description\":\"Alias for script.\"}", "\"script\"");
    if (name == "plugin.list")
        return schema("", "");
    if (name == "plugin.run")
        return schema("\"name\":{\"type\":\"string\",\"description\":\"Plugin name or .ldt filename.\"}", "\"name\"");
    if (name == "plugin.native_load")
        return schema(path, "\"path\"");
    if (name == "plugin.native_unload")
        return schema("\"name\":{\"type\":\"string\",\"description\":\"Loaded native plugin name or DLL filename.\"}", "\"name\"");
    if (name == "memory.pointer_scan")
        return schema((std::string(pid) + "," + target + ",\"width\":{\"type\":\"integer\",\"description\":\"Pointer width, 4 or 8.\"},\"max_results\":{\"type\":\"integer\",\"description\":\"Maximum result count.\"},\"limit\":{\"type\":\"integer\",\"description\":\"Alias for max_results.\"}").c_str(), "\"pid\",\"target\"");
    if (name == "memory.pointer_scan_multi")
        return schema((std::string(pid) + "," + target + ",\"depth\":{\"type\":\"integer\",\"description\":\"Maximum pointer depth.\"},\"width\":{\"type\":\"integer\",\"description\":\"Pointer width, 4 or 8.\"},\"max_results\":{\"type\":\"integer\",\"description\":\"Maximum result count.\"},\"limit\":{\"type\":\"integer\",\"description\":\"Alias for max_results.\"}").c_str(), "\"pid\",\"target\"");
    if (name == "debug.launch")
        return schema("\"command\":{\"type\":\"string\",\"description\":\"Command line to launch under debugger.\"}", "\"command\"");
    if (name == "debug.inject_dll")
        return schema((std::string(pid) + "," + path + ",\"dll_path\":{\"type\":\"string\",\"description\":\"Alias for path.\"}").c_str(), "\"pid\",\"path\"");
    if (name == "debug.disassemble")
        return schema((std::string(pid) + "," + address + "," + size + ",\"count\":{\"type\":\"integer\",\"description\":\"Maximum instruction count.\"}").c_str(), "\"pid\",\"address\"");
    if (name == "debug.search_disasm")
        return schema((std::string(pid) + "," + address + "," + size + ",\"query\":{\"type\":\"string\",\"description\":\"Text to search in decoded instruction text.\"}").c_str(), "\"pid\",\"address\",\"query\"");
    if (name == "thread.context")
        return schema((std::string(pid) + "," + tid).c_str(), "\"pid\",\"tid\"");
    if (name == "debug.callstack" || name == "debug.seh")
        return schema((std::string(pid) + "," + tid + "," + page).c_str(), "\"pid\",\"tid\"");
    if (name == "thread.set_context")
        return schema((std::string(pid) + "," + tid + ",\"register\":{\"type\":\"string\",\"description\":\"Register name such as ip, sp, ax, rax, eip, or flags.\"},\"reg\":{\"type\":\"string\",\"description\":\"Alias for register.\"},\"value\":{\"type\":\"string\",\"description\":\"New register value as hex.\"}").c_str(), "\"pid\",\"tid\",\"register\",\"value\"");
    if (name == "debug.exception_table")
        return schema((std::string(pid) + "," + base + "," + page).c_str(), "\"pid\",\"base\"");
    if (name == "debug.breakpoint.set" || name == "debug.breakpoint.remove" || name == "debug.breakpoint.enable" || name == "debug.breakpoint.disable" ||
        name == "debug.hwbreakpoint.remove" || name == "debug.hwbreakpoint.enable" || name == "debug.hwbreakpoint.disable" ||
        name == "debug.membreakpoint.remove" || name == "debug.membreakpoint.enable" || name == "debug.membreakpoint.disable")
        return schema((std::string(pid) + "," + address).c_str(), "\"pid\",\"address\"");
    if (name == "debug.breakpoint.policy")
        return schema((std::string(pid) + "," + address + ",\"break_on_hit\":{\"type\":\"boolean\",\"description\":\"true to pause on hit, false to log and continue.\"}").c_str(), "\"pid\",\"address\",\"break_on_hit\"");
    if (name == "debug.breakpoint.hit_condition")
        return schema((std::string(pid) + "," + address + ",\"count\":{\"type\":\"integer\",\"description\":\"0 disables the hit-count condition; N pauses on hit N and later.\"},\"hit_condition\":{\"type\":\"integer\",\"description\":\"Alias for count.\"}").c_str(), "\"pid\",\"address\",\"count\"");
    if (name == "debug.hwbreakpoint.set")
        return schema((std::string(pid) + "," + address + ",\"kind\":{\"type\":\"string\",\"description\":\"execute, write, or access.\"}," + size).c_str(), "\"pid\",\"address\"");
    if (name == "debug.membreakpoint.set")
        return schema((std::string(pid) + "," + address + "," + size + ",\"kind\":{\"type\":\"string\",\"description\":\"write or access.\"}").c_str(), "\"pid\",\"address\",\"size\"");
    if (name == "window.set_title")
        return schema((std::string(hwnd) + ",\"title\":{\"type\":\"string\",\"description\":\"New window title.\"}").c_str(), "\"hwnd\",\"title\"");
    if (name == "window.show" || name == "window.hide" || name == "window.minimize" || name == "window.restore" ||
        name == "window.enable" || name == "window.disable")
        return schema(hwnd, "\"hwnd\"");
    if (name == "window.set_position")
        return schema((std::string(hwnd) + ",\"x\":{\"type\":\"integer\"},\"y\":{\"type\":\"integer\"},\"w\":{\"type\":\"integer\"},\"h\":{\"type\":\"integer\"}").c_str(), "\"hwnd\",\"x\",\"y\",\"w\",\"h\"");
    if (name == "window.set_topmost")
        return schema((std::string(hwnd) + ",\"topmost\":{\"type\":\"boolean\",\"description\":\"true to make topmost, false to clear.\"}").c_str(), "\"hwnd\",\"topmost\"");
    if (name == "window.set_alpha")
        return schema((std::string(hwnd) + ",\"alpha\":{\"type\":\"integer\",\"description\":\"Layered window opacity from 0 to 255.\"}").c_str(), "\"hwnd\",\"alpha\"");
    if (name == "window.set_style" || name == "window.set_exstyle")
        return schema((std::string(hwnd) + ",\"value\":{\"type\":\"string\",\"description\":\"New style value as hex.\"},\"style\":{\"type\":\"string\",\"description\":\"Alias for value.\"}").c_str(), "\"hwnd\",\"value\"");
    if (name == "dump.region")
        return schema((std::string(pid) + "," + address + "," + size + "," + path).c_str(), "\"pid\",\"address\",\"size\",\"path\"");
    if (name == "dump.module" || name == "dump.pe")
        return schema((std::string(pid) + "," + base + "," + path).c_str(), "\"pid\",\"base\",\"path\"");
    if (name == "dump.process")
        return schema((std::string(pid) + "," + path).c_str(), "\"pid\",\"path\"");
    if (name == "dump.minidump")
        return schema((std::string(pid) + "," + path + ",\"type\":{\"type\":\"string\",\"description\":\"normal or full.\"}").c_str(), "\"pid\",\"path\"");
    return schema("", "");
}

std::string McpToolMetadataJson(const McpPage* page)
{
    struct ToolMeta
    {
        const char* name;
        const char* description;
        bool mutating;
    };
    static const ToolMeta tools[] = {
        { "process.list", "List local processes.", false },
        { "process.attach", "Open a process handle for memory operations.", true },
        { "process.detach", "Close the MCP process handle.", true },
        { "process.status", "Show current MCP process attachment.", false },
        { "module.list", "List modules for a process.", false },
        { "module.imports", "List PE imports for a module.", false },
        { "module.exports", "List PE exports for a module.", false },
        { "thread.list", "List threads for a process.", false },
        { "thread.suspend", "Suspend a target thread.", true },
        { "thread.resume", "Resume a target thread.", true },
        { "thread.suspend_all", "Suspend all threads in a process except the current UI thread.", true },
        { "thread.resume_all", "Resume all threads in a process.", true },
        { "thread.context", "Read a thread register context snapshot.", false },
        { "thread.set_context", "Set a general-purpose/control register in a thread context.", true },
        { "memory.regions", "List committed memory regions.", false },
        { "memory.read", "Read process memory bytes.", false },
        { "memory.structure", "Read memory as structured rows.", false },
        { "memory.write", "Write process memory bytes.", true },
        { "memory.fill", "Fill a memory range with a repeated byte pattern.", true },
        { "memory.copy", "Copy bytes from one target-process address to another.", true },
        { "memory.protect", "Change memory protection.", true },
        { "memory.alloc", "Allocate memory in a target process.", true },
        { "memory.free", "Release a VirtualAllocEx allocation in a target process.", true },
        { "memory.scan.start", "Start a typed, string, AOB, or unknown-initial scan.", false },
        { "memory.scan.next", "Filter existing scan results.", false },
        { "memory.scan.write", "Write a new value to an active MCP scan result by index.", true },
        { "memory.scan.export", "Export current UI scan results to CSV.", true },
        { "memory.strings", "Extract ASCII and UTF-16 strings from readable process memory.", false },
        { "watch.list", "List watch entries.", false },
        { "watch.add", "Add a watch entry from the current MCP process.", true },
        { "watch.write", "Write bytes to a watched address and update the saved value.", true },
        { "watch.refresh", "Refresh watch values from the current MCP process.", false },
        { "watch.freeze", "Freeze or unfreeze a watch entry.", true },
        { "watch.remove", "Remove a watch entry.", true },
        { "watch.clear", "Clear all watch entries.", true },
        { "watch.export", "Export current UI watch list to CSV.", true },
        { "patch.list", "List memory write patch records.", false },
        { "patch.revert", "Restore old bytes for a patch record.", true },
        { "script.run", "Run a newline-delimited command script through the MCP command dispatcher.", true },
        { "plugin.list", "List .ldt command-script plugins and loaded native DLL plugins.", false },
        { "plugin.run", "Run a .ldt command-script plugin by name or filename.", true },
        { "plugin.native_load", "Load a native DLL plugin into the UI process.", true },
        { "plugin.native_unload", "Unload a loaded native DLL plugin by name or filename.", true },
        { "memory.pointer_scan", "Find one-level pointers to an address.", false },
        { "memory.pointer_scan_multi", "Find bounded multi-level pointer paths.", false },
        { "debug.launch", "Launch a process under the debugger.", true },
        { "debug.inject_dll", "Load a DLL into a target process with LoadLibraryW.", true },
        { "debug.attach", "Attach the debugger to a process.", true },
        { "debug.status", "Read current debugger session state.", false },
        { "debug.events", "List recent debugger event log entries.", false },
        { "debug.pause", "Break into a debuggee.", true },
        { "debug.run", "Continue a paused debuggee.", true },
        { "debug.step_into", "Single-step a paused debuggee.", true },
        { "debug.step_over", "Step over common call instructions.", true },
        { "debug.run_until_return", "Run until the current function returns.", true },
        { "debug.terminate", "Terminate the active debuggee process.", true },
        { "debug.disassemble", "Disassemble process memory at an address with the built-in decoder.", false },
        { "debug.search_disasm", "Search decoded instruction text in a bounded address range.", false },
        { "debug.callstack", "Collect call stack frames.", false },
        { "debug.seh", "Collect x86/WOW64 SEH chain frames.", false },
        { "debug.exception_table", "Collect x64 PE runtime function and unwind info entries for a module.", false },
        { "debug.detach", "Detach the debugger.", true },
        { "debug.breakpoint.list", "List software breakpoints.", false },
        { "debug.breakpoint.set", "Set a software breakpoint.", true },
        { "debug.breakpoint.remove", "Remove a software breakpoint.", true },
        { "debug.breakpoint.enable", "Enable a software breakpoint.", true },
        { "debug.breakpoint.disable", "Disable a software breakpoint without deleting it.", true },
        { "debug.breakpoint.policy", "Set whether a software breakpoint pauses or only logs on hit.", true },
        { "debug.breakpoint.hit_condition", "Set the software breakpoint hit-count condition.", true },
        { "debug.hwbreakpoint.list", "List hardware breakpoints.", false },
        { "debug.hwbreakpoint.set", "Set a hardware breakpoint.", true },
        { "debug.hwbreakpoint.remove", "Remove a hardware breakpoint.", true },
        { "debug.hwbreakpoint.enable", "Enable a hardware breakpoint.", true },
        { "debug.hwbreakpoint.disable", "Disable a hardware breakpoint without deleting it.", true },
        { "debug.membreakpoint.list", "List guard-page memory breakpoints.", false },
        { "debug.membreakpoint.set", "Set a guard-page memory breakpoint.", true },
        { "debug.membreakpoint.remove", "Remove a guard-page memory breakpoint.", true },
        { "debug.membreakpoint.enable", "Enable a guard-page memory breakpoint.", true },
        { "debug.membreakpoint.disable", "Disable a guard-page memory breakpoint without deleting it.", true },
        { "window.list", "List top-level and child windows.", false },
        { "window.set_title", "Set a window title.", true },
        { "window.show", "Show a window.", true },
        { "window.hide", "Hide a window.", true },
        { "window.minimize", "Minimize a window.", true },
        { "window.restore", "Restore a minimized or hidden window.", true },
        { "window.enable", "Enable a window for input.", true },
        { "window.disable", "Disable a window for input.", true },
        { "window.set_position", "Move or resize a window.", true },
        { "window.set_topmost", "Toggle window topmost state.", true },
        { "window.set_alpha", "Set layered window opacity from 0 to 255.", true },
        { "window.set_style", "Replace a window GWL_STYLE value.", true },
        { "window.set_exstyle", "Replace a window GWL_EXSTYLE value.", true },
        { "dump.region", "Dump a memory region to a file.", true },
        { "dump.module", "Dump a module memory image to a file.", true },
        { "dump.pe", "Rebuild and dump an in-memory PE image.", true },
        { "dump.process", "Dump readable process memory map.", true },
        { "dump.minidump", "Write a Windows MiniDump file with DbgHelp.", true },
    };

    std::ostringstream out;
    out << "{\"tools\":[";
    size_t returned = 0;
    size_t total = 0;
    bool first_tool = true;
    for (size_t i = 0; i < IM_ARRAYSIZE(tools); ++i)
    {
        const size_t index = total++;
        if (page && !McpPageContains(*page, index))
            continue;
        if (!first_tool)
            out << ",";
        first_tool = false;
        ++returned;
        const std::string public_name = McpPublicToolName(tools[i].name);
        out << "{\"name\":\"" << public_name
            << "\",\"description\":\"" << JsonEscape(tools[i].description)
            << "\",\"mutating\":" << (tools[i].mutating ? "true" : "false")
            << ",\"inputSchema\":" << McpInputSchemaJson(tools[i].name)
            << ",\"outputSchema\":" << McpOutputSchemaJson(tools[i].name) << "}";
    }
    out << "]";
    if (page)
        AppendMcpPageMeta(out, returned, total, *page);
    out << "}";
    return out.str();
}

std::string McpOutputSchemaJson(const char*)
{
    return "{\"type\":\"object\",\"description\":\"Tool returns a JSON object. Errors are returned as a JSON-RPC error or an object with an error property.\",\"additionalProperties\":true}";
}

bool IsMcpMutatingCommand(const std::string& verb)
{
    return verb == "process.attach"
        || verb == "process.detach"
        || verb == "memory.write"
        || verb == "memory.fill"
        || verb == "memory.copy"
        || verb == "memory.protect"
        || verb == "memory.alloc"
        || verb == "memory.free"
        || verb == "memory.scan.write"
        || verb == "memory.scan.export"
        || verb == "watch.export"
        || verb == "watch.add"
        || verb == "watch.write"
        || verb == "watch.freeze"
        || verb == "watch.remove"
        || verb == "watch.clear"
        || verb == "patch.revert"
        || verb == "script.run"
        || verb == "plugin.run"
        || verb == "plugin.native_load"
        || verb == "plugin.native_unload"
        || verb == "thread.suspend"
        || verb == "thread.resume"
        || verb == "thread.suspend_all"
        || verb == "thread.resume_all"
        || verb == "thread.set_context"
        || verb == "debug.launch"
        || verb == "debug.inject_dll"
        || verb == "debug.attach"
        || verb == "debug.pause"
        || verb == "debug.run"
        || verb == "debug.step_into"
        || verb == "debug.step_over"
        || verb == "debug.run_until_return"
        || verb == "debug.terminate"
        || verb == "debug.detach"
        || verb == "debug.breakpoint.set"
        || verb == "debug.breakpoint.remove"
        || verb == "debug.breakpoint.enable"
        || verb == "debug.breakpoint.disable"
        || verb == "debug.breakpoint.policy"
        || verb == "debug.breakpoint.hit_condition"
        || verb == "debug.hwbreakpoint.set"
        || verb == "debug.hwbreakpoint.remove"
        || verb == "debug.hwbreakpoint.enable"
        || verb == "debug.hwbreakpoint.disable"
        || verb == "debug.membreakpoint.set"
        || verb == "debug.membreakpoint.remove"
        || verb == "debug.membreakpoint.enable"
        || verb == "debug.membreakpoint.disable"
        || verb == "window.set_title"
        || verb == "window.show"
        || verb == "window.hide"
        || verb == "window.minimize"
        || verb == "window.restore"
        || verb == "window.enable"
        || verb == "window.disable"
        || verb == "window.set_position"
        || verb == "window.set_topmost"
        || verb == "window.set_alpha"
        || verb == "window.set_style"
        || verb == "window.set_exstyle"
        || verb == "dump.region"
        || verb == "dump.module"
        || verb == "dump.pe"
        || verb == "dump.process"
        || verb == "dump.minidump";
}

std::string RunCommandScript(const std::string& script)
{
    std::istringstream input(script);
    std::ostringstream output;
    std::string line;
    int line_number = 0;
    int executed = 0;
    while (std::getline(input, line))
    {
        ++line_number;
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || std::isspace(static_cast<unsigned char>(line.back()))))
            line.pop_back();
        size_t begin = 0;
        while (begin < line.size() && std::isspace(static_cast<unsigned char>(line[begin])))
            ++begin;
        if (begin > 0)
            line.erase(0, begin);
        if (line.empty() || line[0] == '#')
            continue;

        std::string result = HandleMcpCommand(line);
        while (!result.empty() && (result.back() == '\n' || result.back() == '\r'))
            result.pop_back();
        output << "line " << line_number << ": " << result << "\n";
        ++executed;
    }
    output << "script completed: " << executed << " command(s)\n";
    return output.str();
}

std::string HandleMcpCommand(const std::string& command)
{
    const size_t first = command.find_first_not_of(" \t\r\n");
    if (first != std::string::npos && command[first] == '{')
        return HandleMcpJsonRpc(command);

    std::stringstream input(command);
    std::string verb;
    input >> verb;

    if (verb == "tools/list")
        return McpToolNamesJson() + "\n";
    if (verb == "tools/list_full")
    {
        const McpPage page = ParseMcpPageArgs(input, 1000, 1000);
        return McpToolMetadataJson(&page) + "\n";
    }

    if (IsMcpMutatingCommand(verb) && !g_mcp_allow_mutations.load())
        return "{\"error\":\"MCP mutating operations are disabled in the UI\"}\n";

    if (verb == "process.list")
    {
        const McpPage page = ParseMcpPageArgs(input);
        std::ostringstream out;
        out << "{\"processes\":[";
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        bool first = true;
        size_t total = 0;
        size_t returned = 0;
        if (snapshot != INVALID_HANDLE_VALUE)
        {
            PROCESSENTRY32W entry = {};
            entry.dwSize = sizeof(entry);
            if (Process32FirstW(snapshot, &entry))
            {
                do
                {
                    const size_t index = total++;
                    if (!McpPageContains(page, index))
                        continue;
                    if (!first)
                        out << ",";
                    first = false;
                    ++returned;
                    DWORD session_id = 0;
                    ProcessIdToSessionId(entry.th32ProcessID, &session_id);
                    std::string arch = "?";
                    std::string path;
                    std::string integrity = "?";
                    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID);
                    if (process)
                    {
                        USHORT process_machine = 0;
                        USHORT native_machine = 0;
                        if (IsWow64Process2(process, &process_machine, &native_machine))
                            arch = process_machine == IMAGE_FILE_MACHINE_I386 ? "x86" : "x64";
                        wchar_t image_path[MAX_PATH] = {};
                        DWORD length = MAX_PATH;
                        if (QueryFullProcessImageNameW(process, 0, image_path, &length))
                            path = WideToUtf8(image_path);
                        integrity = QueryProcessIntegrity(process);
                        CloseHandle(process);
                    }
                    out << "{\"pid\":" << entry.th32ProcessID
                        << ",\"session\":" << session_id
                        << ",\"arch\":\"" << JsonEscape(arch)
                        << "\",\"integrity\":\"" << JsonEscape(integrity)
                        << "\",\"name\":\"" << JsonEscape(WideToUtf8(entry.szExeFile))
                        << "\",\"path\":\"" << JsonEscape(path) << "\"}";
                } while (Process32NextW(snapshot, &entry));
            }
            CloseHandle(snapshot);
        }
        out << "]";
        AppendMcpPageMeta(out, returned, total, page);
        out << "}\n";
        return out.str();
    }

    if (verb == "process.attach")
    {
        DWORD pid = 0;
        input >> pid;
        std::string message;
        if (!McpAttachProcess(pid, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"pid\":" + std::to_string(pid) + ",\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "process.detach")
    {
        std::string message;
        if (!McpDetachProcess(message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "process.status")
    {
        std::lock_guard<std::mutex> lock(g_mcp_process_mutex);
        std::ostringstream out;
        out << "{\"attached\":" << (g_mcp_process_handle ? "true" : "false")
            << ",\"pid\":" << g_mcp_attached_pid << "}\n";
        return out.str();
    }

    if (verb == "module.list")
    {
        DWORD pid = 0;
        input >> pid;
        const McpPage page = ParseMcpPageArgs(input);
        if (pid == 0)
            return "{\"error\":\"usage: module.list <pid>\"}\n";
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snapshot == INVALID_HANDLE_VALUE)
            return "{\"error\":\"CreateToolhelp32Snapshot modules failed\"}\n";

        std::ostringstream out;
        out << "{\"modules\":[";
        MODULEENTRY32W entry = {};
        entry.dwSize = sizeof(entry);
        bool first = true;
        size_t total = 0;
        size_t returned = 0;
        if (Module32FirstW(snapshot, &entry))
        {
            do
            {
                const size_t index = total++;
                if (!McpPageContains(page, index))
                    continue;
                if (!first)
                    out << ",";
                first = false;
                ++returned;
                out << "{\"base\":\"" << FormatHex(reinterpret_cast<uintptr_t>(entry.modBaseAddr))
                    << "\",\"size\":" << entry.modBaseSize
                    << ",\"name\":\"" << JsonEscape(WideToUtf8(entry.szModule))
                    << "\",\"path\":\"" << JsonEscape(WideToUtf8(entry.szExePath)) << "\"}";
            } while (Module32NextW(snapshot, &entry));
        }
        CloseHandle(snapshot);
        out << "]";
        AppendMcpPageMeta(out, returned, total, page);
        out << "}\n";
        return out.str();
    }

    if (verb == "module.imports")
    {
        DWORD pid = 0;
        std::string base_text;
        input >> pid >> base_text;
        const McpPage page = ParseMcpPageArgs(input);
        uintptr_t module_base = 0;
        if (pid == 0 || !ParseHexAddress(base_text.c_str(), module_base))
            return "{\"error\":\"usage: module.imports <pid> <module_base>\"}\n";
        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        std::vector<ImportEntryInfo> imports;
        std::string message;
        const bool ok = CollectModuleImports(process, module_base, imports, message);
        CloseHandle(process);
        if (!ok)
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        std::ostringstream out;
        out << "{\"imports\":[";
        size_t returned = 0;
        bool first_import = true;
        for (size_t i = 0; i < imports.size(); ++i)
        {
            if (!McpPageContains(page, i))
                continue;
            if (!first_import)
                out << ",";
            first_import = false;
            ++returned;
            out << "{\"dll\":\"" << JsonEscape(imports[i].dll)
                << "\",\"name\":\"" << JsonEscape(imports[i].name)
                << "\",\"ordinal\":" << imports[i].ordinal
                << ",\"by_ordinal\":" << (imports[i].by_ordinal ? "true" : "false")
                << ",\"thunk\":\"" << FormatHex(imports[i].thunk)
                << "\",\"address\":\"" << FormatHex(imports[i].address) << "\"}";
        }
        out << "]";
        AppendMcpPageMeta(out, returned, imports.size(), page);
        out << "}\n";
        return out.str();
    }

    if (verb == "module.exports")
    {
        DWORD pid = 0;
        std::string base_text;
        input >> pid >> base_text;
        const McpPage page = ParseMcpPageArgs(input);
        uintptr_t module_base = 0;
        if (pid == 0 || !ParseHexAddress(base_text.c_str(), module_base))
            return "{\"error\":\"usage: module.exports <pid> <module_base>\"}\n";
        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        std::vector<ExportEntryInfo> exports;
        std::string message;
        const bool ok = CollectModuleExports(process, module_base, exports, message);
        CloseHandle(process);
        if (!ok)
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        std::ostringstream out;
        out << "{\"exports\":[";
        size_t returned = 0;
        bool first_export = true;
        for (size_t i = 0; i < exports.size(); ++i)
        {
            if (!McpPageContains(page, i))
                continue;
            if (!first_export)
                out << ",";
            first_export = false;
            ++returned;
            out << "{\"name\":\"" << JsonEscape(exports[i].name)
                << "\",\"ordinal\":" << exports[i].ordinal
                << ",\"rva\":\"" << FormatHex(exports[i].rva)
                << "\",\"address\":\"" << FormatHex(exports[i].address)
                << "\",\"forwarded\":" << (exports[i].forwarded ? "true" : "false")
                << ",\"forwarder\":\"" << JsonEscape(exports[i].forwarder) << "\"}";
        }
        out << "]";
        AppendMcpPageMeta(out, returned, exports.size(), page);
        out << "}\n";
        return out.str();
    }

    if (verb == "memory.regions")
    {
        DWORD pid = 0;
        input >> pid;
        const McpPage page = ParseMcpPageArgs(input);
        if (pid == 0)
            return "{\"error\":\"usage: memory.regions <pid>\"}\n";

        HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";

        std::ostringstream out;
        out << "{\"regions\":[";
        bool first = true;
        size_t total = 0;
        size_t returned = 0;
        uintptr_t address = 0;
        MEMORY_BASIC_INFORMATION mbi = {};
        while (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == sizeof(mbi))
        {
            const uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
            const uintptr_t end = base + mbi.RegionSize;
            if (mbi.State == MEM_COMMIT)
            {
                const size_t index = total++;
                if (!McpPageContains(page, index))
                {
                    if (end <= address)
                        break;
                    address = end;
                    continue;
                }
                if (!first)
                    out << ",";
                first = false;
                ++returned;
                out << "{\"base\":\"" << FormatHex(base)
                    << "\",\"end\":\"" << FormatHex(end)
                    << "\",\"size\":" << static_cast<unsigned long long>(mbi.RegionSize)
                    << ",\"protect\":\"" << ProtectionToString(mbi.Protect)
                    << "\",\"state\":\"" << StateToString(mbi.State)
                    << "\",\"type\":\"" << TypeToString(mbi.Type) << "\"}";
            }
            if (end <= address)
                break;
            address = end;
        }
        CloseHandle(process);
        out << "]";
        AppendMcpPageMeta(out, returned, total, page);
        out << "}\n";
        return out.str();
    }

    if (verb == "memory.read")
    {
        DWORD pid = 0;
        std::string address_text;
        SIZE_T size = 0;
        input >> pid >> address_text >> size;
        uintptr_t address = 0;
        if (pid == 0 || size == 0 || size > 4096 || !ParseHexAddress(address_text.c_str(), address))
            return "{\"error\":\"usage: memory.read <pid> <hex_address> <size<=4096>\"}\n";

        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        std::vector<unsigned char> bytes(size);
        SIZE_T read = 0;
        const BOOL ok = ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), bytes.data(), bytes.size(), &read);
        CloseHandle(process);
        if (!ok)
            return "{\"error\":\"ReadProcessMemory failed\"}\n";

        std::ostringstream out;
        out << "{\"bytes\":\"";
        for (SIZE_T i = 0; i < read; ++i)
        {
            char hex[4];
            std::snprintf(hex, sizeof(hex), "%02X", bytes[i]);
            out << hex;
            if (i + 1 < read)
                out << " ";
        }
        out << "\"}\n";
        return out.str();
    }

    if (verb == "memory.structure")
    {
        DWORD pid = 0;
        std::string address_text;
        size_t size = 256;
        size_t stride = 8;
        input >> pid >> address_text >> size >> stride;
        uintptr_t address = 0;
        if (pid == 0 || !ParseHexAddress(address_text.c_str(), address))
            return "{\"error\":\"usage: memory.structure <pid> <hex_address> [size<=4096] [stride 1-64]\"}\n";
        size = std::clamp<size_t>(size, 16, 4096);
        stride = std::clamp<size_t>(stride, 1, 64);

        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        std::vector<unsigned char> bytes(size);
        SIZE_T read = 0;
        const BOOL ok = ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), bytes.data(), bytes.size(), &read);
        CloseHandle(process);
        if (!ok)
            return "{\"error\":\"ReadProcessMemory failed\"}\n";
        bytes.resize(read);

        std::ostringstream out;
        out << "{\"rows\":[";
        for (size_t offset = 0; offset < bytes.size(); offset += stride)
        {
            if (offset != 0)
                out << ",";
            const size_t count = std::min(stride, bytes.size() - offset);
            std::vector<unsigned char> row(bytes.begin() + static_cast<ptrdiff_t>(offset), bytes.begin() + static_cast<ptrdiff_t>(offset + count));
            out << StructureRowJson(address, offset, row);
        }
        out << "],\"count\":" << ((bytes.size() + stride - 1) / stride) << "}\n";
        return out.str();
    }

    if (verb == "memory.write")
    {
        DWORD pid = 0;
        std::string address_text;
        input >> pid >> address_text;
        std::string bytes_text;
        std::getline(input, bytes_text);
        uintptr_t address = 0;
        std::vector<unsigned char> bytes;
        if (pid == 0 || !ParseHexAddress(address_text.c_str(), address) || !ParseHexBytes(bytes_text.c_str(), bytes))
            return "{\"error\":\"usage: memory.write <pid> <hex_address> <hex bytes>\"}\n";

        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        std::vector<unsigned char> old_bytes(bytes.size());
        SIZE_T old_read = 0;
        ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), old_bytes.data(), old_bytes.size(), &old_read);
        old_bytes.resize(old_read);
        SIZE_T written = 0;
        const BOOL ok = WriteProcessMemory(process, reinterpret_cast<LPVOID>(address), bytes.data(), bytes.size(), &written);
        CloseHandle(process);
        if (!ok)
            return "{\"error\":\"WriteProcessMemory failed\"}\n";
        if (written == bytes.size())
            RecordPatch(pid, address, old_bytes, bytes);
        std::ostringstream out;
        out << "{\"ok\":true,\"written\":" << written
            << ",\"old\":\"" << FormatBytes(old_bytes)
            << "\",\"new\":\"" << FormatBytes(bytes) << "\"}\n";
        return out.str();
    }

    if (verb == "memory.fill")
    {
        DWORD pid = 0;
        std::string address_text;
        SIZE_T size = 0;
        input >> pid >> address_text >> size;
        std::string pattern_text;
        std::getline(input, pattern_text);
        uintptr_t address = 0;
        std::vector<unsigned char> pattern;
        if (pid == 0 || size == 0 || size > 1024ull * 1024ull || !ParseHexAddress(address_text.c_str(), address) || !ParseHexBytes(pattern_text.c_str(), pattern) || pattern.empty())
            return "{\"error\":\"usage: memory.fill <pid> <hex_address> <size<=1048576> <hex pattern>\"}\n";

        std::vector<unsigned char> bytes(size);
        for (SIZE_T i = 0; i < size; ++i)
            bytes[i] = pattern[i % pattern.size()];

        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        std::vector<unsigned char> old_bytes(bytes.size());
        SIZE_T old_read = 0;
        ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), old_bytes.data(), old_bytes.size(), &old_read);
        old_bytes.resize(old_read);
        SIZE_T written = 0;
        const BOOL ok = WriteProcessMemory(process, reinterpret_cast<LPVOID>(address), bytes.data(), bytes.size(), &written);
        CloseHandle(process);
        if (!ok)
            return "{\"error\":\"WriteProcessMemory fill failed\"}\n";
        if (written == bytes.size())
            RecordPatch(pid, address, old_bytes, bytes);
        return "{\"ok\":true,\"written\":" + std::to_string(static_cast<unsigned long long>(written)) + "}\n";
    }

    if (verb == "memory.copy")
    {
        DWORD pid = 0;
        std::string source_text;
        std::string target_text;
        SIZE_T size = 0;
        input >> pid >> source_text >> target_text >> size;
        uintptr_t source = 0;
        uintptr_t target = 0;
        if (pid == 0 || size == 0 || size > 1024ull * 1024ull || !ParseHexAddress(source_text.c_str(), source) || !ParseHexAddress(target_text.c_str(), target))
            return "{\"error\":\"usage: memory.copy <pid> <source_hex> <target_hex> <size<=1048576>\"}\n";

        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        std::vector<unsigned char> bytes(size);
        SIZE_T read = 0;
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(source), bytes.data(), bytes.size(), &read) || read == 0)
        {
            CloseHandle(process);
            return "{\"error\":\"ReadProcessMemory copy source failed\"}\n";
        }
        bytes.resize(read);
        std::vector<unsigned char> old_bytes(bytes.size());
        SIZE_T old_read = 0;
        ReadProcessMemory(process, reinterpret_cast<LPCVOID>(target), old_bytes.data(), old_bytes.size(), &old_read);
        old_bytes.resize(old_read);
        SIZE_T written = 0;
        const BOOL ok = WriteProcessMemory(process, reinterpret_cast<LPVOID>(target), bytes.data(), bytes.size(), &written);
        CloseHandle(process);
        if (!ok)
            return "{\"error\":\"WriteProcessMemory copy target failed\"}\n";
        if (written == bytes.size())
            RecordPatch(pid, target, old_bytes, bytes);
        return "{\"ok\":true,\"read\":" + std::to_string(static_cast<unsigned long long>(read)) + ",\"written\":" + std::to_string(static_cast<unsigned long long>(written)) + "}\n";
    }

    if (verb == "memory.protect")
    {
        DWORD pid = 0;
        std::string address_text;
        SIZE_T size = 0;
        std::string protect_text;
        input >> pid >> address_text >> size >> protect_text;
        uintptr_t address = 0;
        DWORD protect = 0;
        if (pid == 0 || size == 0 || !ParseHexAddress(address_text.c_str(), address) || !ParseProtectionName(protect_text, protect))
            return "{\"error\":\"usage: memory.protect <pid> <hex_address> <size> <NOACCESS|R|RW|X|XR|XRW>\"}\n";

        HANDLE process = OpenProcess(PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        DWORD old_protect = 0;
        const BOOL ok = VirtualProtectEx(process, reinterpret_cast<LPVOID>(address), size, protect, &old_protect);
        CloseHandle(process);
        if (!ok)
            return "{\"error\":\"VirtualProtectEx failed\"}\n";
        std::ostringstream out;
        out << "{\"ok\":true,\"old\":\"" << ProtectionToString(old_protect)
            << "\",\"new\":\"" << ProtectionToString(protect) << "\"}\n";
        return out.str();
    }

    if (verb == "memory.alloc")
    {
        DWORD pid = 0;
        SIZE_T size = 0;
        std::string protect_text = "RW";
        input >> pid >> size >> protect_text;
        DWORD protect = PAGE_READWRITE;
        if (pid == 0 || size == 0 || size > 64ull * 1024ull * 1024ull || !ParseProtectionName(protect_text, protect))
            return "{\"error\":\"usage: memory.alloc <pid> <size<=67108864> [NOACCESS|R|RW|X|XR|XRW]\"}\n";

        HANDLE process = OpenProcess(PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        LPVOID remote = VirtualAllocEx(process, nullptr, size, MEM_COMMIT | MEM_RESERVE, protect);
        CloseHandle(process);
        if (!remote)
            return "{\"error\":\"VirtualAllocEx failed\"}\n";
        std::ostringstream out;
        out << "{\"ok\":true,\"address\":\"" << FormatHex(reinterpret_cast<uintptr_t>(remote))
            << "\",\"size\":" << static_cast<unsigned long long>(size)
            << ",\"protect\":\"" << ProtectionToString(protect) << "\"}\n";
        return out.str();
    }

    if (verb == "memory.free")
    {
        DWORD pid = 0;
        std::string address_text;
        input >> pid >> address_text;
        uintptr_t address = 0;
        if (pid == 0 || !ParseHexAddress(address_text.c_str(), address))
            return "{\"error\":\"usage: memory.free <pid> <hex_address>\"}\n";

        HANDLE process = OpenProcess(PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        const BOOL ok = VirtualFreeEx(process, reinterpret_cast<LPVOID>(address), 0, MEM_RELEASE);
        CloseHandle(process);
        return ok ? "{\"ok\":true}\n" : "{\"error\":\"VirtualFreeEx failed\"}\n";
    }

    if (verb == "memory.scan.start" || verb == "memory.scan.range")
    {
        DWORD pid = 0;
        std::string type;
        std::string value;
        std::string range_start_text;
        SIZE_T range_size = 0;
        size_t max_results = 4096;
        if (verb == "memory.scan.range")
        {
            input >> pid >> type >> range_start_text >> range_size;
            ReadMcpToken(input, value);
        }
        else
        {
            input >> pid >> type;
            ReadMcpToken(input, value);
        }
        std::string max_text;
        if (ReadMcpToken(input, max_text) && !max_text.empty())
        {
            const size_t eq = max_text.find('=');
            if (eq != std::string::npos)
            {
                const std::string key = max_text.substr(0, eq);
                const std::string option_value = max_text.substr(eq + 1);
                if (key == "max_results" || key == "limit")
                    max_results = ParseSizeValue(option_value, max_results);
            }
            else
            {
                max_results = ParseSizeValue(max_text, max_results);
            }
        }
        if (pid == 0 || type.empty())
            return "{\"error\":\"usage: memory.scan.start <pid> <int8|int16|int32|int64|float|double|string|aob|unknown_int32...> [value] [start_hex] [size]\"}\n";
        max_results = std::clamp<size_t>(max_results, 1, 100000);

        uintptr_t bounded_start = 0;
        if (!range_start_text.empty() && !ParseHexAddress(range_start_text.c_str(), bounded_start))
            return "{\"error\":\"invalid bounded scan start address\"}\n";
        if (range_start_text.empty())
            range_size = 0;

        ToolState scan_state;
        scan_state.scan_value[0] = 0;
        std::snprintf(scan_state.scan_value, sizeof(scan_state.scan_value), "%s", value.c_str());
        bool unknown_initial = false;
        if (type == "int8") scan_state.scan_type = 0;
        else if (type == "int16") scan_state.scan_type = 1;
        else if (type == "int32") scan_state.scan_type = 2;
        else if (type == "int64") scan_state.scan_type = 3;
        else if (type == "float") scan_state.scan_type = 4;
        else if (type == "double") scan_state.scan_type = 5;
        else if (type == "string") scan_state.scan_type = 6;
        else if (type == "aob") scan_state.scan_type = 7;
        else if (type == "unknown_int8") { scan_state.scan_type = 0; unknown_initial = true; }
        else if (type == "unknown_int16") { scan_state.scan_type = 1; unknown_initial = true; }
        else if (type == "unknown_int32" || type == "unknown") { scan_state.scan_type = 2; unknown_initial = true; }
        else if (type == "unknown_int64") { scan_state.scan_type = 3; unknown_initial = true; }
        else if (type == "unknown_float") { scan_state.scan_type = 4; unknown_initial = true; }
        else if (type == "unknown_double") { scan_state.scan_type = 5; unknown_initial = true; }
        else return "{\"error\":\"unknown scan type\"}\n";

        BytePattern pattern;
        const size_t unknown_value_size = ScanValueSize(scan_state.scan_type);
        if (!unknown_initial && value.empty())
            return "{\"error\":\"scan value required for known-value scans\"}\n";
        if (!unknown_initial && !BuildScanBytePattern(scan_state, pattern))
            return "{\"error\":\"invalid scan pattern\"}\n";
        if (unknown_initial)
        {
            pattern.bytes.resize(unknown_value_size);
            pattern.mask.assign(unknown_value_size, true);
        }

        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";

        std::ostringstream out;
        out << "{\"results\":[";
        std::vector<ScanResult> session_results;
        bool first = true;
        size_t count = 0;
        constexpr SIZE_T kReadChunkBytes = 16ull * 1024ull * 1024ull;
        const bool bounded_scan = bounded_start != 0 && range_size != 0;
        const uintptr_t bounded_end = bounded_scan ? bounded_start + range_size : 0;
        uintptr_t address = bounded_scan ? bounded_start : 0;
        MEMORY_BASIC_INFORMATION mbi = {};
        const size_t pattern_size = unknown_initial ? unknown_value_size : pattern.bytes.size();
        while (count < max_results && VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == sizeof(mbi))
        {
            const uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
            const uintptr_t end = base + mbi.RegionSize;
            const uintptr_t read_begin = bounded_scan ? std::max(base, bounded_start) : base;
            const uintptr_t read_end = bounded_scan ? std::min(end, bounded_end) : end;
            const SIZE_T read_size = read_end > read_begin ? static_cast<SIZE_T>(read_end - read_begin) : 0;
            if (read_size != 0 && mbi.State == MEM_COMMIT && pattern_size != 0 && IsScannableProtect(mbi.Protect))
            {
                const uintptr_t scan_end = read_begin + read_size;
                for (uintptr_t chunk_base = read_begin; chunk_base < scan_end && count < max_results;)
                {
                    const uint64_t remaining = static_cast<uint64_t>(scan_end - chunk_base);
                    const SIZE_T scan_span = static_cast<SIZE_T>(std::min<uint64_t>(remaining, kReadChunkBytes));
                    const SIZE_T overlap = static_cast<SIZE_T>(std::min<uint64_t>(remaining > scan_span ? remaining - scan_span : 0, pattern_size > 0 ? pattern_size - 1 : 0));
                    std::vector<unsigned char> buffer(scan_span + overlap);
                    SIZE_T read = 0;
                    if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(chunk_base), buffer.data(), buffer.size(), &read) && read >= pattern_size)
                    {
                        buffer.resize(read);
                        if (unknown_initial)
                        {
                            const size_t max_start = std::min<size_t>(scan_span, buffer.size() - unknown_value_size + 1);
                            for (size_t i = 0; count < max_results && i + unknown_value_size <= buffer.size() && i < max_start; i += unknown_value_size)
                            {
                                if (!first) out << ",";
                                first = false;
                                const uintptr_t hit_address = chunk_base + i;
                                out << "\"" << FormatHex(hit_address) << "\"";
                                ScanResult result;
                                result.address = hit_address;
                                result.value.assign(buffer.begin() + static_cast<ptrdiff_t>(i), buffer.begin() + static_cast<ptrdiff_t>(i + unknown_value_size));
                                const size_t preview_size = std::min<size_t>(16, buffer.size() - i);
                                result.preview.assign(buffer.begin() + static_cast<ptrdiff_t>(i), buffer.begin() + static_cast<ptrdiff_t>(i + preview_size));
                                session_results.push_back(std::move(result));
                                ++count;
                            }
                        }
                        else
                        {
                            std::vector<ScanResult> chunk_results;
                            SearchBufferRangeToResultsFast(chunk_base, buffer, pattern, chunk_results, max_results - count, 0, std::min<size_t>(scan_span, buffer.size() - pattern.bytes.size() + 1));
                            for (ScanResult& hit : chunk_results)
                            {
                                if (!first) out << ",";
                                first = false;
                                out << "\"" << FormatHex(hit.address) << "\"";
                                session_results.push_back(std::move(hit));
                                ++count;
                            }
                        }
                    }
                    if (scan_end - chunk_base <= scan_span)
                        break;
                    chunk_base += scan_span;
                }
            }
            if (end <= address)
                break;
            if (bounded_scan && end >= bounded_end)
                break;
            address = end;
        }
        CloseHandle(process);
        {
            std::lock_guard<std::mutex> lock(g_mcp_scan_mutex);
            g_mcp_scan.pid = pid;
            g_mcp_scan.scan_type = scan_state.scan_type;
            g_mcp_scan.target_value = unknown_initial ? std::vector<unsigned char>() : pattern.bytes;
            g_mcp_scan.results = std::move(session_results);
        }
        out << "],\"count\":" << count << ",\"unknown_initial\":" << (unknown_initial ? "true" : "false") << "}\n";
        return out.str();
    }

    if (verb == "memory.scan.next")
    {
        std::string filter;
        input >> filter;
        std::string value;
        ReadMcpToken(input, value);
        size_t max_results = 4096;
        McpPage page;
        page.limit = 4096;
        std::vector<std::string> options;
        if (!value.empty() && value.find('=') != std::string::npos)
        {
            options.push_back(value);
            value.clear();
        }
        std::string option;
        while (ReadMcpToken(input, option))
            options.push_back(option);
        for (const std::string& option : options)
        {
            const size_t eq = option.find('=');
            if (eq == std::string::npos)
                continue;
            const std::string key = option.substr(0, eq);
            const std::string option_value = option.substr(eq + 1);
            if (key == "max_results" || key == "limit")
            {
                max_results = ParseSizeValue(option_value, max_results);
                page.limit = max_results;
            }
            else if (key == "offset")
                page.offset = ParseSizeValue(option_value, page.offset);
            else if (key == "page_size")
                page.limit = ParseSizeValue(option_value, page.limit);
            else if (key == "page")
            {
                const size_t page_number = ParseSizeValue(option_value, 0);
                if (page_number != 0)
                    page.offset = (page_number - 1) * page.limit;
            }
        }
        max_results = std::clamp<size_t>(std::max(max_results, page.offset + page.limit), 1, 100000);
        page.limit = std::clamp<size_t>(page.limit, 1, 100000);
        if (filter.empty())
            return "{\"error\":\"usage: memory.scan.next <equal|changed|unchanged|increased|decreased> [value]\"}\n";

        ToolState scan_state;
        {
            std::lock_guard<std::mutex> lock(g_mcp_scan_mutex);
            scan_state.scan_type = g_mcp_scan.scan_type;
        }
        if (filter == "equal") scan_state.scan_filter = 0;
        else if (filter == "changed") scan_state.scan_filter = 1;
        else if (filter == "unchanged") scan_state.scan_filter = 2;
        else if (filter == "increased") scan_state.scan_filter = 3;
        else if (filter == "decreased") scan_state.scan_filter = 4;
        else return "{\"error\":\"unknown scan filter\"}\n";

        std::vector<ScanResult> current_results;
        DWORD pid = 0;
        std::vector<unsigned char> target_value;
        {
            std::lock_guard<std::mutex> lock(g_mcp_scan_mutex);
            pid = g_mcp_scan.pid;
            current_results = g_mcp_scan.results;
            target_value = g_mcp_scan.target_value;
        }
        if (pid == 0 || current_results.empty())
            return "{\"error\":\"no active MCP scan results\"}\n";

        if (!value.empty())
        {
            std::snprintf(scan_state.scan_value, sizeof(scan_state.scan_value), "%s", value.c_str());
            if (!BuildScanPattern(scan_state, target_value))
                return "{\"error\":\"invalid scan value\"}\n";
        }
        if (filter == "equal" && target_value.empty())
            return "{\"error\":\"equal next scan requires a value after unknown-initial scan\"}\n";

        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";

        std::sort(current_results.begin(), current_results.end(), [](const ScanResult& lhs, const ScanResult& rhs) {
            return lhs.address < rhs.address;
        });
        std::vector<ScanResult> filtered;
        filtered.reserve(current_results.size());
        constexpr uintptr_t kNextReadChunkBytes = 4ull * 1024ull * 1024ull;
        size_t index = 0;
        while (index < current_results.size())
        {
            const ScanResult& first_result = current_results[index];
            const size_t first_value_size = first_result.value.size();
            if (first_value_size == 0)
            {
                ++index;
                continue;
            }

            MEMORY_BASIC_INFORMATION mbi = {};
            if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(first_result.address), &mbi, sizeof(mbi)) != sizeof(mbi) ||
                mbi.State != MEM_COMMIT || !IsScannableProtect(mbi.Protect))
            {
                ++index;
                continue;
            }

            const uintptr_t region_end = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
            const uintptr_t group_base = first_result.address;
            const uintptr_t group_limit = std::min<uintptr_t>(region_end, group_base + kNextReadChunkBytes);
            uintptr_t group_end = group_base + first_value_size;
            size_t group_last = index + 1;
            while (group_last < current_results.size())
            {
                const ScanResult& candidate = current_results[group_last];
                if (candidate.value.empty() || candidate.address >= group_limit)
                    break;
                group_end = std::max<uintptr_t>(group_end, candidate.address + candidate.value.size());
                ++group_last;
            }

            std::vector<unsigned char> buffer(static_cast<size_t>(group_end - group_base));
            SIZE_T read = 0;
            const bool block_read_ok = !buffer.empty() &&
                ReadProcessMemory(process, reinterpret_cast<LPCVOID>(group_base), buffer.data(), buffer.size(), &read) &&
                read != 0;
            if (block_read_ok)
                buffer.resize(read);

            for (size_t i = index; i < group_last && filtered.size() < max_results; ++i)
            {
                const ScanResult& old_result = current_results[i];
                std::vector<unsigned char> bytes(old_result.value.size());
                bool read_ok = false;
                if (block_read_ok)
                {
                    const size_t offset = static_cast<size_t>(old_result.address - group_base);
                    if (offset + bytes.size() <= buffer.size())
                    {
                        std::memcpy(bytes.data(), buffer.data() + offset, bytes.size());
                        read_ok = true;
                    }
                }
                if (!read_ok)
                {
                    SIZE_T single_read = 0;
                    read_ok = ReadProcessMemory(process, reinterpret_cast<LPCVOID>(old_result.address), bytes.data(), bytes.size(), &single_read) && single_read == bytes.size();
                }
                if (!read_ok || !ScanFilterMatches(scan_state, old_result.value, bytes, target_value))
                    continue;
                ScanResult next = old_result;
                next.value = std::move(bytes);
                next.preview = next.value;
                filtered.push_back(std::move(next));
            }
            if (filtered.size() >= max_results)
                break;
            index = group_last;
        }
        CloseHandle(process);

        {
            std::lock_guard<std::mutex> lock(g_mcp_scan_mutex);
            g_mcp_scan.target_value = target_value;
            g_mcp_scan.results = filtered;
        }

        std::ostringstream out;
        out << "{\"results\":[";
        size_t returned = 0;
        bool first_result = true;
        for (size_t i = 0; i < filtered.size(); ++i)
        {
            if (!McpPageContains(page, i))
                continue;
            if (!first_result)
                out << ",";
            first_result = false;
            out << "\"" << FormatHex(filtered[i].address) << "\"";
            ++returned;
        }
        out << "]";
        AppendMcpPageMeta(out, returned, filtered.size(), page);
        out << ",\"retained\":" << filtered.size() << "}\n";
        return out.str();
    }

    if (verb == "memory.scan.write")
    {
        size_t index = 0;
        input >> index;
        std::string value;
        std::getline(input, value);
        if (!value.empty() && value[0] == ' ')
            value.erase(value.begin());
        if (value.empty())
            return "{\"error\":\"usage: memory.scan.write <index> <value>\"}\n";

        DWORD pid = 0;
        int scan_type = 0;
        uintptr_t address = 0;
        {
            std::lock_guard<std::mutex> lock(g_mcp_scan_mutex);
            if (g_mcp_scan.pid == 0 || index >= g_mcp_scan.results.size())
                return "{\"error\":\"invalid active MCP scan result index\"}\n";
            pid = g_mcp_scan.pid;
            scan_type = g_mcp_scan.scan_type;
            address = g_mcp_scan.results[index].address;
        }

        ToolState scan_state;
        scan_state.scan_type = scan_type;
        std::snprintf(scan_state.scan_value, sizeof(scan_state.scan_value), "%s", value.c_str());
        std::vector<unsigned char> bytes;
        if (!BuildScanPattern(scan_state, bytes) || bytes.empty())
            return "{\"error\":\"invalid scan write value for active scan type\"}\n";

        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        std::vector<unsigned char> old_bytes(bytes.size());
        SIZE_T old_read = 0;
        ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), old_bytes.data(), old_bytes.size(), &old_read);
        old_bytes.resize(old_read);
        SIZE_T written = 0;
        const BOOL ok = WriteProcessMemory(process, reinterpret_cast<LPVOID>(address), bytes.data(), bytes.size(), &written);
        CloseHandle(process);
        if (!ok)
            return "{\"error\":\"WriteProcessMemory for scan result failed\"}\n";
        if (written == bytes.size())
            RecordPatch(pid, address, old_bytes, bytes);
        return "{\"ok\":true,\"address\":\"" + FormatHex(address) + "\",\"written\":" + std::to_string(static_cast<unsigned long long>(written)) + "}\n";
    }

    if (verb == "memory.strings")
    {
        DWORD pid = 0;
        int min_length = 4;
        std::string filter;
        size_t max_results = 4096;
        uintptr_t start_address = 0;
        uint64_t size_limit = 0;
        uint64_t max_bytes = 512ull * 1024ull * 1024ull;
        uint32_t timeout_ms = 12000;
        input >> pid;
        std::vector<std::string> tokens;
        std::string token;
        while (ReadMcpToken(input, token))
            tokens.push_back(token);

        size_t positional = 0;
        for (const std::string& token : tokens)
        {
            const size_t eq = token.find('=');
            std::string key;
            std::string value = token;
            if (eq != std::string::npos)
            {
                key = token.substr(0, eq);
                value = token.substr(eq + 1);
            }
            if (key == "start" || key == "address")
                start_address = static_cast<uintptr_t>(ParseUint64Value(value, start_address));
            else if (key == "size")
                size_limit = ParseUint64Value(value, size_limit);
            else if (key == "max_bytes")
                max_bytes = ParseUint64Value(value, max_bytes);
            else if (key == "timeout_ms")
                timeout_ms = static_cast<uint32_t>(std::clamp<uint64_t>(ParseUint64Value(value, timeout_ms), 100, 120000));
            else if (key == "max_results" || key == "limit")
                max_results = ParseSizeValue(value, max_results);
            else if (key == "min_length")
                min_length = static_cast<int>(ParseSizeValue(value, static_cast<size_t>(min_length)));
            else if (key == "filter")
                filter = value;
            else if (key.empty() && positional == 0)
                min_length = static_cast<int>(ParseSizeValue(value, static_cast<size_t>(min_length)));
            else if (key.empty() && positional == 1)
                filter = value;
            else if (key.empty() && positional == 2)
                max_results = ParseSizeValue(value, max_results);

            if (key.empty())
                ++positional;
        }
        if (pid == 0)
            return "{\"error\":\"usage: memory.strings <pid> [min_length] [filter] [max_results] [start=<hex>] [size=<bytes>] [max_bytes=<bytes>] [timeout_ms=<ms>]\"}\n";
        min_length = std::clamp(min_length, 1, 256);
        max_results = std::clamp<size_t>(max_results, 1, 20000);
        max_bytes = std::clamp<uint64_t>(max_bytes, 64ull * 1024ull, 8ull * 1024ull * 1024ull * 1024ull);
        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        std::vector<StringResult> strings;
        StringScanStats stats;
        ExtractStringsFromProcessRange(process, min_length, filter, strings, max_results, start_address, size_limit, max_bytes, timeout_ms, &stats);
        CloseHandle(process);

        std::ostringstream out;
        out << "{\"strings\":[";
        for (size_t i = 0; i < strings.size(); ++i)
        {
            if (i != 0)
                out << ",";
            out << "{\"address\":\"" << FormatHex(strings[i].address)
                << "\",\"type\":\"" << (strings[i].wide ? "utf16" : "ascii")
                << "\",\"text\":\"" << JsonEscape(strings[i].text) << "\"}";
        }
        out << "],\"count\":" << strings.size()
            << ",\"limit\":" << max_results
            << ",\"regions\":" << stats.regions
            << ",\"chunks\":" << stats.chunks
            << ",\"bytes_read\":" << stats.bytes_read
            << ",\"timed_out\":" << (stats.timed_out ? "true" : "false")
            << ",\"max_bytes_reached\":" << (stats.max_bytes_reached ? "true" : "false")
            << ",\"result_limit_reached\":" << (stats.result_limit_reached ? "true" : "false")
            << ",\"next_address\":\"" << FormatHex(stats.next_address) << "\"}\n";
        return out.str();
    }

    if (verb == "memory.pointer_scan")
    {
        DWORD pid = 0;
        std::string target_text;
        std::string width_text;
        size_t max_results = 4096;
        input >> pid >> target_text;
        std::vector<std::string> args;
        std::string token;
        while (ReadMcpToken(input, token))
            args.push_back(token);
        uintptr_t target = 0;
        if (pid == 0 || !ParseHexAddress(target_text.c_str(), target))
            return "{\"error\":\"usage: memory.pointer_scan <pid> <target_hex_address> [32|64] [max_results]\"}\n";
        bool pointer64 = sizeof(void*) == 8;
        size_t positional = 0;
        for (const std::string& arg : args)
        {
            const size_t eq = arg.find('=');
            std::string key;
            std::string value = arg;
            if (eq != std::string::npos)
            {
                key = arg.substr(0, eq);
                value = arg.substr(eq + 1);
            }
            if (key == "width" || (key.empty() && positional == 0 && (value == "32" || value == "64")))
            {
                if (value == "32")
                    pointer64 = false;
                else if (value == "64")
                    pointer64 = true;
            }
            else if (key == "max_results" || key == "limit" || key.empty())
            {
                max_results = ParseSizeValue(value, max_results);
            }
            if (key.empty())
                ++positional;
        }
        max_results = std::clamp<size_t>(max_results, 128, 100000);

        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        std::vector<ScanResult> results;
        PointerScanProcess(process, target, pointer64, results, max_results);
        CloseHandle(process);

        std::ostringstream out;
        out << "{\"width\":" << (pointer64 ? 8 : 4) << ",\"results\":[";
        for (size_t i = 0; i < results.size(); ++i)
        {
            if (i != 0)
                out << ",";
            out << "\"" << FormatHex(results[i].address) << "\"";
        }
        out << "],\"count\":" << results.size() << "}\n";
        return out.str();
    }

    if (verb == "thread.list")
    {
        DWORD pid = 0;
        input >> pid;
        const McpPage page = ParseMcpPageArgs(input);
        if (pid == 0)
            return "{\"error\":\"usage: thread.list <pid>\"}\n";

        std::vector<ThreadInfo> threads;
        std::string message;
        if (!EnumerateThreadsForPid(pid, threads, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        std::vector<ModuleInfo> modules;
        HANDLE module_snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (module_snapshot != INVALID_HANDLE_VALUE)
        {
            MODULEENTRY32W module_entry = {};
            module_entry.dwSize = sizeof(module_entry);
            if (Module32FirstW(module_snapshot, &module_entry))
            {
                do
                {
                    ModuleInfo module;
                    module.base = reinterpret_cast<uintptr_t>(module_entry.modBaseAddr);
                    module.size = module_entry.modBaseSize;
                    module.name = WideToUtf8(module_entry.szModule);
                    module.path = WideToUtf8(module_entry.szExePath);
                    modules.push_back(module);
                } while (Module32NextW(module_snapshot, &module_entry));
            }
            CloseHandle(module_snapshot);
        }

        std::ostringstream out;
        out << "{\"threads\":[";
        size_t returned = 0;
        bool first_thread = true;
        for (size_t i = 0; i < threads.size(); ++i)
        {
            if (!McpPageContains(page, i))
                continue;
            if (!first_thread)
                out << ",";
            first_thread = false;
            ++returned;
            out << "{\"tid\":" << threads[i].tid
                << ",\"pid\":" << threads[i].owner_pid
                << ",\"base_priority\":" << threads[i].base_priority
                << ",\"usage_count\":" << threads[i].usage_count
                << ",\"teb_address\":" << (threads[i].teb_address_known ? ("\"" + FormatHex(threads[i].teb_address) + "\"") : "null")
                << ",\"start_address\":" << (threads[i].start_address_known ? ("\"" + FormatHex(threads[i].start_address) + "\"") : "null")
                << ",\"start_module\":\"" << JsonEscape(threads[i].start_address_known ? ModuleNameForAddress(threads[i].start_address, modules) : "-") << "\""
                << "}";
        }
        out << "]";
        AppendMcpPageMeta(out, returned, threads.size(), page);
        out << "}\n";
        return out.str();
    }

    if (verb == "thread.suspend" || verb == "thread.resume")
    {
        DWORD tid = 0;
        input >> tid;
        if (tid == 0)
            return "{\"error\":\"usage: " + verb + " <tid>\"}\n";

        DWORD previous = 0;
        std::string message;
        const bool ok = verb == "thread.suspend"
            ? SuspendThreadById(tid, previous, message)
            : ResumeThreadById(tid, previous, message);
        if (!ok)
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        std::ostringstream out;
        out << "{\"ok\":true,\"previous_suspend_count\":" << previous
            << ",\"message\":\"" << JsonEscape(message) << "\"}\n";
        return out.str();
    }

    if (verb == "thread.suspend_all" || verb == "thread.resume_all")
    {
        DWORD pid = 0;
        input >> pid;
        if (pid == 0)
            return "{\"error\":\"usage: " + verb + " <pid>\"}\n";
        size_t changed = 0;
        std::string message;
        if (!SuspendOrResumeThreadsForPid(pid, verb == "thread.suspend_all", changed, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"changed\":" + std::to_string(changed) + ",\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "thread.context")
    {
        DWORD pid = 0;
        DWORD tid = 0;
        input >> pid >> tid;
        if (pid == 0 || tid == 0)
            return "{\"error\":\"usage: thread.context <pid> <tid>\"}\n";

        RegisterSnapshot snapshot;
        std::string message;
        if (!CollectThreadContext(pid, tid, snapshot, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";

        std::ostringstream out;
        out << "{\"tid\":" << tid
            << ",\"pid\":" << pid
            << ",\"arch\":\"" << (snapshot.is_x64 ? "x64" : "x86")
            << "\",\"ip\":\"" << FormatHex(static_cast<uintptr_t>(snapshot.ip))
            << "\",\"sp\":\"" << FormatHex(static_cast<uintptr_t>(snapshot.sp))
            << "\",\"bp\":\"" << FormatHex(static_cast<uintptr_t>(snapshot.bp))
            << "\",\"ax\":\"" << FormatHex(static_cast<uintptr_t>(snapshot.ax))
            << "\",\"bx\":\"" << FormatHex(static_cast<uintptr_t>(snapshot.bx))
            << "\",\"cx\":\"" << FormatHex(static_cast<uintptr_t>(snapshot.cx))
            << "\",\"dx\":\"" << FormatHex(static_cast<uintptr_t>(snapshot.dx))
            << "\",\"si\":\"" << FormatHex(static_cast<uintptr_t>(snapshot.si))
            << "\",\"di\":\"" << FormatHex(static_cast<uintptr_t>(snapshot.di))
            << "\",\"r8\":\"" << FormatHex(static_cast<uintptr_t>(snapshot.r8))
            << "\",\"r9\":\"" << FormatHex(static_cast<uintptr_t>(snapshot.r9))
            << "\",\"r10\":\"" << FormatHex(static_cast<uintptr_t>(snapshot.r10))
            << "\",\"r11\":\"" << FormatHex(static_cast<uintptr_t>(snapshot.r11))
            << "\",\"r12\":\"" << FormatHex(static_cast<uintptr_t>(snapshot.r12))
            << "\",\"r13\":\"" << FormatHex(static_cast<uintptr_t>(snapshot.r13))
            << "\",\"r14\":\"" << FormatHex(static_cast<uintptr_t>(snapshot.r14))
            << "\",\"r15\":\"" << FormatHex(static_cast<uintptr_t>(snapshot.r15))
            << "\",\"flags\":\"" << FormatHex(static_cast<uintptr_t>(snapshot.flags))
            << "\"}\n";
        return out.str();
    }

    if (verb == "thread.set_context")
    {
        DWORD pid = 0;
        DWORD tid = 0;
        std::string reg;
        std::string value_text;
        input >> pid >> tid >> reg >> value_text;
        uintptr_t value = 0;
        if (pid == 0 || tid == 0 || reg.empty() || !ParseHexAddress(value_text.c_str(), value))
            return "{\"error\":\"usage: thread.set_context <pid> <tid> <register> <hex_value>\"}\n";

        std::string message;
        if (!SetThreadRegisterValue(pid, tid, reg, value, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "script.run")
    {
        std::string script;
        std::getline(input, script, '\0');
        if (!script.empty() && script[0] == ' ')
            script.erase(script.begin());
        if (script.empty())
            return "{\"error\":\"usage: script.run <newline-delimited commands>\"}\n";
        std::string output = RunCommandScript(script);
        return "{\"ok\":true,\"output\":\"" + JsonEscape(output) + "\"}\n";
    }

    if (verb == "plugin.list")
    {
        const McpPage page = ParseMcpPageArgs(input);
        std::vector<ScriptPlugin> plugins;
        std::string message;
        if (!LoadScriptPlugins(plugins, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        std::ostringstream out;
        out << "{\"plugins\":[";
        size_t total = 0;
        size_t returned = 0;
        bool first_plugin = true;
        for (size_t i = 0; i < plugins.size(); ++i)
        {
            const size_t index = total++;
            if (!McpPageContains(page, index))
                continue;
            if (!first_plugin)
                out << ",";
            first_plugin = false;
            ++returned;
            out << "{\"name\":\"" << JsonEscape(plugins[i].name)
                << "\",\"path\":\"" << JsonEscape(plugins[i].path)
                << "\",\"kind\":\"script"
                << "\"}";
        }
        size_t native_count = 0;
        {
            std::lock_guard<std::mutex> lock(g_native_plugin_mutex);
            native_count = g_native_plugins.size();
            for (size_t i = 0; i < g_native_plugins.size(); ++i)
            {
                const size_t index = total++;
                if (!McpPageContains(page, index))
                    continue;
                if (!first_plugin)
                    out << ",";
                first_plugin = false;
                ++returned;
                out << "{\"name\":\"" << JsonEscape(g_native_plugins[i].name)
                    << "\",\"path\":\"" << JsonEscape(g_native_plugins[i].path)
                    << "\",\"kind\":\"native"
                    << "\",\"author\":\"" << JsonEscape(g_native_plugins[i].author)
                    << "\",\"description\":\"" << JsonEscape(g_native_plugins[i].description)
                    << "\"}";
            }
        }
        out << "]";
        AppendMcpPageMeta(out, returned, plugins.size() + native_count, page);
        out << "}\n";
        return out.str();
    }

    if (verb == "plugin.run")
    {
        std::string name;
        std::getline(input, name);
        if (!name.empty() && name[0] == ' ')
            name.erase(name.begin());
        if (name.empty())
            return "{\"error\":\"usage: plugin.run <name-or-file>\"}\n";
        std::vector<ScriptPlugin> plugins;
        std::string message;
        if (!LoadScriptPlugins(plugins, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        for (const ScriptPlugin& plugin : plugins)
        {
            if (plugin.name == name || FileNameFromPath(plugin.path) == name)
            {
                const std::string output = RunCommandScript(plugin.script);
                return "{\"ok\":true,\"name\":\"" + JsonEscape(plugin.name) + "\",\"output\":\"" + JsonEscape(output) + "\"}\n";
            }
        }
        return "{\"error\":\"plugin not found\"}\n";
    }

    if (verb == "plugin.native_load")
    {
        std::string path;
        std::getline(input, path);
        if (!path.empty() && path[0] == ' ')
            path.erase(path.begin());
        if (path.empty())
            return "{\"error\":\"usage: plugin.native_load <dll_path>\"}\n";
        std::string message;
        if (!LoadNativePluginPath(path, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "plugin.native_unload")
    {
        std::string name;
        std::getline(input, name);
        if (!name.empty() && name[0] == ' ')
            name.erase(name.begin());
        if (name.empty())
            return "{\"error\":\"usage: plugin.native_unload <name-or-file>\"}\n";
        std::string message;
        if (!UnloadNativePluginByName(name, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "memory.pointer_scan_multi")
    {
        DWORD pid = 0;
        std::string target_text;
        int depth = 3;
        size_t max_results = 4096;
        input >> pid >> target_text;
        std::vector<std::string> args;
        std::string token;
        while (ReadMcpToken(input, token))
            args.push_back(token);
        uintptr_t target = 0;
        if (pid == 0 || !ParseHexAddress(target_text.c_str(), target))
            return "{\"error\":\"usage: memory.pointer_scan_multi <pid> <target_hex_address> [depth 1-5] [32|64] [max_results]\"}\n";
        bool pointer64 = sizeof(void*) == 8;
        size_t positional = 0;
        for (const std::string& arg : args)
        {
            const size_t eq = arg.find('=');
            std::string key;
            std::string value = arg;
            if (eq != std::string::npos)
            {
                key = arg.substr(0, eq);
                value = arg.substr(eq + 1);
            }
            if (key == "depth" || (key.empty() && positional == 0))
            {
                depth = static_cast<int>(ParseSizeValue(value, static_cast<size_t>(depth)));
            }
            else if (key == "width" || (key.empty() && positional == 1 && (value == "32" || value == "64")))
            {
                if (value == "32")
                    pointer64 = false;
                else if (value == "64")
                    pointer64 = true;
            }
            else if (key == "max_results" || key == "limit" || key.empty())
            {
                max_results = ParseSizeValue(value, max_results);
            }
            if (key.empty())
                ++positional;
        }
        depth = std::max(1, std::min(depth, 5));
        max_results = std::clamp<size_t>(max_results, 128, 100000);

        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        std::vector<PointerPath> paths;
        PointerScanMultiLevel(process, target, pointer64, depth, paths, max_results);
        CloseHandle(process);

        std::ostringstream out;
        out << "{\"width\":" << (pointer64 ? 8 : 4) << ",\"max_depth\":" << depth << ",\"paths\":[";
        for (size_t i = 0; i < paths.size(); ++i)
        {
            if (i != 0)
                out << ",";
            out << "{\"base\":\"" << FormatHex(paths[i].base)
                << "\",\"depth\":" << paths[i].chain.size()
                << ",\"path\":\"" << JsonEscape(FormatPointerPath(paths[i])) << "\"}";
        }
        out << "],\"count\":" << paths.size() << "}\n";
        return out.str();
    }

    if (verb == "memory.scan.export")
    {
        std::string path = ReadMcpRest(input);
        if (path.empty())
            return "{\"error\":\"usage: memory.scan.export <path>\"}\n";
        size_t count = 0;
        if (!ExportScanResultsToCsv(path, count))
            return "{\"error\":\"scan export failed\"}\n";
        return "{\"ok\":true,\"count\":" + std::to_string(count) + "}\n";
    }

    if (verb == "watch.export")
    {
        std::string path = ReadMcpRest(input);
        if (path.empty())
            return "{\"error\":\"usage: watch.export <path>\"}\n";
        size_t count = 0;
        if (!ExportWatchListToCsv(path, count))
            return "{\"error\":\"watch export failed\"}\n";
        return "{\"ok\":true,\"count\":" + std::to_string(count) + "}\n";
    }

    if (verb == "watch.list")
    {
        const McpPage page = ParseMcpPageArgs(input);
        std::ostringstream out;
        out << "{\"watch\":[";
        size_t returned = 0;
        bool first_watch = true;
        for (size_t i = 0; i < g_watch_items.size(); ++i)
        {
            if (!McpPageContains(page, i))
                continue;
            if (!first_watch)
                out << ",";
            first_watch = false;
            ++returned;
            out << "{\"address\":\"" << FormatHex(g_watch_items[i].address)
                << "\",\"saved\":\"" << FormatBytes(g_watch_items[i].value, 64)
                << "\",\"current\":\"" << FormatBytes(g_watch_items[i].current, 64)
                << "\",\"frozen\":" << (g_watch_items[i].frozen ? "true" : "false") << "}";
        }
        out << "]";
        AppendMcpPageMeta(out, returned, g_watch_items.size(), page);
        out << "}\n";
        return out.str();
    }

    if (verb == "watch.add")
    {
        std::string address_text;
        size_t size = 4;
        input >> address_text >> size;
        uintptr_t address = 0;
        if (!ParseHexAddress(address_text.c_str(), address))
            return "{\"error\":\"usage: watch.add <hex_address> [size]\"}\n";
        std::string message;
        if (!McpAddWatch(address, size, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "watch.write")
    {
        std::string address_text;
        input >> address_text;
        std::string bytes_text;
        std::getline(input, bytes_text);
        uintptr_t address = 0;
        std::vector<unsigned char> bytes;
        if (!ParseHexAddress(address_text.c_str(), address) || !ParseHexBytes(bytes_text.c_str(), bytes) || bytes.empty())
            return "{\"error\":\"usage: watch.write <hex_address> <hex bytes>\"}\n";
        HANDLE process = nullptr;
        DWORD pid = 0;
        {
            std::lock_guard<std::mutex> lock(g_mcp_process_mutex);
            process = g_mcp_process_handle;
            pid = g_mcp_attached_pid;
        }
        if (!process)
            return "{\"error\":\"No MCP process attached\"}\n";

        std::vector<unsigned char> old_bytes(bytes.size());
        SIZE_T old_read = 0;
        ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), old_bytes.data(), old_bytes.size(), &old_read);
        old_bytes.resize(old_read);
        SIZE_T written = 0;
        const BOOL ok = WriteProcessMemory(process, reinterpret_cast<LPVOID>(address), bytes.data(), bytes.size(), &written);
        if (!ok)
            return "{\"error\":\"WriteProcessMemory for watch failed\"}\n";
        if (written == bytes.size())
            RecordPatch(pid, address, old_bytes, bytes);
        for (WatchItem& item : g_watch_items)
        {
            if (item.address == address)
            {
                item.value = bytes;
                item.current = bytes;
                break;
            }
        }
        return "{\"ok\":true,\"written\":" + std::to_string(static_cast<unsigned long long>(written)) + "}\n";
    }

    if (verb == "watch.refresh")
    {
        std::string message;
        if (!McpRefreshWatchList(message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "watch.freeze")
    {
        std::string address_text;
        std::string frozen_text;
        input >> address_text >> frozen_text;
        uintptr_t address = 0;
        if (!ParseHexAddress(address_text.c_str(), address) || frozen_text.empty())
            return "{\"error\":\"usage: watch.freeze <hex_address> <0|1|true|false>\"}\n";
        std::transform(frozen_text.begin(), frozen_text.end(), frozen_text.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        const bool frozen = frozen_text == "1" || frozen_text == "true" || frozen_text == "yes";
        std::string message;
        if (!McpSetWatchFrozen(address, frozen, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "watch.remove")
    {
        std::string address_text;
        input >> address_text;
        uintptr_t address = 0;
        if (!ParseHexAddress(address_text.c_str(), address))
            return "{\"error\":\"usage: watch.remove <hex_address>\"}\n";
        std::string message;
        if (!McpRemoveWatch(address, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "watch.clear")
    {
        const size_t count = g_watch_items.size();
        g_watch_items.clear();
        return "{\"ok\":true,\"count\":" + std::to_string(count) + "}\n";
    }

    if (verb == "patch.list")
    {
        const McpPage page = ParseMcpPageArgs(input);
        std::ostringstream out;
        out << "{\"patches\":[";
        size_t returned = 0;
        bool first_patch = true;
        for (size_t i = 0; i < g_patch_records.size(); ++i)
        {
            if (!McpPageContains(page, i))
                continue;
            if (!first_patch)
                out << ",";
            first_patch = false;
            ++returned;
            const PatchRecord& patch = g_patch_records[i];
            out << "{\"index\":" << i
                << ",\"pid\":" << patch.pid
                << ",\"address\":\"" << FormatHex(patch.address)
                << "\",\"old\":\"" << FormatBytes(patch.old_bytes, 64)
                << "\",\"new\":\"" << FormatBytes(patch.new_bytes, 64)
                << "\",\"reverted\":" << (patch.reverted ? "true" : "false") << "}";
        }
        out << "]";
        AppendMcpPageMeta(out, returned, g_patch_records.size(), page);
        out << "}\n";
        return out.str();
    }

    if (verb == "patch.revert")
    {
        size_t index = 0;
        input >> index;
        std::string message;
        if (!RevertPatchByIndex(index, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.attach")
    {
        DWORD pid = 0;
        input >> pid;
        std::string message;
        if (pid == 0)
            return "{\"error\":\"usage: debug.attach <pid>\"}\n";
        if (!StartDebugAttachPid(pid, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.launch")
    {
        std::string command_line;
        std::getline(input, command_line);
        if (!command_line.empty() && command_line[0] == ' ')
            command_line.erase(command_line.begin());
        DWORD pid = 0;
        std::string message;
        if (!StartDebugLaunchCommand(command_line, pid, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        std::ostringstream out;
        out << "{\"ok\":true,\"pid\":" << pid << ",\"message\":\"" << JsonEscape(message) << "\"}\n";
        return out.str();
    }

    if (verb == "debug.inject_dll")
    {
        DWORD pid = 0;
        input >> pid;
        std::string dll_path;
        std::getline(input, dll_path);
        if (!dll_path.empty() && dll_path[0] == ' ')
            dll_path.erase(dll_path.begin());
        if (pid == 0 || dll_path.empty())
            return "{\"error\":\"usage: debug.inject_dll <pid> <dll_path>\"}\n";
        DWORD exit_code = 0;
        std::string message;
        if (!InjectDllLoadLibraryPid(pid, dll_path, exit_code, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"exit_code\":" + std::to_string(exit_code) + ",\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.status")
    {
        const bool running = g_debug_running.load();
        const bool attached = g_debug_attached.load();
        const bool paused = g_debug_paused.load();
        const DWORD pid = g_debug_pid.load();
        const DWORD paused_tid = g_debug_paused_tid.load();
        const uint64_t current_ip = g_debug_current_ip.load();

        size_t software_count = 0;
        size_t hardware_count = 0;
        size_t memory_count = 0;
        {
            std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
            software_count = g_software_breakpoints.size();
            hardware_count = g_hardware_breakpoints.size();
            memory_count = g_memory_breakpoints.size();
        }

        std::ostringstream out;
        out << "{\"running\":" << (running ? "true" : "false")
            << ",\"attached\":" << (attached ? "true" : "false")
            << ",\"paused\":" << (paused ? "true" : "false")
            << ",\"pid\":" << pid
            << ",\"paused_tid\":" << paused_tid
            << ",\"current_ip\":\"" << FormatHex(static_cast<uintptr_t>(current_ip))
            << "\",\"breakpoints\":{\"software\":" << software_count
            << ",\"hardware\":" << hardware_count
            << ",\"memory\":" << memory_count << "}}\n";
        return out.str();
    }

    if (verb == "debug.events")
    {
        const McpPage page = ParseMcpPageArgs(input, 100, 1000);
        std::vector<std::string> events;
        {
            std::lock_guard<std::mutex> lock(g_debug_log_mutex);
            events = g_debug_event_history;
            events.insert(events.end(), g_debug_log_queue.begin(), g_debug_log_queue.end());
        }

        std::ostringstream out;
        out << "{\"events\":[";
        size_t returned = 0;
        bool first_event = true;
        for (size_t i = 0; i < events.size(); ++i)
        {
            if (!McpPageContains(page, i))
                continue;
            if (!first_event)
                out << ",";
            first_event = false;
            ++returned;
            out << "{\"index\":" << i << ",\"text\":\"" << JsonEscape(events[i]) << "\"}";
        }
        out << "]";
        AppendMcpPageMeta(out, returned, events.size(), page);
        out << "}\n";
        return out.str();
    }

    if (verb == "debug.pause")
    {
        DWORD pid = 0;
        input >> pid;
        if (pid == 0)
            pid = g_debug_pid.load();
        std::string message;
        if (!PauseDebuggeePid(pid, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.run")
    {
        std::string message;
        if (!ContinueDebuggeeSession(message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.step_into")
    {
        std::string message;
        if (!StepIntoDebuggeeSession(message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.step_over")
    {
        std::string message;
        if (!StepOverDebuggeeSession(message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.run_until_return")
    {
        std::string message;
        if (!RunUntilReturnDebuggeeSession(message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.terminate")
    {
        std::string message;
        if (!TerminateDebuggeeSession(message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.disassemble")
    {
        DWORD pid = 0;
        std::string address_text;
        size_t byte_count = 256;
        size_t instruction_count = 64;
        input >> pid >> address_text >> byte_count >> instruction_count;
        uintptr_t address = 0;
        if (pid == 0 || !ParseHexAddress(address_text.c_str(), address))
            return "{\"error\":\"usage: debug.disassemble <pid> <hex_address> [bytes<=4096] [count<=512]\"}\n";
        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        std::vector<DecodedInstruction> instructions;
        std::string message;
        const bool ok = DisassembleProcessMemory(process, address, byte_count, instruction_count, instructions, message);
        CloseHandle(process);
        if (!ok)
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        std::ostringstream out;
        out << "{\"instructions\":[";
        for (size_t i = 0; i < instructions.size(); ++i)
        {
            if (i != 0)
                out << ",";
            out << "{\"address\":\"" << FormatHex(instructions[i].address)
                << "\",\"bytes\":\"" << FormatBytes(instructions[i].bytes, 16)
                << "\",\"text\":\"" << JsonEscape(instructions[i].text) << "\"}";
        }
        out << "],\"count\":" << instructions.size() << "}\n";
        return out.str();
    }

    if (verb == "debug.search_disasm")
    {
        DWORD pid = 0;
        std::string address_text;
        size_t byte_count = 1024;
        input >> pid >> address_text;
        std::string rest;
        std::getline(input, rest);
        if (!rest.empty() && rest[0] == ' ')
            rest.erase(rest.begin());
        std::string query = rest;
        std::istringstream rest_stream(rest);
        size_t parsed_size = 0;
        if (rest_stream >> parsed_size)
        {
            std::string after_size;
            std::getline(rest_stream, after_size);
            if (!after_size.empty() && after_size[0] == ' ')
                after_size.erase(after_size.begin());
            if (!after_size.empty())
            {
                byte_count = parsed_size;
                query = after_size;
            }
        }
        uintptr_t address = 0;
        if (pid == 0 || query.empty() || !ParseHexAddress(address_text.c_str(), address))
            return "{\"error\":\"usage: debug.search_disasm <pid> <hex_address> [bytes<=4096] <query>\"}\n";
        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        std::vector<DecodedInstruction> instructions;
        std::string message;
        const bool ok = DisassembleProcessMemory(process, address, byte_count, 512, instructions, message);
        CloseHandle(process);
        if (!ok)
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        std::string query_lower = query;
        std::transform(query_lower.begin(), query_lower.end(), query_lower.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        std::ostringstream out;
        out << "{\"matches\":[";
        size_t count = 0;
        for (const DecodedInstruction& instruction : instructions)
        {
            std::string text_lower = instruction.text;
            std::transform(text_lower.begin(), text_lower.end(), text_lower.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
            if (text_lower.find(query_lower) == std::string::npos)
                continue;
            if (count != 0)
                out << ",";
            out << "{\"address\":\"" << FormatHex(instruction.address)
                << "\",\"bytes\":\"" << FormatBytes(instruction.bytes, 16)
                << "\",\"text\":\"" << JsonEscape(instruction.text) << "\"}";
            ++count;
        }
        out << "],\"count\":" << count << "}\n";
        return out.str();
    }

    if (verb == "debug.callstack")
    {
        DWORD pid = 0;
        DWORD tid = 0;
        input >> pid >> tid;
        const McpPage page = ParseMcpPageArgs(input);
        if (pid == 0 || tid == 0)
            return "{\"error\":\"usage: debug.callstack <pid> <tid>\"}\n";
        HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        std::vector<CallStackFrame> frames;
        std::string message;
        const bool ok = CollectCallStack(process, tid, frames, message);
        CloseHandle(process);
        if (!ok)
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";

        std::ostringstream out;
        out << "{\"frames\":[";
        size_t returned = 0;
        bool first_frame = true;
        for (size_t i = 0; i < frames.size(); ++i)
        {
            if (!McpPageContains(page, i))
                continue;
            if (!first_frame)
                out << ",";
            first_frame = false;
            out << "{\"pc\":\"" << FormatHex(static_cast<uintptr_t>(frames[i].pc))
                << "\",\"sp\":\"" << FormatHex(static_cast<uintptr_t>(frames[i].sp))
                << "\",\"frame\":\"" << FormatHex(static_cast<uintptr_t>(frames[i].frame))
                << "\",\"symbol\":\"" << JsonEscape(frames[i].symbol) << "\"}";
            ++returned;
        }
        out << "]";
        AppendMcpPageMeta(out, returned, frames.size(), page);
        out << "}\n";
        return out.str();
    }

    if (verb == "debug.seh")
    {
        DWORD pid = 0;
        DWORD tid = 0;
        input >> pid >> tid;
        const McpPage page = ParseMcpPageArgs(input);
        if (pid == 0 || tid == 0)
            return "{\"error\":\"usage: debug.seh <pid> <tid>\"}\n";
        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        std::vector<SehFrame> frames;
        std::string message;
        const bool ok = CollectSehChain(process, tid, frames, message);
        CloseHandle(process);
        if (!ok)
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        std::ostringstream out;
        out << "{\"seh\":[";
        size_t returned = 0;
        bool first_frame = true;
        for (size_t i = 0; i < frames.size(); ++i)
        {
            if (!McpPageContains(page, i))
                continue;
            if (!first_frame)
                out << ",";
            first_frame = false;
            out << "{\"record\":\"" << FormatHex(frames[i].address)
                << "\",\"handler\":\"" << FormatHex(frames[i].handler) << "\"}";
            ++returned;
        }
        out << "]";
        AppendMcpPageMeta(out, returned, frames.size(), page);
        out << "}\n";
        return out.str();
    }

    if (verb == "debug.exception_table")
    {
        DWORD pid = 0;
        std::string base_text;
        input >> pid >> base_text;
        const McpPage page = ParseMcpPageArgs(input);
        uintptr_t module_base = 0;
        if (pid == 0 || !ParseHexAddress(base_text.c_str(), module_base))
            return "{\"error\":\"usage: debug.exception_table <pid> <module_base>\"}\n";
        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        std::vector<RuntimeFunctionInfo> functions;
        std::string message;
        const bool ok = CollectRuntimeFunctionTable(process, module_base, functions, message);
        CloseHandle(process);
        if (!ok)
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        std::ostringstream out;
        out << "{\"runtime_functions\":[";
        size_t returned = 0;
        bool first_function = true;
        for (size_t i = 0; i < functions.size(); ++i)
        {
            if (!McpPageContains(page, i))
                continue;
            if (!first_function)
                out << ",";
            first_function = false;
            ++returned;
            out << "{\"begin\":\"" << FormatHex(functions[i].begin)
                << "\",\"end\":\"" << FormatHex(functions[i].end)
                << "\",\"unwind_info\":\"" << FormatHex(functions[i].unwind_info)
                << "\",\"unwind_decoded\":" << (functions[i].unwind_decoded ? "true" : "false")
                << ",\"unwind_version\":" << static_cast<unsigned>(functions[i].unwind_version)
                << ",\"unwind_flags\":" << static_cast<unsigned>(functions[i].unwind_flags)
                << ",\"prolog_size\":" << static_cast<unsigned>(functions[i].prolog_size)
                << ",\"unwind_code_count\":" << static_cast<unsigned>(functions[i].unwind_code_count)
                << ",\"frame_register\":" << static_cast<unsigned>(functions[i].frame_register)
                << ",\"frame_offset\":" << static_cast<unsigned>(functions[i].frame_offset)
                << ",\"handler_or_chain\":\"" << (functions[i].handler_or_chain ? FormatHex(functions[i].handler_or_chain) : "")
                << "\",\"unwind_codes\":[";
            for (size_t code_index = 0; code_index < functions[i].unwind_codes.size(); ++code_index)
            {
                if (code_index != 0)
                    out << ",";
                const UnwindCodeInfo& code = functions[i].unwind_codes[code_index];
                out << "{\"offset\":" << static_cast<unsigned>(code.code_offset)
                    << ",\"operation\":" << static_cast<unsigned>(code.operation)
                    << ",\"info\":" << static_cast<unsigned>(code.info)
                    << ",\"extra\":" << code.extra
                    << ",\"text\":\"" << JsonEscape(code.text) << "\"}";
            }
            out << "]}";
        }
        out << "]";
        AppendMcpPageMeta(out, returned, functions.size(), page);
        out << ",\"message\":\"" << JsonEscape(message) << "\"}\n";
        return out.str();
    }

    if (verb == "debug.detach")
    {
        std::string message;
        if (!StopDebugSessionPid(message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.breakpoint.list")
    {
        const McpPage page = ParseMcpPageArgs(input);
        std::ostringstream out;
        size_t count = 0;
        size_t returned = 0;
        bool first_bp = true;
        out << "{\"breakpoints\":[";
        {
            std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
            count = g_software_breakpoints.size();
            for (size_t i = 0; i < g_software_breakpoints.size(); ++i)
            {
                if (!McpPageContains(page, i))
                    continue;
                if (!first_bp)
                    out << ",";
                first_bp = false;
                ++returned;
                const SoftwareBreakpoint& bp = g_software_breakpoints[i];
                out << "{\"pid\":" << bp.pid
                    << ",\"address\":\"" << FormatHex(bp.address)
                    << "\",\"enabled\":" << (bp.enabled ? "true" : "false")
                    << ",\"temporary\":" << (bp.temporary ? "true" : "false")
                    << ",\"break_on_hit\":" << (bp.break_on_hit ? "true" : "false")
                    << ",\"hit_condition\":" << bp.hit_condition
                    << ",\"hit_count\":" << bp.hit_count
                    << ",\"rearm_pending\":" << (bp.rearm_pending ? "true" : "false") << "}";
            }
        }
        out << "]";
        AppendMcpPageMeta(out, returned, count, page);
        out << "}\n";
        return out.str();
    }

    if (verb == "debug.breakpoint.set")
    {
        DWORD pid = 0;
        std::string address_text;
        input >> pid >> address_text;
        uintptr_t address = 0;
        if (pid == 0 || !ParseHexAddress(address_text.c_str(), address))
            return "{\"error\":\"usage: debug.breakpoint.set <pid> <hex_address>\"}\n";
        std::string message;
        if (!SetSoftwareBreakpointPid(pid, address, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.breakpoint.remove")
    {
        DWORD pid = 0;
        std::string address_text;
        input >> pid >> address_text;
        uintptr_t address = 0;
        if (pid == 0 || !ParseHexAddress(address_text.c_str(), address))
            return "{\"error\":\"usage: debug.breakpoint.remove <pid> <hex_address>\"}\n";
        std::string message;
        if (!RemoveSoftwareBreakpointPid(pid, address, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.breakpoint.enable" || verb == "debug.breakpoint.disable")
    {
        DWORD pid = 0;
        std::string address_text;
        input >> pid >> address_text;
        uintptr_t address = 0;
        if (pid == 0 || !ParseHexAddress(address_text.c_str(), address))
            return "{\"error\":\"usage: " + verb + " <pid> <hex_address>\"}\n";
        std::string message;
        if (!SetSoftwareBreakpointEnabledPid(pid, address, verb == "debug.breakpoint.enable", message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.breakpoint.policy")
    {
        DWORD pid = 0;
        std::string address_text;
        std::string break_text;
        input >> pid >> address_text >> break_text;
        uintptr_t address = 0;
        if (pid == 0 || !ParseHexAddress(address_text.c_str(), address) || break_text.empty())
            return "{\"error\":\"usage: debug.breakpoint.policy <pid> <hex_address> <break_on_hit:0|1|true|false>\"}\n";
        std::transform(break_text.begin(), break_text.end(), break_text.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        const bool break_on_hit = break_text == "1" || break_text == "true" || break_text == "yes" || break_text == "break";
        std::string message;
        if (!SetSoftwareBreakpointBreakOnHitPid(pid, address, break_on_hit, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.breakpoint.hit_condition")
    {
        DWORD pid = 0;
        std::string address_text;
        int count = 0;
        input >> pid >> address_text >> count;
        uintptr_t address = 0;
        if (pid == 0 || count < 0 || !ParseHexAddress(address_text.c_str(), address))
            return "{\"error\":\"usage: debug.breakpoint.hit_condition <pid> <hex_address> <count>=0..\"}\n";
        std::string message;
        if (!SetSoftwareBreakpointHitConditionPid(pid, address, static_cast<unsigned int>(count), message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.hwbreakpoint.list")
    {
        const McpPage page = ParseMcpPageArgs(input);
        std::ostringstream out;
        size_t count = 0;
        size_t returned = 0;
        bool first_bp = true;
        out << "{\"hwbreakpoints\":[";
        {
            std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
            count = g_hardware_breakpoints.size();
            for (size_t i = 0; i < g_hardware_breakpoints.size(); ++i)
            {
                if (!McpPageContains(page, i))
                    continue;
                if (!first_bp)
                    out << ",";
                first_bp = false;
                ++returned;
                const HardwareBreakpoint& bp = g_hardware_breakpoints[i];
                out << "{\"pid\":" << bp.pid
                    << ",\"address\":\"" << FormatHex(bp.address)
                    << "\",\"slot\":" << bp.slot
                    << ",\"kind\":\"" << HardwareBreakpointKindName(bp.kind)
                    << "\",\"size\":" << bp.size
                    << ",\"enabled\":" << (bp.enabled ? "true" : "false")
                    << ",\"hit_count\":" << bp.hit_count << "}";
            }
        }
        out << "]";
        AppendMcpPageMeta(out, returned, count, page);
        out << "}\n";
        return out.str();
    }

    if (verb == "debug.hwbreakpoint.set")
    {
        DWORD pid = 0;
        std::string address_text;
        std::string kind_text = "execute";
        int size = 1;
        input >> pid >> address_text >> kind_text >> size;
        uintptr_t address = 0;
        HardwareBreakpointKind kind = HardwareBreakpointKind::Execute;
        if (pid == 0 || !ParseHexAddress(address_text.c_str(), address) || !ParseHardwareBreakpointKind(kind_text, kind))
            return "{\"error\":\"usage: debug.hwbreakpoint.set <pid> <hex_address> <execute|write|access> <1|2|4|8>\"}\n";
        std::string message;
        if (!SetHardwareBreakpointPid(pid, address, kind, size, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.hwbreakpoint.remove")
    {
        DWORD pid = 0;
        std::string address_text;
        input >> pid >> address_text;
        uintptr_t address = 0;
        if (pid == 0 || !ParseHexAddress(address_text.c_str(), address))
            return "{\"error\":\"usage: debug.hwbreakpoint.remove <pid> <hex_address>\"}\n";
        std::string message;
        if (!RemoveHardwareBreakpointPid(pid, address, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.hwbreakpoint.enable" || verb == "debug.hwbreakpoint.disable")
    {
        DWORD pid = 0;
        std::string address_text;
        input >> pid >> address_text;
        uintptr_t address = 0;
        if (pid == 0 || !ParseHexAddress(address_text.c_str(), address))
            return "{\"error\":\"usage: " + verb + " <pid> <hex_address>\"}\n";
        std::string message;
        if (!SetHardwareBreakpointEnabledPid(pid, address, verb == "debug.hwbreakpoint.enable", message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.membreakpoint.list")
    {
        const McpPage page = ParseMcpPageArgs(input);
        std::ostringstream out;
        size_t count = 0;
        size_t returned = 0;
        bool first_bp = true;
        out << "{\"membreakpoints\":[";
        {
            std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
            count = g_memory_breakpoints.size();
            for (size_t i = 0; i < g_memory_breakpoints.size(); ++i)
            {
                if (!McpPageContains(page, i))
                    continue;
                if (!first_bp)
                    out << ",";
                first_bp = false;
                ++returned;
                const MemoryBreakpoint& bp = g_memory_breakpoints[i];
                out << "{\"pid\":" << bp.pid
                    << ",\"address\":\"" << FormatHex(bp.address)
                    << "\",\"size\":" << bp.size
                    << ",\"page\":\"" << FormatHex(bp.page_base)
                    << "\",\"page_size\":" << static_cast<unsigned long long>(bp.page_size)
                    << ",\"kind\":\"" << HardwareBreakpointKindName(bp.kind)
                    << "\",\"enabled\":" << (bp.enabled ? "true" : "false")
                    << ",\"hit_count\":" << bp.hit_count
                    << ",\"rearm_pending\":" << (bp.rearm_pending ? "true" : "false") << "}";
            }
        }
        out << "]";
        AppendMcpPageMeta(out, returned, count, page);
        out << "}\n";
        return out.str();
    }

    if (verb == "debug.membreakpoint.set")
    {
        DWORD pid = 0;
        std::string address_text;
        size_t size = 1;
        std::string kind_text = "access";
        input >> pid >> address_text >> size >> kind_text;
        uintptr_t address = 0;
        HardwareBreakpointKind kind = HardwareBreakpointKind::Access;
        if (pid == 0 || !ParseHexAddress(address_text.c_str(), address) || !ParseHardwareBreakpointKind(kind_text, kind))
            return "{\"error\":\"usage: debug.membreakpoint.set <pid> <hex_address> <size> <write|access>\"}\n";
        std::string message;
        if (!SetMemoryBreakpointPid(pid, address, size, kind, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.membreakpoint.remove")
    {
        DWORD pid = 0;
        std::string address_text;
        input >> pid >> address_text;
        uintptr_t address = 0;
        if (pid == 0 || !ParseHexAddress(address_text.c_str(), address))
            return "{\"error\":\"usage: debug.membreakpoint.remove <pid> <hex_address>\"}\n";
        std::string message;
        if (!RemoveMemoryBreakpointPid(pid, address, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "debug.membreakpoint.enable" || verb == "debug.membreakpoint.disable")
    {
        DWORD pid = 0;
        std::string address_text;
        input >> pid >> address_text;
        uintptr_t address = 0;
        if (pid == 0 || !ParseHexAddress(address_text.c_str(), address))
            return "{\"error\":\"usage: " + verb + " <pid> <hex_address>\"}\n";
        std::string message;
        if (!SetMemoryBreakpointEnabledPid(pid, address, verb == "debug.membreakpoint.enable", message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\"}\n";
    }

    if (verb == "window.list")
    {
        DWORD filter_pid = 0;
        input >> filter_pid;
        const McpPage page = ParseMcpPageArgs(input);
        struct LocalWindowList
        {
            DWORD pid;
            McpPage page;
            std::ostringstream out;
            bool first = true;
            size_t total = 0;
            size_t returned = 0;
        } data { filter_pid, page };

        data.out << "{\"windows\":[";
        EnumWindows([](HWND hwnd, LPARAM param) -> BOOL {
            auto* data = reinterpret_cast<LocalWindowList*>(param);
            DWORD pid = 0;
            GetWindowThreadProcessId(hwnd, &pid);
            if (data->pid != 0 && pid != data->pid)
                return TRUE;
            const size_t top_index = data->total++;
            if (McpPageContains(data->page, top_index))
            {
                AppendMcpWindowJson(data->out, data->first, 0, hwnd, false);
                ++data->returned;
            }
            EnumChildWindows(hwnd, [](HWND child, LPARAM child_param) -> BOOL {
                auto* data = reinterpret_cast<LocalWindowList*>(child_param);
                DWORD child_pid = 0;
                GetWindowThreadProcessId(child, &child_pid);
                if (data->pid != 0 && child_pid != data->pid)
                    return TRUE;
                const size_t child_index = data->total++;
                if (McpPageContains(data->page, child_index))
                {
                    AppendMcpWindowJson(data->out, data->first, 0, child, true);
                    ++data->returned;
                }
                return TRUE;
            }, param);
            return TRUE;
        }, reinterpret_cast<LPARAM>(&data));
        data.out << "]";
        AppendMcpPageMeta(data.out, data.returned, data.total, page);
        data.out << "}\n";
        return data.out.str();
    }

    if (verb == "window.set_title")
    {
        std::string hwnd_text;
        input >> hwnd_text;
        std::string title;
        std::getline(input, title);
        if (!title.empty() && title[0] == ' ')
            title.erase(title.begin());
        uintptr_t hwnd_value = 0;
        if (!ParseHexAddress(hwnd_text.c_str(), hwnd_value) || title.empty())
            return "{\"error\":\"usage: window.set_title <hwnd_hex> <title>\"}\n";

        const int required = MultiByteToWideChar(CP_UTF8, 0, title.c_str(), -1, nullptr, 0);
        std::wstring wide_title(static_cast<size_t>(required), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, title.c_str(), -1, wide_title.data(), required);
        const BOOL ok = SetWindowTextW(reinterpret_cast<HWND>(hwnd_value), wide_title.c_str());
        return ok ? "{\"ok\":true}\n" : "{\"error\":\"SetWindowText failed\"}\n";
    }

    if (verb == "window.show" || verb == "window.hide" || verb == "window.minimize" || verb == "window.restore" ||
        verb == "window.enable" || verb == "window.disable")
    {
        std::string hwnd_text;
        input >> hwnd_text;
        uintptr_t hwnd_value = 0;
        if (!ParseHexAddress(hwnd_text.c_str(), hwnd_value))
            return "{\"error\":\"usage: " + verb + " <hwnd_hex>\"}\n";

        HWND hwnd = reinterpret_cast<HWND>(hwnd_value);
        if (!IsWindow(hwnd))
            return "{\"error\":\"Invalid window handle\"}\n";
        if (verb == "window.enable" || verb == "window.disable")
        {
            EnableWindow(hwnd, verb == "window.enable" ? TRUE : FALSE);
            return "{\"ok\":true}\n";
        }
        int command = SW_SHOW;
        if (verb == "window.hide")
            command = SW_HIDE;
        else if (verb == "window.minimize")
            command = SW_MINIMIZE;
        else if (verb == "window.restore")
            command = SW_RESTORE;
        ShowWindow(hwnd, command);
        return "{\"ok\":true}\n";
    }

    if (verb == "window.set_position")
    {
        std::string hwnd_text;
        int x = 0;
        int y = 0;
        int width = 0;
        int height = 0;
        input >> hwnd_text >> x >> y >> width >> height;
        uintptr_t hwnd_value = 0;
        if (!ParseHexAddress(hwnd_text.c_str(), hwnd_value) || width <= 0 || height <= 0)
            return "{\"error\":\"usage: window.set_position <hwnd_hex> <x> <y> <w> <h>\"}\n";

        const BOOL ok = SetWindowPos(reinterpret_cast<HWND>(hwnd_value), nullptr, x, y, width, height, SWP_NOZORDER | SWP_NOACTIVATE);
        return ok ? "{\"ok\":true}\n" : "{\"error\":\"SetWindowPos failed\"}\n";
    }

    if (verb == "window.set_topmost")
    {
        std::string hwnd_text;
        int enabled = 0;
        input >> hwnd_text >> enabled;
        uintptr_t hwnd_value = 0;
        if (!ParseHexAddress(hwnd_text.c_str(), hwnd_value))
            return "{\"error\":\"usage: window.set_topmost <hwnd_hex> <0|1>\"}\n";

        const BOOL ok = SetWindowPos(
            reinterpret_cast<HWND>(hwnd_value),
            enabled ? HWND_TOPMOST : HWND_NOTOPMOST,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        return ok ? "{\"ok\":true}\n" : "{\"error\":\"SetWindowPos topmost failed\"}\n";
    }

    if (verb == "window.set_alpha")
    {
        std::string hwnd_text;
        int alpha = 255;
        input >> hwnd_text >> alpha;
        uintptr_t hwnd_value = 0;
        if (!ParseHexAddress(hwnd_text.c_str(), hwnd_value) || alpha < 0 || alpha > 255)
            return "{\"error\":\"usage: window.set_alpha <hwnd_hex> <0-255>\"}\n";

        HWND hwnd = reinterpret_cast<HWND>(hwnd_value);
        if (!IsWindow(hwnd))
            return "{\"error\":\"Invalid window handle\"}\n";

        const LONG_PTR ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        if ((ex_style & WS_EX_LAYERED) == 0)
        {
            SetLastError(ERROR_SUCCESS);
            const LONG_PTR previous = SetWindowLongPtrW(hwnd, GWL_EXSTYLE, ex_style | WS_EX_LAYERED);
            const DWORD error = GetLastError();
            if (previous == 0 && error != ERROR_SUCCESS)
                return "{\"error\":\"SetWindowLongPtr layered style failed\"}\n";
        }
        const BOOL ok = SetLayeredWindowAttributes(hwnd, 0, static_cast<BYTE>(alpha), LWA_ALPHA);
        return ok ? "{\"ok\":true}\n" : "{\"error\":\"SetLayeredWindowAttributes failed\"}\n";
    }

    if (verb == "window.set_style" || verb == "window.set_exstyle")
    {
        std::string hwnd_text;
        std::string value_text;
        input >> hwnd_text >> value_text;
        uintptr_t hwnd_value = 0;
        uintptr_t style_value = 0;
        if (!ParseHexAddress(hwnd_text.c_str(), hwnd_value) || !ParseHexAddress(value_text.c_str(), style_value))
            return "{\"error\":\"usage: " + verb + " <hwnd_hex> <style_hex>\"}\n";

        HWND hwnd = reinterpret_cast<HWND>(hwnd_value);
        SetLastError(ERROR_SUCCESS);
        const LONG_PTR previous = SetWindowLongPtrW(hwnd, verb == "window.set_exstyle" ? GWL_EXSTYLE : GWL_STYLE, static_cast<LONG_PTR>(style_value));
        const DWORD error = GetLastError();
        if (previous == 0 && error != ERROR_SUCCESS)
            return "{\"error\":\"SetWindowLongPtr failed\"}\n";
        SetWindowPos(hwnd, nullptr, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
        return "{\"ok\":true,\"previous\":\"" + FormatHex(static_cast<uintptr_t>(previous)) + "\"}\n";
    }

    if (verb == "dump.region")
    {
        DWORD pid = 0;
        std::string address_text;
        SIZE_T size = 0;
        std::string path;
        input >> pid >> address_text >> size;
        path = ReadMcpRest(input);
        uintptr_t address = 0;
        if (pid == 0 || size == 0 || size > 128ull * 1024ull * 1024ull || path.empty() || !ParseHexAddress(address_text.c_str(), address))
            return "{\"error\":\"usage: dump.region <pid> <hex_address> <size<=128MB> <path>\"}\n";

        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        std::vector<unsigned char> bytes(size);
        SIZE_T read = 0;
        const BOOL ok = ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), bytes.data(), bytes.size(), &read);
        CloseHandle(process);
        if (!ok)
            return "{\"error\":\"ReadProcessMemory failed\"}\n";
        std::ofstream file(path, std::ios::binary);
        if (!file)
            return "{\"error\":\"Cannot open dump path\"}\n";
        file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(read));
        std::ostringstream out;
        out << "{\"written\":" << read << "}\n";
        return out.str();
    }

    if (verb == "dump.module")
    {
        DWORD pid = 0;
        std::string base_text;
        std::string path;
        input >> pid >> base_text;
        path = ReadMcpRest(input);
        uintptr_t module_base = 0;
        if (pid == 0 || path.empty() || !ParseHexAddress(base_text.c_str(), module_base))
            return "{\"error\":\"usage: dump.module <pid> <module_base_hex> <path>\"}\n";

        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snapshot == INVALID_HANDLE_VALUE)
            return "{\"error\":\"CreateToolhelp32Snapshot modules failed\"}\n";
        DWORD module_size = 0;
        MODULEENTRY32W entry = {};
        entry.dwSize = sizeof(entry);
        if (Module32FirstW(snapshot, &entry))
        {
            do
            {
                if (reinterpret_cast<uintptr_t>(entry.modBaseAddr) == module_base)
                {
                    module_size = entry.modBaseSize;
                    break;
                }
            } while (Module32NextW(snapshot, &entry));
        }
        CloseHandle(snapshot);
        if (module_size == 0)
            return "{\"error\":\"module not found\"}\n";

        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        std::vector<unsigned char> bytes(module_size);
        SIZE_T read = 0;
        const BOOL ok = ReadProcessMemory(process, reinterpret_cast<LPCVOID>(module_base), bytes.data(), bytes.size(), &read);
        CloseHandle(process);
        if (!ok)
            return "{\"error\":\"ReadProcessMemory failed\"}\n";
        std::ofstream file(path, std::ios::binary);
        if (!file)
            return "{\"error\":\"Cannot open dump path\"}\n";
        file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(read));
        std::ostringstream out;
        out << "{\"written\":" << read << "}\n";
        return out.str();
    }

    if (verb == "dump.pe")
    {
        DWORD pid = 0;
        std::string base_text;
        std::string path;
        input >> pid >> base_text;
        path = ReadMcpRest(input);
        uintptr_t module_base = 0;
        if (pid == 0 || path.empty() || !ParseHexAddress(base_text.c_str(), module_base))
            return "{\"error\":\"usage: dump.pe <pid> <module_base_hex> <path>\"}\n";

        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        size_t bytes_written = 0;
        std::string message;
        const bool ok = DumpPeImageToFile(process, module_base, path, bytes_written, message);
        CloseHandle(process);
        if (!ok)
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";

        std::ostringstream out;
        out << "{\"ok\":true,\"written\":" << bytes_written << "}\n";
        return out.str();
    }

    if (verb == "dump.process")
    {
        DWORD pid = 0;
        std::string path;
        input >> pid;
        path = ReadMcpRest(input);
        if (pid == 0 || path.empty())
            return "{\"error\":\"usage: dump.process <pid> <path>\"}\n";

        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!process)
            return "{\"error\":\"OpenProcess failed\"}\n";
        uint64_t region_count = 0;
        uint64_t bytes_written = 0;
        const bool ok = DumpProcessMemoryMapToFile(process, path, region_count, bytes_written);
        CloseHandle(process);
        if (!ok)
            return "{\"error\":\"process dump failed\"}\n";

        std::ostringstream out;
        out << "{\"ok\":true,\"regions\":" << region_count << ",\"bytes\":" << bytes_written << "}\n";
        return out.str();
    }

    if (verb == "dump.minidump")
    {
        DWORD pid = 0;
        std::string path;
        std::string type;
        input >> pid;
        std::string rest = ReadMcpRest(input);
        if (!rest.empty())
        {
            std::istringstream rest_input(rest);
            ReadMcpToken(rest_input, path);
            ReadMcpToken(rest_input, type);
            if (type.empty() && path.empty())
                path = rest;
        }
        if (pid == 0 || path.empty())
            return "{\"error\":\"usage: dump.minidump <pid> <path> [normal|full]\"}\n";
        std::transform(type.begin(), type.end(), type.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        const bool full_memory = type == "full" || type == "full_memory" || type == "memory";
        std::string message;
        if (!DumpMiniDumpToFile(pid, path, full_memory, message))
            return "{\"error\":\"" + JsonEscape(message) + "\"}\n";
        return "{\"ok\":true,\"message\":\"" + JsonEscape(message) + "\",\"full_memory\":" + std::string(full_memory ? "true" : "false") + "}\n";
    }

    return "{\"error\":\"unknown command\"}\n";
}

static std::string HttpReasonPhrase(int status)
{
    switch (status)
    {
    case 200: return "OK";
    case 204: return "No Content";
    case 400: return "Bad Request";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    default: return "Internal Server Error";
    }
}

static std::string BuildHttpResponse(int status, const std::string& content_type, const std::string& body)
{
    std::ostringstream out;
    out << "HTTP/1.1 " << status << " " << HttpReasonPhrase(status) << "\r\n"
        << "Connection: close\r\n"
        << "Access-Control-Allow-Origin: *\r\n"
        << "Access-Control-Allow-Headers: content-type, mcp-session-id\r\n"
        << "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        << "Content-Type: " << content_type << "\r\n"
        << "Content-Length: " << body.size() << "\r\n\r\n"
        << body;
    return out.str();
}

static size_t HttpHeaderEnd(const std::string& request)
{
    const size_t crlf = request.find("\r\n\r\n");
    if (crlf != std::string::npos)
        return crlf + 4;
    const size_t lf = request.find("\n\n");
    return lf == std::string::npos ? std::string::npos : lf + 2;
}

static size_t HttpContentLength(const std::string& request)
{
    std::string lower = request;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    const size_t pos = lower.find("content-length:");
    if (pos == std::string::npos)
        return 0;
    size_t value_pos = pos + std::strlen("content-length:");
    while (value_pos < request.size() && std::isspace(static_cast<unsigned char>(request[value_pos])))
        ++value_pos;
    size_t value_end = value_pos;
    while (value_end < request.size() && std::isdigit(static_cast<unsigned char>(request[value_end])))
        ++value_end;
    if (value_end == value_pos)
        return 0;
    return static_cast<size_t>(std::strtoull(request.substr(value_pos, value_end - value_pos).c_str(), nullptr, 10));
}

std::string ReadMcpClientRequest(SOCKET client)
{
    std::string request;
    char buffer[8192] = {};
    while (request.size() < 1024ull * 1024ull)
    {
        const int received = recv(client, buffer, sizeof(buffer), 0);
        if (received <= 0)
            break;
        request.append(buffer, buffer + received);

        const size_t header_end = HttpHeaderEnd(request);
        if (header_end == std::string::npos)
        {
            const size_t first = request.find_first_not_of(" \t\r\n");
            if (first != std::string::npos && request[first] == '{')
                break;
            continue;
        }

        const size_t content_length = HttpContentLength(request);
        if (request.size() >= header_end + content_length)
            break;
    }
    return request;
}

std::string HandleMcpHttpRequest(const std::string& request)
{
    const size_t first = request.find_first_not_of(" \t\r\n");
    if (first == std::string::npos)
        return BuildHttpResponse(400, "application/json", "{\"error\":\"empty request\"}\n");
    if (request[first] == '{')
        return HandleMcpCommand(request);

    const size_t line_end = request.find_first_of("\r\n", first);
    const std::string request_line = request.substr(first, line_end == std::string::npos ? std::string::npos : line_end - first);
    std::istringstream line(request_line);
    std::string method;
    std::string target;
    line >> method >> target;
    if (method.empty() || target.empty())
        return BuildHttpResponse(400, "application/json", "{\"error\":\"invalid HTTP request\"}\n");

    const size_t query = target.find('?');
    const std::string path = query == std::string::npos ? target : target.substr(0, query);
    if (method == "OPTIONS")
        return BuildHttpResponse(204, "text/plain", "");
    if (path != "/mcp" && path != "/")
        return BuildHttpResponse(404, "application/json", "{\"error\":\"use POST /mcp\"}\n");
    if (method == "GET")
        return BuildHttpResponse(200, "application/json", "{\"name\":\"light-debug-tool\",\"transport\":\"http\",\"endpoint\":\"/mcp\",\"jsonrpc\":\"2.0\",\"tools\":true}\n");
    if (method != "POST")
        return BuildHttpResponse(405, "application/json", "{\"error\":\"method not allowed\"}\n");

    const size_t header_end = HttpHeaderEnd(request);
    if (header_end == std::string::npos)
        return BuildHttpResponse(400, "application/json", "{\"error\":\"missing HTTP body\"}\n");
    const size_t content_length = HttpContentLength(request);
    const std::string body = request.substr(header_end, content_length == 0 ? std::string::npos : content_length);
    if (body.empty())
        return BuildHttpResponse(400, "application/json", "{\"error\":\"empty JSON-RPC body\"}\n");

    std::string response = HandleMcpJsonRpc(body);
    return BuildHttpResponse(200, "application/json", response);
}

void HandleMcpClient(SOCKET client)
{
    std::string request = ReadMcpClientRequest(client);
    if (!request.empty())
    {
        std::string response = HandleMcpHttpRequest(request);
        send(client, response.c_str(), static_cast<int>(response.size()), 0);
    }
    closesocket(client);
}

void McpServerLoop(unsigned short port)
{
    g_mcp_listen_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (g_mcp_listen_socket == INVALID_SOCKET)
    {
        g_mcp_running = false;
        return;
    }

    sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);

    if (bind(g_mcp_listen_socket, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR ||
        listen(g_mcp_listen_socket, SOMAXCONN) == SOCKET_ERROR)
    {
        closesocket(g_mcp_listen_socket);
        g_mcp_listen_socket = INVALID_SOCKET;
        g_mcp_running = false;
        return;
    }

    while (g_mcp_running.load())
    {
        SOCKET client = accept(g_mcp_listen_socket, nullptr, nullptr);
        if (client == INVALID_SOCKET)
            continue;
        std::thread(HandleMcpClient, client).detach();
    }
}

void AddLog(ToolState& state, const char* message)
{
    state.logs.push_back(message);
    if (state.logs.size() > 200)
        state.logs.erase(state.logs.begin());
}

bool BrowseForDebugExecutable(ToolState& state)
{
    wchar_t path[MAX_PATH] = {};
    OPENFILENAMEW ofn = {};
    ofn.hwndOwner = g_main_hwnd;
    ofn.lStructSize = sizeof(ofn);
    ofn.lpstrFilter = L"Executable Files (*.exe)\0*.exe\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = path;
    ofn.nMaxFile = IM_ARRAYSIZE(path);
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    ofn.lpstrDefExt = L"exe";
    if (!GetOpenFileNameW(&ofn))
        return false;

    std::string utf8 = WideToUtf8(path);
    if (utf8.empty())
        return false;
    std::snprintf(state.launch_command, sizeof(state.launch_command), "\"%s\"", utf8.c_str());
    AddLog(state, "Debug launch file selected.");
    return true;
}

bool BrowseForSavePath(ToolState& state, const char* default_name, const wchar_t* filter, const wchar_t* default_ext, std::string& path)
{
    wchar_t wide_path[MAX_PATH] = {};
    const std::string seed = (default_name && default_name[0]) ? default_name : state.dump_path;
    if (!seed.empty())
    {
        const std::wstring wide_seed = Utf8ToWide(seed);
        wcsncpy_s(wide_path, wide_seed.c_str(), _TRUNCATE);
    }

    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_main_hwnd;
    ofn.lpstrFile = wide_path;
    ofn.nMaxFile = IM_ARRAYSIZE(wide_path);
    ofn.lpstrFilter = filter ? filter : L"All Files (*.*)\0*.*\0";
    ofn.lpstrDefExt = default_ext;
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetSaveFileNameW(&ofn))
        return false;

    path = WideToUtf8(wide_path);
    if (path.empty())
        return false;

    std::snprintf(state.dump_path, sizeof(state.dump_path), "%s", path.c_str());
    return true;
}

void ProcessDroppedLaunchPath(ToolState& state)
{
    std::string path;
    {
        std::lock_guard<std::mutex> lock(g_drop_path_mutex);
        if (g_pending_drop_path.empty())
            return;
        path = std::move(g_pending_drop_path);
        g_pending_drop_path.clear();
    }

    if (path.empty())
        return;
    std::snprintf(state.launch_command, sizeof(state.launch_command), "\"%s\"", path.c_str());
    state.show_disasm = true;
    AddLog(state, "Dropped executable path loaded; launching debugger.");
    LaunchDebugProcess(state);
}

std::string WideToUtf8(const wchar_t* text)
{
    if (!text || !*text)
        return {};
    const int size = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (size <= 1)
        return {};
    std::string result(static_cast<size_t>(size - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, -1, result.data(), size, nullptr, nullptr);
    return result;
}

std::wstring Utf8ToWide(const std::string& text)
{
    if (text.empty())
        return {};
    const int size = MultiByteToWideChar(CP_UTF8, 0, text.c_str(), -1, nullptr, 0);
    if (size <= 1)
        return {};
    std::wstring result(static_cast<size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.c_str(), -1, result.data(), size);
    if (!result.empty() && result.back() == L'\0')
        result.pop_back();
    return result;
}

std::string FormatHex(uintptr_t value)
{
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%llX", static_cast<unsigned long long>(value));
    return buffer;
}

std::string FormatBytes(const std::vector<unsigned char>& bytes, size_t max_count)
{
    std::ostringstream out;
    const size_t count = std::min(bytes.size(), max_count);
    for (size_t i = 0; i < count; ++i)
    {
        char hex[4];
        std::snprintf(hex, sizeof(hex), "%02X", bytes[i]);
        if (i != 0)
            out << ' ';
        out << hex;
    }
    if (bytes.size() > max_count)
        out << " ...";
    return out.str();
}

std::string QueryProcessIntegrity(HANDLE process)
{
    if (!process)
        return "?";

    HANDLE token = nullptr;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token))
        return "?";

    DWORD needed = 0;
    GetTokenInformation(token, TokenIntegrityLevel, nullptr, 0, &needed);
    if (needed == 0)
    {
        CloseHandle(token);
        return "?";
    }

    std::vector<unsigned char> buffer(needed);
    if (!GetTokenInformation(token, TokenIntegrityLevel, buffer.data(), needed, &needed))
    {
        CloseHandle(token);
        return "?";
    }
    CloseHandle(token);

    const TOKEN_MANDATORY_LABEL* label = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(buffer.data());
    const DWORD count = *GetSidSubAuthorityCount(label->Label.Sid);
    const DWORD rid = *GetSidSubAuthority(label->Label.Sid, count - 1);
    if (rid < SECURITY_MANDATORY_LOW_RID)
        return "Untrusted";
    if (rid < SECURITY_MANDATORY_MEDIUM_RID)
        return "Low";
    if (rid < SECURITY_MANDATORY_HIGH_RID)
        return "Medium";
    if (rid < SECURITY_MANDATORY_SYSTEM_RID)
        return "High";
    if (rid < SECURITY_MANDATORY_PROTECTED_PROCESS_RID)
        return "System";
    return "Protected";
}

static std::string RegisterName(int index, int bits, bool is_x64)
{
    static const char* r32[] = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi" };
    static const char* r64[] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi" };
    static const char* r8[] = { "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh" };
    if (bits == 8)
        return r8[index & 7];
    if (bits == 64 && is_x64)
        return r64[index & 7];
    return r32[index & 7];
}

static uint32_t ReadU32Le(const unsigned char* data)
{
    uint32_t value = 0;
    std::memcpy(&value, data, sizeof(value));
    return value;
}

static size_t ModRmInstructionLength(const unsigned char* data, size_t size, size_t offset)
{
    if (!data || size < offset + 2)
        return 0;
    const unsigned char modrm = data[offset + 1];
    const unsigned char mod = modrm >> 6;
    const unsigned char rm = modrm & 7;
    size_t length = offset + 2;
    bool has_sib = false;
    unsigned char sib = 0;
    if (mod != 3 && rm == 4)
    {
        if (size <= length)
            return 0;
        has_sib = true;
        sib = data[length++];
    }

    const unsigned char sib_base = sib & 7;
    if (mod == 1)
    {
        if (size < length + 1)
            return 0;
        length += 1;
    }
    else if (mod == 2)
    {
        if (size < length + 4)
            return 0;
        length += 4;
    }
    else if (mod == 0 && ((!has_sib && rm == 5) || (has_sib && sib_base == 5)))
    {
        if (size < length + 4)
            return 0;
        length += 4;
    }
    return length;
}

bool IsCapstoneAvailable()
{
    std::call_once(g_capstone_once, []() {
        g_capstone_module = LoadLibraryW(L"capstone.dll");
        if (!g_capstone_module)
            return;
        g_cs_open = reinterpret_cast<cs_open_fn>(GetProcAddress(g_capstone_module, "cs_open"));
        g_cs_close = reinterpret_cast<cs_close_fn>(GetProcAddress(g_capstone_module, "cs_close"));
        g_cs_option = reinterpret_cast<cs_option_fn>(GetProcAddress(g_capstone_module, "cs_option"));
        g_cs_disasm = reinterpret_cast<cs_disasm_fn>(GetProcAddress(g_capstone_module, "cs_disasm"));
        g_cs_free = reinterpret_cast<cs_free_fn>(GetProcAddress(g_capstone_module, "cs_free"));
        g_capstone_available = g_cs_open && g_cs_close && g_cs_disasm && g_cs_free;
        if (!g_capstone_available)
        {
            FreeLibrary(g_capstone_module);
            g_capstone_module = nullptr;
        }
    });
    return g_capstone_available;
}

bool DecodeInstructionBlockWithCapstone(uintptr_t base, const std::vector<unsigned char>& bytes, bool is_x64, size_t max_instructions, std::vector<DecodedInstruction>& output)
{
    output.clear();
    if (bytes.empty() || max_instructions == 0 || !IsCapstoneAvailable())
        return false;

    csh handle = 0;
    if (g_cs_open(CS_ARCH_X86, is_x64 ? CS_MODE_64 : CS_MODE_32, &handle) != 0 || handle == 0)
        return false;
    if (g_cs_option)
        g_cs_option(handle, CS_OPT_DETAIL, 0);

    cs_insn_lite* instructions = nullptr;
    const size_t count = g_cs_disasm(handle, bytes.data(), bytes.size(), static_cast<uint64_t>(base), max_instructions, &instructions);
    if (count == 0 || !instructions)
    {
        g_cs_close(&handle);
        return false;
    }

    output.reserve(count);
    for (size_t i = 0; i < count; ++i)
    {
        const cs_insn_lite& source = instructions[i];
        DecodedInstruction ins;
        ins.address = static_cast<uintptr_t>(source.address);
        const size_t byte_count = std::min<size_t>(source.size, sizeof(source.bytes));
        ins.bytes.assign(source.bytes, source.bytes + byte_count);
        ins.text = source.mnemonic;
        if (source.op_str[0])
        {
            ins.text += " ";
            ins.text += source.op_str;
        }
        ins.external_decoder = true;
        output.push_back(std::move(ins));
    }

    g_cs_free(instructions, count);
    g_cs_close(&handle);
    return !output.empty();
}

bool DecodeSingleInstructionWithCapstone(uintptr_t address, const unsigned char* data, size_t size, bool is_x64, DecodedInstruction& output)
{
    output = {};
    if (!data || size == 0 || !IsCapstoneAvailable())
        return false;

    csh handle = 0;
    if (g_cs_open(CS_ARCH_X86, is_x64 ? CS_MODE_64 : CS_MODE_32, &handle) != 0 || handle == 0)
        return false;
    if (g_cs_option)
        g_cs_option(handle, CS_OPT_DETAIL, 0);

    cs_insn_lite* instructions = nullptr;
    const size_t count = g_cs_disasm(handle, data, size, static_cast<uint64_t>(address), 1, &instructions);
    if (count == 0 || !instructions)
    {
        g_cs_close(&handle);
        return false;
    }

    const cs_insn_lite& source = instructions[0];
    output.address = static_cast<uintptr_t>(source.address);
    const size_t byte_count = std::min<size_t>(source.size, sizeof(source.bytes));
    output.bytes.assign(source.bytes, source.bytes + byte_count);
    output.text = source.mnemonic;
    if (source.op_str[0])
    {
        output.text += " ";
        output.text += source.op_str;
    }
    output.external_decoder = true;

    g_cs_free(instructions, count);
    g_cs_close(&handle);
    return !output.bytes.empty();
}

DecodedInstruction DecodeInstruction(uintptr_t address, const unsigned char* data, size_t size, bool is_x64)
{
    DecodedInstruction ins;
    ins.address = address;
    if (!data || size == 0)
    {
        ins.text = "db ??";
        return ins;
    }

    size_t offset = 0;
    bool rex_w = false;
    if (is_x64 && data[offset] >= 0x40 && data[offset] <= 0x4F && size > 1)
    {
        rex_w = (data[offset] & 0x08) != 0;
        ++offset;
    }

    const unsigned char op = data[offset];
    auto finish = [&](size_t length, const std::string& text) {
        length = std::max<size_t>(1, std::min(length, size));
        ins.bytes.assign(data, data + length);
        ins.text = text;
        return ins;
    };

    if (op == 0x90) return finish(offset + 1, "nop");
    if (op == 0xCC) return finish(offset + 1, "int3");
    if (op == 0xC3) return finish(offset + 1, "ret");
    if (op == 0xC2 && size >= offset + 3)
    {
        const uint16_t imm = static_cast<uint16_t>(data[offset + 1] | (data[offset + 2] << 8));
        return finish(offset + 3, "ret " + std::to_string(imm));
    }
    if (op == 0xE8 && size >= offset + 5)
    {
        const int32_t rel = static_cast<int32_t>(ReadU32Le(data + offset + 1));
        return finish(offset + 5, "call " + FormatHex(address + offset + 5 + rel));
    }
    if (op == 0xFF && size >= offset + 2)
    {
        const unsigned char modrm = data[offset + 1];
        const unsigned char reg = (modrm >> 3) & 7;
        const size_t length = ModRmInstructionLength(data, size, offset);
        if (length != 0 && reg == 2)
            return finish(length, std::string("call r/m ; modrm=") + FormatHex(modrm));
        if (length != 0 && reg == 4)
            return finish(length, std::string("jmp r/m ; modrm=") + FormatHex(modrm));
    }
    if (op == 0xE9 && size >= offset + 5)
    {
        const int32_t rel = static_cast<int32_t>(ReadU32Le(data + offset + 1));
        return finish(offset + 5, "jmp " + FormatHex(address + offset + 5 + rel));
    }
    if (op == 0xEB && size >= offset + 2)
    {
        const int8_t rel = static_cast<int8_t>(data[offset + 1]);
        return finish(offset + 2, "jmp " + FormatHex(address + offset + 2 + rel));
    }
    if (op >= 0x70 && op <= 0x7F && size >= offset + 2)
    {
        static const char* names[] = { "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg" };
        const int8_t rel = static_cast<int8_t>(data[offset + 1]);
        return finish(offset + 2, std::string(names[op - 0x70]) + " " + FormatHex(address + offset + 2 + rel));
    }
    if (op == 0x0F && size >= offset + 6 && data[offset + 1] >= 0x80 && data[offset + 1] <= 0x8F)
    {
        static const char* names[] = { "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg" };
        const int32_t rel = static_cast<int32_t>(ReadU32Le(data + offset + 2));
        return finish(offset + 6, std::string(names[data[offset + 1] - 0x80]) + " " + FormatHex(address + offset + 6 + rel));
    }
    if (op >= 0x50 && op <= 0x57) return finish(offset + 1, "push " + RegisterName(op - 0x50, rex_w ? 64 : 32, is_x64));
    if (op >= 0x58 && op <= 0x5F) return finish(offset + 1, "pop " + RegisterName(op - 0x58, rex_w ? 64 : 32, is_x64));
    if (op >= 0xB8 && op <= 0xBF && size >= offset + 5)
    {
        const uint32_t imm = ReadU32Le(data + offset + 1);
        return finish(offset + 5, "mov " + RegisterName(op - 0xB8, rex_w ? 64 : 32, is_x64) + ", " + FormatHex(static_cast<uintptr_t>(imm)));
    }
    if ((op == 0x89 || op == 0x8B || op == 0x8D || op == 0x01 || op == 0x03 || op == 0x29 || op == 0x2B || op == 0x31 || op == 0x33 || op == 0x39 || op == 0x3B) && size >= offset + 2)
    {
        const char* mnemonic = "op";
        switch (op)
        {
        case 0x89: mnemonic = "mov r/m, r"; break;
        case 0x8B: mnemonic = "mov r, r/m"; break;
        case 0x8D: mnemonic = "lea r, m"; break;
        case 0x01: mnemonic = "add r/m, r"; break;
        case 0x03: mnemonic = "add r, r/m"; break;
        case 0x29: mnemonic = "sub r/m, r"; break;
        case 0x2B: mnemonic = "sub r, r/m"; break;
        case 0x31: mnemonic = "xor r/m, r"; break;
        case 0x33: mnemonic = "xor r, r/m"; break;
        case 0x39: mnemonic = "cmp r/m, r"; break;
        case 0x3B: mnemonic = "cmp r, r/m"; break;
        }
        const unsigned char modrm = data[offset + 1];
        size_t length = ModRmInstructionLength(data, size, offset);
        if (length == 0)
            length = offset + 2;
        return finish(length, std::string(mnemonic) + " ; modrm=" + FormatHex(modrm));
    }

    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "db %02X", op);
    return finish(offset + 1, buffer);
}

std::vector<DecodedInstruction> DecodeInstructionBlock(uintptr_t base, const std::vector<unsigned char>& bytes, bool is_x64, size_t max_instructions)
{
    std::vector<DecodedInstruction> output;
    if (DecodeInstructionBlockWithCapstone(base, bytes, is_x64, max_instructions, output))
        return output;

    size_t offset = 0;
    while (offset < bytes.size() && output.size() < max_instructions)
    {
        DecodedInstruction ins = DecodeInstruction(base + offset, bytes.data() + offset, bytes.size() - offset, is_x64);
        const size_t length = std::max<size_t>(1, ins.bytes.size());
        output.push_back(std::move(ins));
        offset += length;
    }
    return output;
}

bool ParseHexAddress(const char* text, uintptr_t& value)
{
    if (!text || !*text)
        return false;
    char* end = nullptr;
    value = static_cast<uintptr_t>(std::strtoull(text, &end, 16));
    return end != text;
}

bool ParseHexBytes(const char* text, std::vector<unsigned char>& bytes)
{
    bytes.clear();
    std::stringstream stream(text ? text : "");
    std::string token;
    while (stream >> token)
    {
        char* end = nullptr;
        const unsigned long value = std::strtoul(token.c_str(), &end, 16);
        if (end == token.c_str() || value > 0xFF)
            return false;
        bytes.push_back(static_cast<unsigned char>(value));
    }
    return !bytes.empty();
}

bool ParseAobPattern(const char* text, BytePattern& pattern)
{
    pattern.bytes.clear();
    pattern.mask.clear();
    std::stringstream stream(text ? text : "");
    std::string token;
    while (stream >> token)
    {
        if (token == "?" || token == "??")
        {
            pattern.bytes.push_back(0);
            pattern.mask.push_back(false);
            continue;
        }
        char* end = nullptr;
        const unsigned long value = std::strtoul(token.c_str(), &end, 16);
        if (end == token.c_str() || value > 0xFF)
            return false;
        pattern.bytes.push_back(static_cast<unsigned char>(value));
        pattern.mask.push_back(true);
    }
    return !pattern.bytes.empty() && pattern.bytes.size() == pattern.mask.size();
}

template <typename T>
bool ParseTypedValue(const char* text, std::vector<unsigned char>& pattern)
{
    std::stringstream stream(text ? text : "");
    T value {};
    stream >> value;
    if (stream.fail())
        return false;
    const unsigned char* begin = reinterpret_cast<const unsigned char*>(&value);
    pattern.assign(begin, begin + sizeof(T));
    return true;
}

bool BuildScanPattern(ToolState& state, std::vector<unsigned char>& pattern)
{
    pattern.clear();
    switch (state.scan_type)
    {
    case 0: return ParseTypedValue<int8_t>(state.scan_value, pattern);
    case 1: return ParseTypedValue<int16_t>(state.scan_value, pattern);
    case 2: return ParseTypedValue<int32_t>(state.scan_value, pattern);
    case 3: return ParseTypedValue<int64_t>(state.scan_value, pattern);
    case 4: return ParseTypedValue<float>(state.scan_value, pattern);
    case 5: return ParseTypedValue<double>(state.scan_value, pattern);
    case 6:
        pattern.assign(state.scan_value, state.scan_value + std::strlen(state.scan_value));
        return !pattern.empty();
    case 7:
        return ParseHexBytes(state.scan_value, pattern);
    default:
        return false;
    }
}

bool BuildScanBytePattern(ToolState& state, BytePattern& pattern)
{
    pattern.bytes.clear();
    pattern.mask.clear();
    std::vector<unsigned char> exact;
    if (state.scan_type == 7)
        return ParseAobPattern(state.scan_value, pattern);
    if (!BuildScanPattern(state, exact))
        return false;
    pattern.bytes = exact;
    pattern.mask.assign(exact.size(), true);
    return !pattern.bytes.empty();
}

static bool IsPrintableAsciiByte(unsigned char value)
{
    return value >= 0x20 && value <= 0x7E;
}

static void AppendFilteredStringHits(uintptr_t base, const std::vector<unsigned char>& buffer, const std::vector<unsigned char>& needle, const std::string& text, bool wide, std::vector<StringResult>& results, size_t max_results, size_t search_limit)
{
    if (needle.empty() || buffer.size() < needle.size() || results.size() >= max_results)
        return;

    search_limit = std::min(search_limit, buffer.size() - needle.size() + 1);
    const unsigned char first = needle[0];
    const unsigned char* data = buffer.data();
    size_t offset = 0;
    while (offset < search_limit && results.size() < max_results)
    {
        const void* found = std::memchr(data + offset, first, search_limit - offset);
        if (!found)
            break;
        offset = static_cast<size_t>(static_cast<const unsigned char*>(found) - data);
        if (needle.size() == 1 || std::memcmp(data + offset, needle.data(), needle.size()) == 0)
            results.push_back(StringResult{ base + offset, text, wide });
        ++offset;
    }
}

static void ExtractFilteredStringsFromBuffer(uintptr_t base, const std::vector<unsigned char>& buffer, const std::string& filter, std::vector<StringResult>& results, size_t max_results, size_t search_limit)
{
    if (filter.empty() || buffer.empty() || results.size() >= max_results)
        return;

    std::vector<unsigned char> utf8(filter.begin(), filter.end());
    AppendFilteredStringHits(base, buffer, utf8, filter, false, results, max_results, search_limit);
    if (results.size() >= max_results)
        return;

    const std::wstring wide_filter = Utf8ToWide(filter);
    if (wide_filter.empty())
        return;
    std::vector<unsigned char> utf16;
    utf16.reserve(wide_filter.size() * sizeof(wchar_t));
    for (wchar_t ch : wide_filter)
    {
        const unsigned int value = static_cast<unsigned int>(ch);
        utf16.push_back(static_cast<unsigned char>(value & 0xffu));
        utf16.push_back(static_cast<unsigned char>((value >> 8) & 0xffu));
    }
    AppendFilteredStringHits(base, buffer, utf16, filter, true, results, max_results, search_limit);
}

void ExtractStringsFromBuffer(uintptr_t base, const std::vector<unsigned char>& buffer, int min_length, const std::string& filter, std::vector<StringResult>& results, size_t max_results)
{
    if (buffer.empty() || results.size() >= max_results)
        return;

    for (size_t i = 0; i < buffer.size() && results.size() < max_results;)
    {
        if (!IsPrintableAsciiByte(buffer[i]))
        {
            ++i;
            continue;
        }
        const size_t start = i;
        std::string text;
        while (i < buffer.size() && IsPrintableAsciiByte(buffer[i]))
            text.push_back(static_cast<char>(buffer[i++]));
        if (text.size() >= static_cast<size_t>(min_length) && (filter.empty() || text.find(filter) != std::string::npos))
            results.push_back(StringResult{ base + start, text, false });
    }

    for (size_t i = 0; i + 1 < buffer.size() && results.size() < max_results;)
    {
        if (buffer[i + 1] != 0 || !IsPrintableAsciiByte(buffer[i]))
        {
            i += 2;
            continue;
        }
        const size_t start = i;
        std::string text;
        while (i + 1 < buffer.size() && buffer[i + 1] == 0 && IsPrintableAsciiByte(buffer[i]))
        {
            text.push_back(static_cast<char>(buffer[i]));
            i += 2;
        }
        if (text.size() >= static_cast<size_t>(min_length) && (filter.empty() || text.find(filter) != std::string::npos))
            results.push_back(StringResult{ base + start, text, true });
    }
}

size_t ExtractStringsFromProcessRange(HANDLE process, int min_length, const std::string& filter, std::vector<StringResult>& results, size_t max_results, uintptr_t start_address, uint64_t size_limit, uint64_t max_bytes, uint32_t timeout_ms, StringScanStats* stats)
{
    results.clear();
    if (stats)
        *stats = {};
    if (!process || max_results == 0)
        return 0;

    min_length = std::clamp(min_length, 1, 256);
    constexpr SIZE_T kReadChunkBytes = 4ull * 1024ull * 1024ull;
    const size_t overlap = filter.empty() ? static_cast<size_t>(std::max(min_length, 2)) * 2u : std::max<size_t>(filter.size(), Utf8ToWide(filter).size() * sizeof(wchar_t));
    const unsigned long long started = GetTickCount64();
    const uintptr_t scan_start = start_address;
    const uintptr_t scan_end = size_limit == 0 || scan_start + size_limit < scan_start
        ? std::numeric_limits<uintptr_t>::max()
        : scan_start + static_cast<uintptr_t>(size_limit);
    uintptr_t address = scan_start;
    MEMORY_BASIC_INFORMATION mbi = {};
    while (results.size() < max_results && address < scan_end && VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == sizeof(mbi))
    {
        const uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const uintptr_t region_end = base + mbi.RegionSize;
        if (stats)
            stats->next_address = region_end;
        if (timeout_ms != 0 && GetTickCount64() - started >= timeout_ms)
        {
            if (stats)
            {
                stats->timed_out = true;
                stats->next_address = address;
            }
            break;
        }
        if (stats && stats->bytes_read >= max_bytes)
        {
            stats->max_bytes_reached = true;
            stats->next_address = address;
            break;
        }
        if (mbi.State == MEM_COMMIT && mbi.RegionSize > 0 && IsScannableProtect(mbi.Protect))
        {
            const uintptr_t read_begin = std::max(base, scan_start);
            const uintptr_t read_end = std::min(region_end, scan_end);
            if (stats)
                ++stats->regions;
            for (uintptr_t chunk_base = read_begin; chunk_base < read_end && results.size() < max_results;)
            {
                if (timeout_ms != 0 && GetTickCount64() - started >= timeout_ms)
                {
                    if (stats)
                    {
                        stats->timed_out = true;
                        stats->next_address = chunk_base;
                    }
                    break;
                }
                const uint64_t bytes_left = stats ? max_bytes - std::min(stats->bytes_read, max_bytes) : max_bytes;
                if (bytes_left == 0)
                {
                    if (stats)
                    {
                        stats->max_bytes_reached = true;
                        stats->next_address = chunk_base;
                    }
                    break;
                }
                const uint64_t remaining = static_cast<uint64_t>(read_end - chunk_base);
                const SIZE_T scan_span = static_cast<SIZE_T>(std::min<uint64_t>({ remaining, kReadChunkBytes, bytes_left }));
                const SIZE_T overlap_bytes = static_cast<SIZE_T>(std::min<uint64_t>(remaining > scan_span ? remaining - scan_span : 0, overlap));
                std::vector<unsigned char> buffer(scan_span + overlap_bytes);
                SIZE_T read = 0;
                if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(chunk_base), buffer.data(), buffer.size(), &read) && read >= static_cast<SIZE_T>(min_length))
                {
                    if (stats)
                    {
                        ++stats->chunks;
                        stats->bytes_read += read;
                    }
                    buffer.resize(read);
                    const size_t search_limit = std::min<size_t>(scan_span, buffer.size());
                    if (filter.empty())
                        ExtractStringsFromBuffer(chunk_base, buffer, min_length, filter, results, max_results);
                    else
                        ExtractFilteredStringsFromBuffer(chunk_base, buffer, filter, results, max_results, search_limit);
                }
                if (read_end - chunk_base <= scan_span)
                    break;
                chunk_base += scan_span;
                if (stats)
                    stats->next_address = chunk_base;
            }
            if (stats && (stats->timed_out || stats->max_bytes_reached))
                break;
        }
        if (region_end <= address)
            break;
        address = region_end;
    }
    if (stats)
    {
        stats->result_limit_reached = results.size() >= max_results;
        if (stats->next_address == 0)
            stats->next_address = address;
    }
    return results.size();
}

size_t ExtractStringsFromProcess(HANDLE process, int min_length, const std::string& filter, std::vector<StringResult>& results, size_t max_results)
{
    return ExtractStringsFromProcessRange(process, min_length, filter, results, max_results, 0, 0, 8ull * 1024ull * 1024ull * 1024ull, 0, nullptr);
}

void SearchBuffer(uintptr_t base, const std::vector<unsigned char>& buffer, const BytePattern& pattern)
{
    if (pattern.bytes.empty() || buffer.size() < pattern.bytes.size())
        return;
    constexpr size_t kMaxResults = 100000;
    for (size_t i = 0; i <= buffer.size() - pattern.bytes.size(); ++i)
    {
        bool matched = true;
        for (size_t j = 0; j < pattern.bytes.size(); ++j)
        {
            if (pattern.mask[j] && buffer[i + j] != pattern.bytes[j])
            {
                matched = false;
                break;
            }
        }
        if (!matched)
            continue;

        ScanResult result;
        result.address = base + i;
        result.value.assign(buffer.begin() + static_cast<ptrdiff_t>(i), buffer.begin() + static_cast<ptrdiff_t>(i + pattern.bytes.size()));
        const size_t preview_size = std::min<size_t>(16, buffer.size() - i);
        result.preview.assign(buffer.begin() + static_cast<ptrdiff_t>(i), buffer.begin() + static_cast<ptrdiff_t>(i + preview_size));
        g_scan_results.push_back(result);
        if (g_scan_results.size() >= kMaxResults)
            return;
    }
}

void SearchBufferToResults(uintptr_t base, const std::vector<unsigned char>& buffer, const BytePattern& pattern, std::vector<ScanResult>& results, size_t max_results)
{
    SearchBufferToResultsFast(base, buffer, pattern, results, max_results);
}

static bool PatternMatchesAt(const unsigned char* data, const BytePattern& pattern)
{
    for (size_t j = 0; j < pattern.bytes.size(); ++j)
    {
        if (pattern.mask[j] && data[j] != pattern.bytes[j])
            return false;
    }
    return true;
}

static void AppendScanHit(uintptr_t address, const std::vector<unsigned char>& buffer, size_t offset, size_t value_size, std::vector<ScanResult>& results)
{
    ScanResult result;
    result.address = address;
    result.value.assign(buffer.begin() + static_cast<ptrdiff_t>(offset), buffer.begin() + static_cast<ptrdiff_t>(offset + value_size));
    const size_t preview_size = std::min<size_t>(16, buffer.size() - offset);
    result.preview.assign(buffer.begin() + static_cast<ptrdiff_t>(offset), buffer.begin() + static_cast<ptrdiff_t>(offset + preview_size));
    results.push_back(std::move(result));
    g_scan_progress_results.store(static_cast<uint64_t>(results.size()), std::memory_order_relaxed);
}

static void SearchBufferRangeToResultsFast(uintptr_t base, const std::vector<unsigned char>& buffer, const BytePattern& pattern, std::vector<ScanResult>& results, size_t max_results, size_t begin_offset, size_t end_offset)
{
    if (pattern.bytes.empty() || buffer.size() < pattern.bytes.size() || results.size() >= max_results)
        return;

    const size_t pattern_size = pattern.bytes.size();
    const size_t last_start = buffer.size() - pattern_size + 1;
    begin_offset = std::min(begin_offset, last_start);
    end_offset = std::min(end_offset, last_start);
    if (begin_offset >= end_offset)
        return;

    bool full_mask = true;
    for (bool bit : pattern.mask)
    {
        if (!bit)
        {
            full_mask = false;
            break;
        }
    }

    if (full_mask)
    {
        const unsigned char first = pattern.bytes[0];
        const unsigned char* data = buffer.data();
        size_t i = begin_offset;
        while (i < end_offset && results.size() < max_results)
        {
            const void* found = std::memchr(data + i, first, end_offset - i);
            if (!found)
                break;
            i = static_cast<size_t>(static_cast<const unsigned char*>(found) - data);
            if (pattern_size == 1 || std::memcmp(data + i, pattern.bytes.data(), pattern_size) == 0)
                AppendScanHit(base + i, buffer, i, pattern_size, results);
            ++i;
        }
        return;
    }

    size_t anchor = pattern_size;
    for (size_t j = 0; j < pattern_size; ++j)
    {
        if (pattern.mask[j])
        {
            anchor = j;
            break;
        }
    }
    if (anchor == pattern_size)
    {
        for (size_t i = begin_offset; i < end_offset && results.size() < max_results; ++i)
            AppendScanHit(base + i, buffer, i, pattern_size, results);
        return;
    }

    const unsigned char anchor_byte = pattern.bytes[anchor];
    const unsigned char* data = buffer.data();
    size_t i = begin_offset;
    while (i < end_offset && results.size() < max_results)
    {
        const size_t anchor_search_start = i + anchor;
        if (anchor_search_start >= buffer.size())
            break;
        const size_t anchor_search_end = end_offset + anchor;
        const void* found = std::memchr(data + anchor_search_start, anchor_byte, anchor_search_end - anchor_search_start);
        if (!found)
            break;
        const size_t found_offset = static_cast<size_t>(static_cast<const unsigned char*>(found) - data);
        i = found_offset - anchor;
        if (i < end_offset && PatternMatchesAt(data + i, pattern))
            AppendScanHit(base + i, buffer, i, pattern_size, results);
        ++i;
    }
}

void SearchBufferToResultsFast(uintptr_t base, const std::vector<unsigned char>& buffer, const BytePattern& pattern, std::vector<ScanResult>& results, size_t max_results)
{
    const size_t end_offset = pattern.bytes.empty() || buffer.size() < pattern.bytes.size() ? 0 : buffer.size() - pattern.bytes.size() + 1;
    SearchBufferRangeToResultsFast(base, buffer, pattern, results, max_results, 0, end_offset);
}

ScanJobResult ExecuteScanJob(ScanJobRequest request)
{
    ScanJobResult result;
    result.kind = request.kind;
    HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, request.pid);
    if (!process)
    {
        result.message = "OpenProcess failed for scan job.";
        return result;
    }

    ToolState scan_state;
    scan_state.scan_type = request.scan_type;
    scan_state.scan_filter = request.scan_filter;
    scan_state.pointer_width = request.pointer_width;
    scan_state.pointer_depth = request.pointer_depth;
    scan_state.pointer_max_results = request.pointer_max_results;
    scan_state.string_min_length = request.string_min_length;
    std::snprintf(scan_state.scan_value, sizeof(scan_state.scan_value), "%s", request.scan_value.c_str());
    std::snprintf(scan_state.address, sizeof(scan_state.address), "%s", request.address_text.c_str());
    std::snprintf(scan_state.string_filter, sizeof(scan_state.string_filter), "%s", request.string_filter.c_str());

    if (request.kind == ScanJobKind::First)
    {
        const bool unknown_initial = request.scan_filter == 5 && IsNumericScanType(request.scan_type);
        BytePattern pattern;
        const size_t unknown_value_size = ScanValueSize(request.scan_type);
        if (!unknown_initial && !BuildScanBytePattern(scan_state, pattern))
        {
            CloseHandle(process);
            result.message = "Invalid scan value.";
            return result;
        }
        if (unknown_initial)
        {
            pattern.bytes.resize(unknown_value_size);
            pattern.mask.assign(unknown_value_size, true);
        }

        constexpr size_t kMaxResults = 100000;
        constexpr SIZE_T kMaxRegionBytes = 128ull * 1024ull * 1024ull;
        for (const MemoryRegion& region : request.regions)
        {
            if (result.scan_results.size() >= kMaxResults)
                break;
            if (region.state != MEM_COMMIT || region.size == 0 || region.size > kMaxRegionBytes)
                continue;
            if (region.protect & PAGE_GUARD)
                continue;
            const DWORD protect = region.protect & 0xff;
            if (protect == PAGE_NOACCESS || protect == PAGE_EXECUTE)
                continue;

            std::vector<unsigned char> buffer(region.size);
            SIZE_T read = 0;
            if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(region.base), buffer.data(), buffer.size(), &read) || read < pattern.bytes.size())
                continue;
            buffer.resize(read);
            if (unknown_initial)
            {
                for (size_t i = 0; i + unknown_value_size <= buffer.size() && result.scan_results.size() < kMaxResults; i += unknown_value_size)
                {
                    ScanResult hit;
                    hit.address = region.base + i;
                    hit.value.assign(buffer.begin() + static_cast<ptrdiff_t>(i), buffer.begin() + static_cast<ptrdiff_t>(i + unknown_value_size));
                    const size_t preview_size = std::min<size_t>(16, buffer.size() - i);
                    hit.preview.assign(buffer.begin() + static_cast<ptrdiff_t>(i), buffer.begin() + static_cast<ptrdiff_t>(i + preview_size));
                    result.scan_results.push_back(std::move(hit));
                }
            }
            else
            {
                SearchBufferToResults(region.base, buffer, pattern, result.scan_results, kMaxResults);
            }
        }
        result.ok = true;
        result.message = result.scan_results.empty() ? "Scan completed: no results." : (unknown_initial ? "Unknown initial scan snapshot completed." : "Scan completed.");
    }
    else if (request.kind == ScanJobKind::Next)
    {
        std::vector<unsigned char> target_value;
        if (request.scan_filter == 0)
        {
            if (!BuildScanPattern(scan_state, target_value))
            {
                CloseHandle(process);
                result.message = "Invalid scan value.";
                return result;
            }
        }

        std::vector<ScanResult> previous_results = std::move(request.previous_results);
        std::sort(previous_results.begin(), previous_results.end(), [](const ScanResult& lhs, const ScanResult& rhs) {
            return lhs.address < rhs.address;
        });

        SetScanProgressTotal(static_cast<uint64_t>(previous_results.size()));
        result.scan_results.reserve(previous_results.size());
        constexpr uintptr_t kNextReadChunkBytes = 4ull * 1024ull * 1024ull;
        size_t index = 0;
        while (index < previous_results.size())
        {
            const ScanResult& first_result = previous_results[index];
            const size_t first_value_size = !first_result.value.empty() ? first_result.value.size() : target_value.size();
            if (first_value_size == 0)
            {
                AddScanProgress(1);
                ++index;
                continue;
            }

            MEMORY_BASIC_INFORMATION mbi = {};
            if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(first_result.address), &mbi, sizeof(mbi)) != sizeof(mbi) ||
                mbi.State != MEM_COMMIT || !IsScannableProtect(mbi.Protect))
            {
                AddScanProgress(1);
                ++index;
                continue;
            }

            const uintptr_t region_end = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
            const uintptr_t group_base = first_result.address;
            const uintptr_t group_limit = std::min<uintptr_t>(region_end, group_base + kNextReadChunkBytes);
            uintptr_t group_end = group_base + first_value_size;
            size_t group_last = index + 1;
            while (group_last < previous_results.size())
            {
                const ScanResult& candidate = previous_results[group_last];
                const size_t candidate_value_size = !candidate.value.empty() ? candidate.value.size() : target_value.size();
                if (candidate_value_size == 0 || candidate.address >= group_limit)
                    break;
                group_end = std::max<uintptr_t>(group_end, candidate.address + candidate_value_size);
                ++group_last;
            }

            SetScanProgressText("Filtering " + FormatHex(group_base));
            std::vector<unsigned char> buffer(static_cast<size_t>(group_end - group_base));
            SIZE_T read = 0;
            const bool block_read_ok = !buffer.empty() &&
                ReadProcessMemory(process, reinterpret_cast<LPCVOID>(group_base), buffer.data(), buffer.size(), &read) &&
                read != 0;
            if (block_read_ok)
                buffer.resize(read);

            for (size_t i = index; i < group_last; ++i)
            {
                const ScanResult& old_result = previous_results[i];
                const size_t value_size = !old_result.value.empty() ? old_result.value.size() : target_value.size();
                if (value_size == 0)
                {
                    AddScanProgress(1);
                    continue;
                }

                std::vector<unsigned char> bytes(value_size);
                bool read_ok = false;
                if (block_read_ok)
                {
                    const size_t offset = static_cast<size_t>(old_result.address - group_base);
                    if (offset + value_size <= buffer.size())
                    {
                        std::memcpy(bytes.data(), buffer.data() + offset, value_size);
                        read_ok = true;
                    }
                }

                if (!read_ok)
                {
                    SIZE_T single_read = 0;
                    read_ok = ReadProcessMemory(process, reinterpret_cast<LPCVOID>(old_result.address), bytes.data(), bytes.size(), &single_read) && single_read == value_size;
                }

                if (!read_ok || !ScanFilterMatches(scan_state, old_result.value, bytes, target_value))
                {
                    AddScanProgress(1);
                    continue;
                }

                ScanResult hit;
                hit.address = old_result.address;
                hit.value = std::move(bytes);
                const size_t preview_size = std::min<size_t>(16, std::max<size_t>(hit.value.size(), old_result.preview.size()));
                const size_t offset = static_cast<size_t>(old_result.address - group_base);
                if (block_read_ok && offset < buffer.size())
                {
                    const size_t available = std::min<size_t>(preview_size, buffer.size() - offset);
                    hit.preview.assign(buffer.begin() + static_cast<ptrdiff_t>(offset), buffer.begin() + static_cast<ptrdiff_t>(offset + available));
                }
                if (hit.preview.empty())
                    hit.preview = hit.value;
                result.scan_results.push_back(std::move(hit));
                g_scan_progress_results.store(static_cast<uint64_t>(result.scan_results.size()), std::memory_order_relaxed);
                AddScanProgress(1);
            }

            index = group_last;
        }
        result.ok = true;
        result.message = result.scan_results.empty() ? "Next scan completed: no results." : "Next scan completed.";
    }
    else if (request.kind == ScanJobKind::Pointer)
    {
        uintptr_t target = 0;
        if (!ParseHexAddress(request.scan_value.empty() ? request.address_text.c_str() : request.scan_value.c_str(), target))
        {
            CloseHandle(process);
            result.message = "Invalid pointer target address.";
            return result;
        }
        PointerScanProcess(process, target, request.pointer_width == 8, result.scan_results, static_cast<size_t>(request.pointer_max_results));
        result.ok = true;
        result.message = result.scan_results.empty() ? "Pointer scan completed: no results." : "Pointer scan completed.";
    }
    else if (request.kind == ScanJobKind::PointerMulti)
    {
        uintptr_t target = 0;
        if (!ParseHexAddress(request.scan_value.empty() ? request.address_text.c_str() : request.scan_value.c_str(), target))
        {
            CloseHandle(process);
            result.message = "Invalid pointer target address.";
            return result;
        }
        PointerScanMultiLevel(process, target, request.pointer_width == 8, request.pointer_depth, result.pointer_paths, static_cast<size_t>(request.pointer_max_results));
        result.ok = true;
        result.message = result.pointer_paths.empty() ? "Multi-level pointer scan completed: no results." : "Multi-level pointer scan completed.";
    }
    else if (request.kind == ScanJobKind::Strings)
    {
        ExtractStringsFromProcess(process, request.string_min_length, request.string_filter, result.string_results, 100000);
        result.ok = true;
        result.message = result.string_results.empty() ? "String extraction completed: no results." : "String extraction completed.";
    }

    CloseHandle(process);
    return result;
}

bool StartScanJob(ToolState& state, ScanJobRequest request)
{
    if (g_scan_job_running.load())
    {
        AddLog(state, "A scan is already running.");
        return false;
    }
    if (g_scan_job_thread.joinable())
        g_scan_job_thread.join();
    if (request.pid == 0)
    {
        AddLog(state, "No attached process.");
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(g_scan_job_mutex);
        g_scan_job_ready = false;
        g_scan_job_result = {};
    }
    ResetScanProgress("Preparing scan...");
    g_scan_job_running = true;
    g_scan_job_thread = std::thread([request = std::move(request)]() mutable {
        ScanJobResult result = ExecuteScanJob(std::move(request));
        {
            std::lock_guard<std::mutex> lock(g_scan_job_mutex);
            g_scan_job_result = std::move(result);
            g_scan_job_ready = true;
        }
        SetScanProgressText("Scan finished.");
        g_scan_job_running = false;
    });
    AddLog(state, "Scan started in background.");
    return true;
}

void DrainScanJob(ToolState& state)
{
    ScanJobResult result;
    {
        std::lock_guard<std::mutex> lock(g_scan_job_mutex);
        if (!g_scan_job_ready)
            return;
        result = std::move(g_scan_job_result);
        g_scan_job_result = {};
        g_scan_job_ready = false;
    }
    if (g_scan_job_thread.joinable())
        g_scan_job_thread.join();

    if (!result.ok)
    {
        AddLog(state, result.message.empty() ? "Scan failed." : result.message.c_str());
        return;
    }

    if (result.kind == ScanJobKind::Strings)
    {
        g_string_results = std::move(result.string_results);
        state.selected_string_result = -1;
    }
    else if (result.kind == ScanJobKind::PointerMulti)
    {
        g_pointer_paths = std::move(result.pointer_paths);
        state.selected_scan_result = -1;
    }
    else
    {
        g_scan_results = std::move(result.scan_results);
        state.selected_scan_result = -1;
    }

    AddLog(state, result.message.c_str());
    if (result.kind == ScanJobKind::First || result.kind == ScanJobKind::Next)
        DispatchPluginEventAsync(LDT_PLUGIN_EVENT_SCAN_COMPLETE, state.attached_pid, 0, 0, g_scan_results.size(), result.message);
}

size_t PointerScanProcess(HANDLE process, uintptr_t target, bool pointer64, std::vector<ScanResult>& results, size_t max_results)
{
    results.clear();
    if (!process || target == 0 || max_results == 0)
        return 0;

    std::vector<unsigned char> target_bytes(pointer64 ? 8 : 4);
    if (pointer64)
    {
        const uint64_t value = static_cast<uint64_t>(target);
        std::memcpy(target_bytes.data(), &value, sizeof(value));
    }
    else
    {
        const uint32_t value = static_cast<uint32_t>(target & 0xffffffffu);
        std::memcpy(target_bytes.data(), &value, sizeof(value));
    }

    BytePattern pattern;
    pattern.bytes = target_bytes;
    pattern.mask.assign(target_bytes.size(), true);

    constexpr SIZE_T kMaxRegionBytes = 128ull * 1024ull * 1024ull;
    uintptr_t address = 0;
    MEMORY_BASIC_INFORMATION mbi = {};
    while (results.size() < max_results && VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == sizeof(mbi))
    {
        const uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const uintptr_t end = base + mbi.RegionSize;
        const DWORD protect = mbi.Protect & 0xff;
        if (mbi.State == MEM_COMMIT && mbi.RegionSize <= kMaxRegionBytes && !(mbi.Protect & PAGE_GUARD) && protect != PAGE_NOACCESS)
        {
            std::vector<unsigned char> buffer(mbi.RegionSize);
            SIZE_T read = 0;
            if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base), buffer.data(), buffer.size(), &read) && read >= pattern.bytes.size())
            {
                buffer.resize(read);
                for (size_t i = 0; results.size() < max_results && i <= buffer.size() - pattern.bytes.size(); i += 1)
                {
                    if (std::memcmp(buffer.data() + i, pattern.bytes.data(), pattern.bytes.size()) != 0)
                        continue;
                    ScanResult result;
                    result.address = base + i;
                    result.value = target_bytes;
                    result.preview = target_bytes;
                    results.push_back(std::move(result));
                }
            }
        }
        if (end <= address)
            break;
        address = end;
    }
    return results.size();
}

std::string FormatPointerPath(const PointerPath& path)
{
    std::ostringstream out;
    out << FormatHex(path.base);
    for (uintptr_t hop : path.chain)
        out << " -> " << FormatHex(hop);
    return out.str();
}

size_t PointerScanMultiLevel(HANDLE process, uintptr_t target, bool pointer64, int max_depth, std::vector<PointerPath>& paths, size_t max_results)
{
    paths.clear();
    if (!process || target == 0 || max_depth <= 0 || max_results == 0)
        return 0;

    max_depth = std::min(max_depth, 5);
    std::vector<PointerPath> frontier;
    PointerPath root;
    root.base = target;
    root.target = target;
    frontier.push_back(root);

    for (int depth = 1; depth <= max_depth && !frontier.empty() && paths.size() < max_results; ++depth)
    {
        std::vector<PointerPath> next_frontier;
        for (const PointerPath& current : frontier)
        {
            std::vector<ScanResult> refs;
            PointerScanProcess(process, current.base, pointer64, refs, std::min<size_t>(max_results, 4096));
            for (const ScanResult& ref : refs)
            {
                PointerPath path;
                path.base = ref.address;
                path.target = target;
                path.chain.insert(path.chain.end(), current.chain.begin(), current.chain.end());
                path.chain.push_back(target);
                paths.push_back(path);
                if (depth < max_depth)
                {
                    PointerPath frontier_item = path;
                    frontier_item.base = ref.address;
                    next_frontier.push_back(frontier_item);
                }
                if (paths.size() >= max_results)
                    break;
            }
            if (paths.size() >= max_results)
                break;
        }
        frontier.swap(next_frontier);
    }
    return paths.size();
}

template <typename T>
T ReadScanValue(const std::vector<unsigned char>& value)
{
    T result {};
    if (value.size() >= sizeof(T))
        std::memcpy(&result, value.data(), sizeof(T));
    return result;
}

double ScanValueAsDouble(int scan_type, const std::vector<unsigned char>& value)
{
    switch (scan_type)
    {
    case 0: return static_cast<double>(ReadScanValue<int8_t>(value));
    case 1: return static_cast<double>(ReadScanValue<int16_t>(value));
    case 2: return static_cast<double>(ReadScanValue<int32_t>(value));
    case 3: return static_cast<double>(ReadScanValue<int64_t>(value));
    case 4: return static_cast<double>(ReadScanValue<float>(value));
    case 5: return ReadScanValue<double>(value);
    default: return 0.0;
    }
}

bool IsNumericScanType(int scan_type)
{
    return scan_type >= 0 && scan_type <= 5;
}

size_t ScanValueSize(int scan_type)
{
    switch (scan_type)
    {
    case 0: return sizeof(int8_t);
    case 1: return sizeof(int16_t);
    case 2: return sizeof(int32_t);
    case 3: return sizeof(int64_t);
    case 4: return sizeof(float);
    case 5: return sizeof(double);
    default: return 0;
    }
}

bool IsScannableProtect(DWORD protect)
{
    if (protect & (PAGE_GUARD | PAGE_NOACCESS))
        return false;
    switch (protect & 0xff)
    {
    case PAGE_READONLY:
    case PAGE_READWRITE:
    case PAGE_WRITECOPY:
    case PAGE_EXECUTE_READ:
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY:
        return true;
    default:
        return false;
    }
}

void ResetScanProgress(const char* text)
{
    g_scan_progress_done = 0;
    g_scan_progress_total = 0;
    g_scan_progress_results = 0;
    std::lock_guard<std::mutex> lock(g_scan_progress_mutex);
    g_scan_progress_text = text ? text : "";
}

void SetScanProgressText(const std::string& text)
{
    std::lock_guard<std::mutex> lock(g_scan_progress_mutex);
    g_scan_progress_text = text;
}

std::string GetScanProgressText()
{
    std::lock_guard<std::mutex> lock(g_scan_progress_mutex);
    return g_scan_progress_text;
}

void AddScanProgress(uint64_t amount)
{
    g_scan_progress_done.fetch_add(amount, std::memory_order_relaxed);
}

void SetScanProgressTotal(uint64_t total)
{
    g_scan_progress_total.store(total, std::memory_order_relaxed);
}

std::string StructureRowJson(uintptr_t address, size_t offset, const std::vector<unsigned char>& row)
{
    std::ostringstream out;
    std::string ascii;
    for (unsigned char ch : row)
        ascii += (ch >= 32 && ch <= 126) ? static_cast<char>(ch) : '.';

    out << "{\"offset\":" << offset
        << ",\"address\":\"" << FormatHex(address + offset)
        << "\",\"hex\":\"" << FormatBytes(row, 64)
        << "\",\"ascii\":\"" << JsonEscape(ascii) << "\"";

    if (row.size() >= sizeof(uint8_t))
        out << ",\"int8\":" << static_cast<int>(static_cast<int8_t>(row[0]))
            << ",\"uint8\":" << static_cast<unsigned int>(row[0]);
    if (row.size() >= sizeof(uint16_t))
    {
        int16_t svalue = 0;
        uint16_t uvalue = 0;
        std::memcpy(&svalue, row.data(), sizeof(svalue));
        std::memcpy(&uvalue, row.data(), sizeof(uvalue));
        out << ",\"int16\":" << svalue << ",\"uint16\":" << uvalue;
    }
    if (row.size() >= sizeof(uint32_t))
    {
        int32_t svalue = 0;
        uint32_t uvalue = 0;
        float fvalue = 0.0f;
        std::memcpy(&svalue, row.data(), sizeof(svalue));
        std::memcpy(&uvalue, row.data(), sizeof(uvalue));
        std::memcpy(&fvalue, row.data(), sizeof(fvalue));
        out << ",\"int32\":" << svalue
            << ",\"uint32\":" << uvalue
            << ",\"float\":" << fvalue;
    }
    if (row.size() >= sizeof(uint64_t))
    {
        int64_t svalue = 0;
        uint64_t uvalue = 0;
        double dvalue = 0.0;
        std::memcpy(&svalue, row.data(), sizeof(svalue));
        std::memcpy(&uvalue, row.data(), sizeof(uvalue));
        std::memcpy(&dvalue, row.data(), sizeof(dvalue));
        out << ",\"int64\":" << svalue
            << ",\"uint64\":" << uvalue
            << ",\"double\":" << dvalue;
    }
    const size_t pointer_size = sizeof(void*) == 8 ? sizeof(uint64_t) : sizeof(uint32_t);
    if (row.size() >= pointer_size)
    {
        uintptr_t pointer = 0;
        std::memcpy(&pointer, row.data(), pointer_size);
        out << ",\"pointer\":\"" << FormatHex(pointer) << "\"";
    }
    out << "}";
    return out.str();
}

bool ScanFilterMatches(const ToolState& state, const std::vector<unsigned char>& old_value, const std::vector<unsigned char>& new_value, const std::vector<unsigned char>& target_value)
{
    const bool equals_target = new_value == target_value;
    const bool changed = new_value != old_value;
    switch (state.scan_filter)
    {
    case 0:
        return equals_target;
    case 1:
        return changed;
    case 2:
        return !changed;
    case 3:
        if (state.scan_type > 5)
            return false;
        return ScanValueAsDouble(state.scan_type, new_value) > ScanValueAsDouble(state.scan_type, old_value);
    case 4:
        if (state.scan_type > 5)
            return false;
        return ScanValueAsDouble(state.scan_type, new_value) < ScanValueAsDouble(state.scan_type, old_value);
    default:
        return equals_target;
    }
}

std::string ProtectionToString(DWORD protect)
{
    if (protect & PAGE_GUARD) return "GUARD";
    switch (protect & 0xff)
    {
    case PAGE_NOACCESS: return "NOACCESS";
    case PAGE_READONLY: return "R";
    case PAGE_READWRITE: return "RW";
    case PAGE_WRITECOPY: return "WC";
    case PAGE_EXECUTE: return "X";
    case PAGE_EXECUTE_READ: return "XR";
    case PAGE_EXECUTE_READWRITE: return "XRW";
    case PAGE_EXECUTE_WRITECOPY: return "XWC";
    default: return "-";
    }
}

DWORD ProtectModeToValue(int mode)
{
    switch (mode)
    {
    case 0: return PAGE_NOACCESS;
    case 1: return PAGE_READONLY;
    case 2: return PAGE_READWRITE;
    case 3: return PAGE_EXECUTE;
    case 4: return PAGE_EXECUTE_READ;
    case 5: return PAGE_EXECUTE_READWRITE;
    default: return PAGE_READWRITE;
    }
}

bool ParseProtectionName(const std::string& text, DWORD& protect)
{
    std::string value = text;
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
    if (value == "NOACCESS" || value == "PAGE_NOACCESS") protect = PAGE_NOACCESS;
    else if (value == "R" || value == "READONLY" || value == "PAGE_READONLY") protect = PAGE_READONLY;
    else if (value == "RW" || value == "READWRITE" || value == "PAGE_READWRITE") protect = PAGE_READWRITE;
    else if (value == "X" || value == "EXECUTE" || value == "PAGE_EXECUTE") protect = PAGE_EXECUTE;
    else if (value == "XR" || value == "EXECUTE_READ" || value == "PAGE_EXECUTE_READ") protect = PAGE_EXECUTE_READ;
    else if (value == "XRW" || value == "EXECUTE_READWRITE" || value == "PAGE_EXECUTE_READWRITE") protect = PAGE_EXECUTE_READWRITE;
    else return false;
    return true;
}

std::string StateToString(DWORD state)
{
    switch (state)
    {
    case MEM_COMMIT: return "COMMIT";
    case MEM_RESERVE: return "RESERVE";
    case MEM_FREE: return "FREE";
    default: return "-";
    }
}

std::string TypeToString(DWORD type)
{
    switch (type)
    {
    case MEM_IMAGE: return "IMAGE";
    case MEM_MAPPED: return "MAPPED";
    case MEM_PRIVATE: return "PRIVATE";
    default: return "-";
    }
}

void RefreshProcesses(ToolState& state)
{
    g_processes.clear();
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
    {
        AddLog(state, "CreateToolhelp32Snapshot failed.");
        return;
    }

    PROCESSENTRY32W entry = {};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot, &entry))
    {
        do
        {
            ProcessInfo info;
            info.pid = entry.th32ProcessID;
            info.name = WideToUtf8(entry.szExeFile);
            info.arch = "?";
            info.integrity = "?";
            ProcessIdToSessionId(entry.th32ProcessID, &info.session_id);

            HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID);
            if (process)
            {
                USHORT process_machine = 0;
                USHORT native_machine = 0;
                if (IsWow64Process2(process, &process_machine, &native_machine))
                    info.arch = process_machine == IMAGE_FILE_MACHINE_I386 ? "x86" : "x64";

                wchar_t path[MAX_PATH] = {};
                DWORD length = MAX_PATH;
                if (QueryFullProcessImageNameW(process, 0, path, &length))
                    info.path = WideToUtf8(path);
                info.integrity = QueryProcessIntegrity(process);
                CloseHandle(process);
            }
            g_processes.push_back(info);
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    AddLog(state, "Process list refreshed.");
}

void AttachProcess(ToolState& state, DWORD pid)
{
    if (pid == 0)
    {
        AddLog(state, "Invalid PID.");
        return;
    }
    if (state.process_handle)
    {
        CloseHandle(state.process_handle);
        state.process_handle = nullptr;
        state.attached_pid = 0;
    }

    HANDLE process = OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION,
        FALSE,
        pid);
    if (!process)
    {
        AddLog(state, "OpenProcess failed. Try a process owned by current user or run as administrator.");
        return;
    }

    state.process_handle = process;
    state.attached_pid = pid;
    RefreshMemoryRegions(state);
    RefreshModules(state);
    RefreshThreads(state);
    OpenDefaultDebugViews(state);
    AddLog(state, "Process attached.");
    DispatchPluginEventAsync(LDT_PLUGIN_EVENT_ATTACH, pid, 0, 0, 0, "Process attached.");
}

void OpenDefaultDebugViews(ToolState& state)
{
    state.show_processes = true;
    state.show_memory = true;
    state.show_hex = true;
    state.show_disasm = true;
    state.show_modules = true;
    state.show_registers = true;
    state.show_threads = true;
    state.show_log = true;
}

void RefreshMemoryRegions(ToolState& state)
{
    g_regions.clear();
    state.selected_region = -1;
    if (!state.process_handle)
    {
        AddLog(state, "No attached process.");
        return;
    }

    uintptr_t address = 0;
    MEMORY_BASIC_INFORMATION mbi = {};
    while (VirtualQueryEx(state.process_handle, reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == sizeof(mbi))
    {
        MemoryRegion region;
        region.base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        region.size = mbi.RegionSize;
        region.end = region.base + region.size;
        region.protect = mbi.Protect;
        region.state = mbi.State;
        region.type = mbi.Type;
        if (region.state == MEM_COMMIT)
            g_regions.push_back(region);
        if (region.end <= address)
            break;
        address = region.end;
    }
    AddLog(state, "Memory regions refreshed.");
}

void ProtectSelectedRegion(ToolState& state)
{
    if (!state.process_handle || state.selected_region < 0 || state.selected_region >= static_cast<int>(g_regions.size()))
    {
        AddLog(state, "No attached process or selected region.");
        return;
    }

    MemoryRegion& region = g_regions[state.selected_region];
    DWORD old_protect = 0;
    const DWORD new_protect = ProtectModeToValue(state.protect_mode);
    if (!VirtualProtectEx(state.process_handle, reinterpret_cast<LPVOID>(region.base), region.size, new_protect, &old_protect))
    {
        AddLog(state, "VirtualProtectEx failed.");
        return;
    }

    std::string log = "Memory protection changed: ";
    log += FormatHex(region.base);
    log += " old=";
    log += ProtectionToString(old_protect);
    log += " new=";
    log += ProtectionToString(new_protect);
    AddLog(state, log.c_str());
    RefreshMemoryRegions(state);
}

void AllocateMemoryInTarget(ToolState& state)
{
    if (!state.process_handle)
    {
        AddLog(state, "No attached process.");
        return;
    }

    const SIZE_T size = static_cast<SIZE_T>(std::clamp(state.alloc_size, 1, 64 * 1024 * 1024));
    LPVOID remote = VirtualAllocEx(state.process_handle, nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote)
    {
        AddLog(state, "VirtualAllocEx failed.");
        return;
    }

    std::snprintf(state.address, sizeof(state.address), "%llX", static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(remote)));
    std::string log = "Allocated target memory: ";
    log += FormatHex(reinterpret_cast<uintptr_t>(remote));
    log += " size=";
    log += std::to_string(static_cast<unsigned long long>(size));
    AddLog(state, log.c_str());
    RefreshMemoryRegions(state);
}

void FreeMemoryAtAddress(ToolState& state)
{
    if (!state.process_handle)
    {
        AddLog(state, "No attached process.");
        return;
    }

    uintptr_t address = 0;
    if (!ParseHexAddress(state.address, address))
    {
        AddLog(state, "Invalid free address.");
        return;
    }

    if (!VirtualFreeEx(state.process_handle, reinterpret_cast<LPVOID>(address), 0, MEM_RELEASE))
    {
        AddLog(state, "VirtualFreeEx failed.");
        return;
    }

    std::string log = "Freed target memory: ";
    log += FormatHex(address);
    AddLog(state, log.c_str());
    RefreshMemoryRegions(state);
}

void RefreshModules(ToolState& state)
{
    g_modules.clear();
    state.selected_module = -1;
    if (state.attached_pid == 0)
    {
        AddLog(state, "No attached process.");
        return;
    }

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, state.attached_pid);
    if (snapshot == INVALID_HANDLE_VALUE)
    {
        AddLog(state, "CreateToolhelp32Snapshot modules failed.");
        return;
    }

    MODULEENTRY32W entry = {};
    entry.dwSize = sizeof(entry);
    if (Module32FirstW(snapshot, &entry))
    {
        do
        {
            ModuleInfo module;
            module.base = reinterpret_cast<uintptr_t>(entry.modBaseAddr);
            module.size = entry.modBaseSize;
            module.name = WideToUtf8(entry.szModule);
            module.path = WideToUtf8(entry.szExePath);
            g_modules.push_back(module);
        } while (Module32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    AddLog(state, "Modules refreshed.");
}

bool EnumerateThreadsForPid(DWORD pid, std::vector<ThreadInfo>& threads, std::string& message)
{
    threads.clear();
    if (pid == 0)
    {
        message = "Invalid PID.";
        return false;
    }

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
    {
        message = "CreateToolhelp32Snapshot threads failed.";
        return false;
    }

    THREADENTRY32 entry = {};
    entry.dwSize = sizeof(entry);
    if (Thread32First(snapshot, &entry))
    {
        do
        {
            if (entry.th32OwnerProcessID != pid)
                continue;
            ThreadInfo thread;
            thread.tid = entry.th32ThreadID;
            thread.owner_pid = entry.th32OwnerProcessID;
            thread.base_priority = entry.tpBasePri;
            thread.usage_count = entry.cntUsage;
            thread.start_address_known = QueryThreadStartAddress(thread.tid, thread.start_address);
            thread.teb_address_known = QueryThreadTebAddress(thread.tid, thread.teb_address);
            threads.push_back(thread);
        } while (Thread32Next(snapshot, &entry));
    }
    CloseHandle(snapshot);
    message = "Threads enumerated.";
    return true;
}

bool SuspendThreadById(DWORD tid, DWORD& previous_suspend_count, std::string& message)
{
    previous_suspend_count = 0;
    if (tid == 0)
    {
        message = "Invalid TID.";
        return false;
    }
    HANDLE thread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, tid);
    if (!thread)
    {
        message = "OpenThread for suspend failed.";
        return false;
    }
    previous_suspend_count = SuspendThread(thread);
    CloseHandle(thread);
    if (previous_suspend_count == static_cast<DWORD>(-1))
    {
        message = "SuspendThread failed.";
        return false;
    }
    message = "Thread suspended.";
    return true;
}

bool ResumeThreadById(DWORD tid, DWORD& previous_suspend_count, std::string& message)
{
    previous_suspend_count = 0;
    if (tid == 0)
    {
        message = "Invalid TID.";
        return false;
    }
    HANDLE thread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, tid);
    if (!thread)
    {
        message = "OpenThread for resume failed.";
        return false;
    }
    previous_suspend_count = ResumeThread(thread);
    CloseHandle(thread);
    if (previous_suspend_count == static_cast<DWORD>(-1))
    {
        message = "ResumeThread failed.";
        return false;
    }
    message = "Thread resumed.";
    return true;
}

bool SuspendOrResumeThreadsForPid(DWORD pid, bool suspend, size_t& changed, std::string& message)
{
    changed = 0;
    std::vector<ThreadInfo> threads;
    if (!EnumerateThreadsForPid(pid, threads, message))
        return false;

    const DWORD current_tid = GetCurrentThreadId();
    for (const ThreadInfo& thread : threads)
    {
        if (suspend && thread.tid == current_tid)
            continue;
        DWORD previous = 0;
        std::string item_message;
        const bool ok = suspend
            ? SuspendThreadById(thread.tid, previous, item_message)
            : ResumeThreadById(thread.tid, previous, item_message);
        if (ok)
            ++changed;
    }

    message = suspend ? "Process threads suspended." : "Process threads resumed.";
    return true;
}

bool CollectThreadContext(DWORD pid, DWORD tid, RegisterSnapshot& snapshot, std::string& message)
{
    snapshot = {};
    HANDLE thread = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, tid);
    if (!thread)
    {
        message = "OpenThread for context failed.";
        return false;
    }

    const DWORD suspend_count = SuspendThread(thread);
    if (suspend_count == static_cast<DWORD>(-1))
    {
        CloseHandle(thread);
        message = "SuspendThread for context failed.";
        return false;
    }

#if defined(_M_X64)
    bool target_wow64 = false;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process)
    {
        USHORT process_machine = 0;
        USHORT native_machine = 0;
        if (IsWow64Process2(process, &process_machine, &native_machine))
            target_wow64 = process_machine == IMAGE_FILE_MACHINE_I386;
        CloseHandle(process);
    }

    if (target_wow64)
    {
        WOW64_CONTEXT context = {};
        context.ContextFlags = WOW64_CONTEXT_CONTROL | WOW64_CONTEXT_INTEGER;
        if (!Wow64GetThreadContext(thread, &context))
        {
            ResumeThread(thread);
            CloseHandle(thread);
            message = "Wow64GetThreadContext failed.";
            return false;
        }
        snapshot.is_x64 = false;
        snapshot.ax = context.Eax;
        snapshot.bx = context.Ebx;
        snapshot.cx = context.Ecx;
        snapshot.dx = context.Edx;
        snapshot.si = context.Esi;
        snapshot.di = context.Edi;
        snapshot.sp = context.Esp;
        snapshot.bp = context.Ebp;
        snapshot.ip = context.Eip;
        snapshot.flags = context.EFlags;
    }
    else
    {
        CONTEXT context = {};
        context.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        if (!GetThreadContext(thread, &context))
        {
            ResumeThread(thread);
            CloseHandle(thread);
            message = "GetThreadContext failed.";
            return false;
        }
        snapshot.is_x64 = true;
        snapshot.ax = context.Rax;
        snapshot.bx = context.Rbx;
        snapshot.cx = context.Rcx;
        snapshot.dx = context.Rdx;
        snapshot.si = context.Rsi;
        snapshot.di = context.Rdi;
        snapshot.r8 = context.R8;
        snapshot.r9 = context.R9;
        snapshot.r10 = context.R10;
        snapshot.r11 = context.R11;
        snapshot.r12 = context.R12;
        snapshot.r13 = context.R13;
        snapshot.r14 = context.R14;
        snapshot.r15 = context.R15;
        snapshot.sp = context.Rsp;
        snapshot.bp = context.Rbp;
        snapshot.ip = context.Rip;
        snapshot.flags = context.EFlags;
    }
#else
    (void)pid;
    CONTEXT context = {};
    context.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    if (!GetThreadContext(thread, &context))
    {
        ResumeThread(thread);
        CloseHandle(thread);
        message = "GetThreadContext failed.";
        return false;
    }
    snapshot.is_x64 = false;
    snapshot.ax = context.Eax;
    snapshot.bx = context.Ebx;
    snapshot.cx = context.Ecx;
    snapshot.dx = context.Edx;
    snapshot.si = context.Esi;
    snapshot.di = context.Edi;
    snapshot.sp = context.Esp;
    snapshot.bp = context.Ebp;
    snapshot.ip = context.Eip;
    snapshot.flags = context.EFlags;
#endif

    snapshot.valid = true;
    ResumeThread(thread);
    CloseHandle(thread);
    message = "Thread context collected.";
    return true;
}

static std::string NormalizeRegisterName(std::string name)
{
    std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (!name.empty() && name[0] == 'r' && name != "rip" && name != "rsp" && name != "rbp")
        name.erase(name.begin());
    if (!name.empty() && name[0] == 'e' && name != "eflags" && name != "eip" && name != "esp" && name != "ebp")
        name.erase(name.begin());
    if (name == "rip" || name == "eip" || name == "pc") return "ip";
    if (name == "rsp" || name == "esp") return "sp";
    if (name == "rbp" || name == "ebp") return "bp";
    if (name == "eflags" || name == "rflags" || name == "flags") return "flags";
    return name;
}

bool SetThreadRegisterValue(DWORD pid, DWORD tid, const std::string& reg_name, uint64_t value, std::string& message)
{
    const std::string reg = NormalizeRegisterName(reg_name);
    HANDLE thread = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, tid);
    if (!thread)
    {
        message = "OpenThread for register edit failed.";
        return false;
    }

    const DWORD suspend_count = SuspendThread(thread);
    if (suspend_count == static_cast<DWORD>(-1))
    {
        CloseHandle(thread);
        message = "SuspendThread for register edit failed.";
        return false;
    }

    auto finish = [&](bool ok, const char* text) {
        ResumeThread(thread);
        CloseHandle(thread);
        message = text;
        return ok;
    };

#if defined(_M_X64)
    bool target_wow64 = false;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process)
    {
        USHORT process_machine = 0;
        USHORT native_machine = 0;
        if (IsWow64Process2(process, &process_machine, &native_machine))
            target_wow64 = process_machine == IMAGE_FILE_MACHINE_I386;
        CloseHandle(process);
    }

    if (target_wow64)
    {
        WOW64_CONTEXT context = {};
        context.ContextFlags = WOW64_CONTEXT_CONTROL | WOW64_CONTEXT_INTEGER;
        if (!Wow64GetThreadContext(thread, &context))
            return finish(false, "Wow64GetThreadContext failed.");
        const DWORD v = static_cast<DWORD>(value);
        if (reg == "ax") context.Eax = v;
        else if (reg == "bx") context.Ebx = v;
        else if (reg == "cx") context.Ecx = v;
        else if (reg == "dx") context.Edx = v;
        else if (reg == "si") context.Esi = v;
        else if (reg == "di") context.Edi = v;
        else if (reg == "sp") context.Esp = v;
        else if (reg == "bp") context.Ebp = v;
        else if (reg == "ip") context.Eip = v;
        else if (reg == "flags") context.EFlags = v;
        else return finish(false, "Unsupported register name.");
        return finish(Wow64SetThreadContext(thread, &context) == TRUE, "WOW64 register updated.");
    }

    CONTEXT context = {};
    context.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    if (!GetThreadContext(thread, &context))
        return finish(false, "GetThreadContext failed.");
    if (reg == "ax") context.Rax = value;
    else if (reg == "bx") context.Rbx = value;
    else if (reg == "cx") context.Rcx = value;
    else if (reg == "dx") context.Rdx = value;
    else if (reg == "si") context.Rsi = value;
    else if (reg == "di") context.Rdi = value;
    else if (reg == "8") context.R8 = value;
    else if (reg == "9") context.R9 = value;
    else if (reg == "10") context.R10 = value;
    else if (reg == "11") context.R11 = value;
    else if (reg == "12") context.R12 = value;
    else if (reg == "13") context.R13 = value;
    else if (reg == "14") context.R14 = value;
    else if (reg == "15") context.R15 = value;
    else if (reg == "sp") context.Rsp = value;
    else if (reg == "bp") context.Rbp = value;
    else if (reg == "ip") context.Rip = value;
    else if (reg == "flags") context.EFlags = static_cast<DWORD>(value);
    else return finish(false, "Unsupported register name.");
    return finish(SetThreadContext(thread, &context) == TRUE, "Register updated.");
#else
    (void)pid;
    CONTEXT context = {};
    context.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    if (!GetThreadContext(thread, &context))
        return finish(false, "GetThreadContext failed.");
    const DWORD v = static_cast<DWORD>(value);
    if (reg == "ax") context.Eax = v;
    else if (reg == "bx") context.Ebx = v;
    else if (reg == "cx") context.Ecx = v;
    else if (reg == "dx") context.Edx = v;
    else if (reg == "si") context.Esi = v;
    else if (reg == "di") context.Edi = v;
    else if (reg == "sp") context.Esp = v;
    else if (reg == "bp") context.Ebp = v;
    else if (reg == "ip") context.Eip = v;
    else if (reg == "flags") context.EFlags = v;
    else return finish(false, "Unsupported register name.");
    return finish(SetThreadContext(thread, &context) == TRUE, "Register updated.");
#endif
}

void RefreshThreads(ToolState& state)
{
    g_threads.clear();
    state.selected_thread = -1;
    if (state.attached_pid == 0)
    {
        AddLog(state, "No attached process.");
        return;
    }

    std::string message;
    if (!EnumerateThreadsForPid(state.attached_pid, g_threads, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, "Threads refreshed.");
}

void SuspendSelectedThread(ToolState& state)
{
    if (state.selected_thread < 0 || state.selected_thread >= static_cast<int>(g_threads.size()))
    {
        AddLog(state, "No selected thread.");
        return;
    }
    DWORD previous = 0;
    std::string message;
    SuspendThreadById(g_threads[state.selected_thread].tid, previous, message);
    AddLog(state, message.c_str());
}

void ResumeSelectedThread(ToolState& state)
{
    if (state.selected_thread < 0 || state.selected_thread >= static_cast<int>(g_threads.size()))
    {
        AddLog(state, "No selected thread.");
        return;
    }
    DWORD previous = 0;
    std::string message;
    ResumeThreadById(g_threads[state.selected_thread].tid, previous, message);
    AddLog(state, message.c_str());
}

void SuspendAllTargetThreads(ToolState& state)
{
    if (state.attached_pid == 0)
    {
        AddLog(state, "No attached process.");
        return;
    }
    size_t changed = 0;
    std::string message;
    if (!SuspendOrResumeThreadsForPid(state.attached_pid, true, changed, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, (message + " count=" + std::to_string(changed)).c_str());
}

void ResumeAllTargetThreads(ToolState& state)
{
    if (state.attached_pid == 0)
    {
        AddLog(state, "No attached process.");
        return;
    }
    size_t changed = 0;
    std::string message;
    if (!SuspendOrResumeThreadsForPid(state.attached_pid, false, changed, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, (message + " count=" + std::to_string(changed)).c_str());
}

void RefreshRegisters(ToolState& state)
{
    g_registers.valid = false;
    if (state.selected_thread < 0 || state.selected_thread >= static_cast<int>(g_threads.size()))
    {
        AddLog(state, "No selected thread.");
        return;
    }

    std::string message;
    if (!CollectThreadContext(state.attached_pid, g_threads[state.selected_thread].tid, g_registers, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, "Registers refreshed.");
}

void ApplyRegisterEdit(ToolState& state)
{
    if (state.attached_pid == 0 || state.selected_thread < 0 || state.selected_thread >= static_cast<int>(g_threads.size()))
    {
        AddLog(state, "Select a target thread first.");
        return;
    }

    uintptr_t value = 0;
    if (!ParseHexAddress(state.register_value, value))
    {
        AddLog(state, "Invalid register value.");
        return;
    }

    std::string message;
    const DWORD tid = g_threads[state.selected_thread].tid;
    if (!SetThreadRegisterValue(state.attached_pid, tid, state.register_name, value, message))
    {
        AddLog(state, message.c_str());
        return;
    }

    AddLog(state, message.c_str());
    RefreshRegisters(state);
}

void RefreshCallStack(ToolState& state)
{
    g_callstack.clear();
    if (!state.process_handle || state.selected_thread < 0 || state.selected_thread >= static_cast<int>(g_threads.size()))
    {
        AddLog(state, "No attached process or selected thread.");
        return;
    }

    std::string message;
    if (!CollectCallStack(state.process_handle, g_threads[state.selected_thread].tid, g_callstack, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, g_callstack.empty() ? "Call stack refresh completed: no frames." : "Call stack refreshed.");
}

void RefreshSehView(ToolState& state)
{
    g_seh_frames.clear();
    if (!state.process_handle || state.selected_thread < 0 || state.selected_thread >= static_cast<int>(g_threads.size()))
    {
        AddLog(state, "No attached process or selected thread.");
        return;
    }

    std::string message;
    if (!CollectSehChain(state.process_handle, g_threads[state.selected_thread].tid, g_seh_frames, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, g_seh_frames.empty() ? "SEH refresh completed: no frames." : "SEH refreshed.");
}

void RefreshExceptionTable(ToolState& state)
{
    g_runtime_functions.clear();
    if (!state.process_handle || state.selected_module < 0 || state.selected_module >= static_cast<int>(g_modules.size()))
    {
        AddLog(state, "No attached process or selected module.");
        return;
    }

    std::string message;
    if (!CollectRuntimeFunctionTable(state.process_handle, g_modules[state.selected_module].base, g_runtime_functions, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, g_runtime_functions.empty() ? "Exception table refresh completed: no entries." : "Exception table refreshed.");
}

void RefreshImportsExports(ToolState& state)
{
    g_imports.clear();
    g_exports.clear();
    if (!state.process_handle || state.selected_module < 0 || state.selected_module >= static_cast<int>(g_modules.size()))
    {
        AddLog(state, "No attached process or selected module.");
        return;
    }

    std::string import_message;
    std::string export_message;
    const uintptr_t base = g_modules[state.selected_module].base;
    const bool imports_ok = CollectModuleImports(state.process_handle, base, g_imports, import_message);
    const bool exports_ok = CollectModuleExports(state.process_handle, base, g_exports, export_message);
    if (!imports_ok)
        AddLog(state, import_message.c_str());
    if (!exports_ok)
        AddLog(state, export_message.c_str());
    if (imports_ok && exports_ok)
        AddLog(state, "Imports and exports refreshed.");
}

void RefreshDisassembly(ToolState& state)
{
    g_disassembly.clear();
    uintptr_t address = 0;
    if (!ParseHexAddress(state.address, address))
    {
        AddLog(state, "Invalid disassembly address.");
        return;
    }

    if (state.process_handle)
    {
        RefreshDisassemblyFromProcess(state, state.process_handle, address, true);
        return;
    }

    const DWORD pid = g_debug_pid.load();
    HANDLE process = pid != 0 ? OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) : nullptr;
    if (!process)
    {
        AddLog(state, "No attached process.");
        return;
    }
    RefreshDisassemblyFromProcess(state, process, address, true);
    CloseHandle(process);
}

bool RefreshDisassemblyFromProcess(ToolState& state, HANDLE process, uintptr_t address, bool log_result)
{
    g_disassembly.clear();
    std::string message;
    if (!DisassembleProcessMemory(process, address, 256, 64, g_disassembly, message))
    {
        if (log_result)
            AddLog(state, message.c_str());
        return false;
    }

    if (log_result)
        AddLog(state, g_disassembly.empty() ? "Disassembly completed: no instructions." : "Disassembly refreshed.");
    return !g_disassembly.empty();
}

bool DisassembleProcessMemory(HANDLE process, uintptr_t address, size_t byte_count, size_t max_instructions, std::vector<DecodedInstruction>& instructions, std::string& message)
{
    instructions.clear();
    if (!process || address == 0)
    {
        message = "Invalid disassembly target.";
        return false;
    }
    byte_count = std::clamp<size_t>(byte_count, 1, 4096);
    max_instructions = std::clamp<size_t>(max_instructions, 1, 512);

    std::vector<unsigned char> bytes(byte_count);
    SIZE_T read = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), bytes.data(), bytes.size(), &read) || read == 0)
    {
        message = "ReadProcessMemory for disassembly failed.";
        return false;
    }
    bytes.resize(read);

    bool is_x64 = sizeof(void*) == 8;
#if defined(_M_X64)
    USHORT process_machine = 0;
    USHORT native_machine = 0;
    if (IsWow64Process2(process, &process_machine, &native_machine))
        is_x64 = process_machine != IMAGE_FILE_MACHINE_I386;
#else
    is_x64 = false;
#endif

    instructions = DecodeInstructionBlock(address, bytes, is_x64, max_instructions);
    message = "Disassembly collected.";
    return true;
}

bool ReadPeEntryPoint(HANDLE process, uintptr_t module_base, uintptr_t& entry_point, std::string& message)
{
    entry_point = 0;
    IMAGE_DOS_HEADER dos = {};
    SIZE_T read = 0;
    if (!process || module_base == 0 ||
        !ReadProcessMemory(process, reinterpret_cast<LPCVOID>(module_base), &dos, sizeof(dos), &read) ||
        read != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE)
    {
        message = "Invalid DOS header.";
        return false;
    }
    if (dos.e_lfanew <= 0 || dos.e_lfanew > 0x100000)
    {
        message = "Invalid PE header offset.";
        return false;
    }

    DWORD signature = 0;
    const uintptr_t nt_address = module_base + static_cast<uintptr_t>(dos.e_lfanew);
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(nt_address), &signature, sizeof(signature), &read) ||
        read != sizeof(signature) || signature != IMAGE_NT_SIGNATURE)
    {
        message = "Invalid NT signature.";
        return false;
    }

    IMAGE_FILE_HEADER file_header = {};
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(nt_address + sizeof(DWORD)), &file_header, sizeof(file_header), &read) ||
        read != sizeof(file_header))
    {
        message = "Cannot read PE file header.";
        return false;
    }

    WORD magic = 0;
    const uintptr_t optional_address = nt_address + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(optional_address), &magic, sizeof(magic), &read) || read != sizeof(magic))
    {
        message = "Cannot read PE optional header magic.";
        return false;
    }

    DWORD entry_rva = 0;
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    {
        IMAGE_OPTIONAL_HEADER64 optional = {};
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(optional_address), &optional, sizeof(optional), &read) || read < offsetof(IMAGE_OPTIONAL_HEADER64, BaseOfCode))
        {
            message = "Cannot read PE64 optional header.";
            return false;
        }
        entry_rva = optional.AddressOfEntryPoint;
    }
    else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
    {
        IMAGE_OPTIONAL_HEADER32 optional = {};
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(optional_address), &optional, sizeof(optional), &read) || read < offsetof(IMAGE_OPTIONAL_HEADER32, BaseOfCode))
        {
            message = "Cannot read PE32 optional header.";
            return false;
        }
        entry_rva = optional.AddressOfEntryPoint;
    }
    else
    {
        message = "Unsupported optional header magic.";
        return false;
    }

    if (entry_rva == 0)
    {
        message = "Module has no entry point.";
        return false;
    }
    entry_point = module_base + entry_rva;
    return true;
}

static const char* UnwindOperationName(uint8_t operation)
{
    switch (operation)
    {
    case 0: return "PUSH_NONVOL";
    case 1: return "ALLOC_LARGE";
    case 2: return "ALLOC_SMALL";
    case 3: return "SET_FPREG";
    case 4: return "SAVE_NONVOL";
    case 5: return "SAVE_NONVOL_FAR";
    case 8: return "SAVE_XMM128";
    case 9: return "SAVE_XMM128_FAR";
    case 10: return "PUSH_MACHFRAME";
    default: return "UNKNOWN";
    }
}

static const char* UnwindRegisterName(uint8_t reg)
{
    static const char* names[] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
    return names[reg & 0x0f];
}

static uint16_t ReadU16LeFromVector(const std::vector<unsigned char>& bytes, size_t offset)
{
    if (offset + 1 >= bytes.size())
        return 0;
    return static_cast<uint16_t>(bytes[offset] | (bytes[offset + 1] << 8));
}

static uint32_t ReadU32LeFromVector(const std::vector<unsigned char>& bytes, size_t offset)
{
    if (offset + 3 >= bytes.size())
        return 0;
    return static_cast<uint32_t>(bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24));
}

static std::vector<UnwindCodeInfo> DecodeUnwindCodes(const std::vector<unsigned char>& raw_codes, uint8_t code_count)
{
    std::vector<UnwindCodeInfo> decoded;
    size_t slot = 0;
    while (slot < code_count && slot * 2 + 1 < raw_codes.size())
    {
        const size_t offset = slot * 2;
        UnwindCodeInfo item;
        item.code_offset = raw_codes[offset];
        const uint8_t op_info = raw_codes[offset + 1];
        item.operation = op_info & 0x0f;
        item.info = op_info >> 4;
        size_t consumed_slots = 1;
        std::ostringstream text;
        text << UnwindOperationName(item.operation);

        switch (item.operation)
        {
        case 0:
            text << " " << UnwindRegisterName(item.info);
            break;
        case 1:
            if (item.info == 0 && slot + 1 < code_count)
            {
                item.extra = static_cast<uint32_t>(ReadU16LeFromVector(raw_codes, (slot + 1) * 2)) * 8u;
                consumed_slots = 2;
                text << " size=" << item.extra;
            }
            else if (item.info == 1 && slot + 2 < code_count)
            {
                item.extra = ReadU32LeFromVector(raw_codes, (slot + 1) * 2);
                consumed_slots = 3;
                text << " size=" << item.extra;
            }
            break;
        case 2:
            item.extra = static_cast<uint32_t>(item.info) * 8u + 8u;
            text << " size=" << item.extra;
            break;
        case 3:
            break;
        case 4:
            if (slot + 1 < code_count)
            {
                item.extra = static_cast<uint32_t>(ReadU16LeFromVector(raw_codes, (slot + 1) * 2)) * 8u;
                consumed_slots = 2;
                text << " " << UnwindRegisterName(item.info) << " [rsp+" << item.extra << "]";
            }
            break;
        case 5:
            if (slot + 2 < code_count)
            {
                item.extra = ReadU32LeFromVector(raw_codes, (slot + 1) * 2);
                consumed_slots = 3;
                text << " " << UnwindRegisterName(item.info) << " [rsp+" << item.extra << "]";
            }
            break;
        case 8:
            if (slot + 1 < code_count)
            {
                item.extra = static_cast<uint32_t>(ReadU16LeFromVector(raw_codes, (slot + 1) * 2)) * 16u;
                consumed_slots = 2;
                text << " xmm" << static_cast<unsigned>(item.info) << " [rsp+" << item.extra << "]";
            }
            break;
        case 9:
            if (slot + 2 < code_count)
            {
                item.extra = ReadU32LeFromVector(raw_codes, (slot + 1) * 2);
                consumed_slots = 3;
                text << " xmm" << static_cast<unsigned>(item.info) << " [rsp+" << item.extra << "]";
            }
            break;
        case 10:
            text << (item.info == 0 ? " no_error_code" : " error_code");
            break;
        default:
            text << " opinfo=" << static_cast<unsigned>(item.info);
            break;
        }
        item.text = text.str();
        decoded.push_back(item);
        slot += consumed_slots;
    }
    return decoded;
}

std::string FormatUnwindCodeSummary(const std::vector<UnwindCodeInfo>& codes)
{
    if (codes.empty())
        return "-";
    std::ostringstream out;
    const size_t count = std::min<size_t>(codes.size(), 4);
    for (size_t i = 0; i < count; ++i)
    {
        if (i != 0)
            out << "; ";
        out << "+" << static_cast<unsigned>(codes[i].code_offset) << " " << codes[i].text;
    }
    if (codes.size() > count)
        out << "; ...";
    return out.str();
}

static std::string TrimAscii(std::string value)
{
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front())))
        value.erase(value.begin());
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back())))
        value.pop_back();
    return value;
}

static std::string FileNameFromPath(const std::string& path)
{
    const size_t slash = path.find_last_of("\\/");
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

bool LoadScriptPlugins(std::vector<ScriptPlugin>& plugins, std::string& message)
{
    plugins.clear();
    WIN32_FIND_DATAW data = {};
    HANDLE find = FindFirstFileW(L"plugins\\*.ldt", &data);
    if (find == INVALID_HANDLE_VALUE)
    {
        message = "No script plugins found in ./plugins.";
        return true;
    }

    do
    {
        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            continue;
        std::wstring wide_path = L"plugins\\";
        wide_path += data.cFileName;
        const std::string path = WideToUtf8(wide_path.c_str());
        std::ifstream file(path, std::ios::binary);
        if (!file)
            continue;
        std::ostringstream content;
        content << file.rdbuf();
        ScriptPlugin plugin;
        plugin.path = path;
        plugin.script = content.str();
        plugin.name = FileNameFromPath(path);

        std::istringstream lines(plugin.script);
        std::string first_line;
        if (std::getline(lines, first_line))
        {
            if (!first_line.empty() && first_line.back() == '\r')
                first_line.pop_back();
            const std::string prefix = "# name:";
            if (first_line.rfind(prefix, 0) == 0)
            {
                plugin.name = TrimAscii(first_line.substr(prefix.size()));
                if (plugin.name.empty())
                    plugin.name = FileNameFromPath(path);
            }
        }
        plugins.push_back(std::move(plugin));
    } while (FindNextFileW(find, &data));
    FindClose(find);

    message = "Script plugins loaded.";
    return true;
}

void RefreshPlugins(ToolState& state)
{
    std::string message;
    if (!LoadScriptPlugins(g_plugins, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    if (state.selected_plugin >= static_cast<int>(g_plugins.size()))
        state.selected_plugin = -1;
    AddLog(state, message.c_str());
}

bool LoadNativePluginPath(const std::string& path, std::string& message)
{
    if (path.empty())
    {
        message = "Native plugin path is empty.";
        return false;
    }

    std::wstring wide_path = Utf8ToWide(path);
    HMODULE module = LoadLibraryW(wide_path.c_str());
    if (!module)
    {
        message = "LoadLibrary for native plugin failed.";
        return false;
    }

    auto init = reinterpret_cast<LdtPluginInitFn>(GetProcAddress(module, "LdtPluginInit"));
    auto shutdown = reinterpret_cast<LdtPluginShutdownFn>(GetProcAddress(module, "LdtPluginShutdown"));
    if (!init)
    {
        FreeLibrary(module);
        message = "Native plugin missing LdtPluginInit export.";
        return false;
    }

    LdtPluginHost host = {};
    host.size = sizeof(host);
    host.api_version = LDT_PLUGIN_API_VERSION;
    host.log_utf8 = PluginHostLog;
    host.run_mcp_command_utf8 = PluginHostRunMcpCommand;

    LdtPluginInfo info = {};
    info.size = sizeof(info);
    info.api_version = LDT_PLUGIN_API_VERSION;

    LdtPluginCallbacks callbacks = {};
    callbacks.size = sizeof(callbacks);

    const int ok = init(&host, &info, &callbacks);

    if (!ok || info.api_version != LDT_PLUGIN_API_VERSION)
    {
        FreeLibrary(module);
        message = "Native plugin init failed or API version mismatch.";
        return false;
    }

    NativePlugin plugin;
    plugin.module = module;
    plugin.name = info.name_utf8 && info.name_utf8[0] ? info.name_utf8 : FileNameFromPath(path);
    plugin.description = info.description_utf8 ? info.description_utf8 : "";
    plugin.author = info.author_utf8 ? info.author_utf8 : "";
    plugin.path = path;
    plugin.callbacks = callbacks;
    plugin.shutdown = shutdown;

    {
        std::lock_guard<std::mutex> lock(g_native_plugin_mutex);
        g_native_plugins.push_back(std::move(plugin));
    }
    message = "Native plugin loaded.";
    return true;
}

bool UnloadNativePluginByName(const std::string& name, std::string& message)
{
    if (name.empty())
    {
        message = "Native plugin name is empty.";
        return false;
    }

    NativePlugin plugin;
    {
        std::lock_guard<std::mutex> lock(g_native_plugin_mutex);
        auto it = std::find_if(g_native_plugins.begin(), g_native_plugins.end(), [&](const NativePlugin& item) {
            return item.name == name || FileNameFromPath(item.path) == name;
        });
        if (it == g_native_plugins.end())
        {
            message = "Native plugin not found.";
            return false;
        }
        plugin = *it;
        g_native_plugins.erase(it);
    }

    if (plugin.shutdown)
        plugin.shutdown();
    if (plugin.module)
        FreeLibrary(plugin.module);
    message = "Native plugin unloaded.";
    return true;
}

void LoadNativePluginFromPath(ToolState& state, const std::string& path)
{
    std::string message;
    LoadNativePluginPath(path, message);
    AddLog(state, message.c_str());
}

void UnloadSelectedNativePlugin(ToolState& state)
{
    NativePlugin plugin;
    {
        std::lock_guard<std::mutex> lock(g_native_plugin_mutex);
        if (state.selected_native_plugin < 0 || state.selected_native_plugin >= static_cast<int>(g_native_plugins.size()))
        {
            AddLog(state, "No selected native plugin.");
            return;
        }
        plugin = g_native_plugins[state.selected_native_plugin];
        g_native_plugins.erase(g_native_plugins.begin() + state.selected_native_plugin);
        if (state.selected_native_plugin >= static_cast<int>(g_native_plugins.size()))
            state.selected_native_plugin = -1;
    }

    if (plugin.shutdown)
        plugin.shutdown();
    if (plugin.module)
        FreeLibrary(plugin.module);
    AddLog(state, "Native plugin unloaded.");
}

void UnloadAllNativePlugins()
{
    std::vector<NativePlugin> plugins;
    {
        std::lock_guard<std::mutex> lock(g_native_plugin_mutex);
        plugins.swap(g_native_plugins);
    }
    for (NativePlugin& plugin : plugins)
    {
        if (plugin.shutdown)
            plugin.shutdown();
        if (plugin.module)
            FreeLibrary(plugin.module);
    }
    PushDebugLog("Native plugins unloaded.");
}

void RunSelectedPlugin(ToolState& state)
{
    if (state.selected_plugin < 0 || state.selected_plugin >= static_cast<int>(g_plugins.size()))
    {
        AddLog(state, "No selected plugin.");
        return;
    }
    const std::string output = RunCommandScript(g_plugins[state.selected_plugin].script);
    std::istringstream lines(output);
    std::string line;
    while (std::getline(lines, line))
    {
        if (!line.empty())
            AddLog(state, line.c_str());
    }
}

bool CollectCallStack(HANDLE process, DWORD tid, std::vector<CallStackFrame>& frames, std::string& message)
{
    frames.clear();
    if (!process || tid == 0)
    {
        message = "Invalid call stack target.";
        return false;
    }

#if defined(_M_X64)
    bool target_wow64 = false;
    USHORT process_machine = 0;
    USHORT native_machine = 0;
    if (IsWow64Process2(process, &process_machine, &native_machine))
        target_wow64 = process_machine == IMAGE_FILE_MACHINE_I386;
#endif

    HANDLE thread = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, tid);
    if (!thread)
    {
        message = "OpenThread for call stack failed.";
        return false;
    }

    const DWORD suspend_count = SuspendThread(thread);
    if (suspend_count == static_cast<DWORD>(-1))
    {
        CloseHandle(thread);
        message = "SuspendThread for call stack failed.";
        return false;
    }

    SymInitialize(process, nullptr, TRUE);

    STACKFRAME64 frame = {};
    DWORD machine = 0;
    void* context_record = nullptr;
#if defined(_M_X64)
    CONTEXT context = {};
    WOW64_CONTEXT wow64_context = {};
    if (target_wow64)
    {
        wow64_context.ContextFlags = WOW64_CONTEXT_CONTROL | WOW64_CONTEXT_INTEGER;
        if (!Wow64GetThreadContext(thread, &wow64_context))
        {
            ResumeThread(thread);
            CloseHandle(thread);
            message = "Wow64GetThreadContext for call stack failed.";
            return false;
        }
        machine = IMAGE_FILE_MACHINE_I386;
        frame.AddrPC.Offset = wow64_context.Eip;
        frame.AddrFrame.Offset = wow64_context.Ebp;
        frame.AddrStack.Offset = wow64_context.Esp;
        context_record = &wow64_context;
    }
    else
    {
        context.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        if (!GetThreadContext(thread, &context))
        {
            ResumeThread(thread);
            CloseHandle(thread);
            message = "GetThreadContext for call stack failed.";
            return false;
        }
        machine = IMAGE_FILE_MACHINE_AMD64;
        frame.AddrPC.Offset = context.Rip;
        frame.AddrFrame.Offset = context.Rbp;
        frame.AddrStack.Offset = context.Rsp;
        context_record = &context;
    }
#else
    CONTEXT context = {};
    context.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    if (!GetThreadContext(thread, &context))
    {
        ResumeThread(thread);
        CloseHandle(thread);
        message = "GetThreadContext for call stack failed.";
        return false;
    }
    machine = IMAGE_FILE_MACHINE_I386;
    frame.AddrPC.Offset = context.Eip;
    frame.AddrFrame.Offset = context.Ebp;
    frame.AddrStack.Offset = context.Esp;
    context_record = &context;
#endif
    frame.AddrPC.Mode = AddrModeFlat;
    frame.AddrFrame.Mode = AddrModeFlat;
    frame.AddrStack.Mode = AddrModeFlat;

    for (int i = 0; i < 64; ++i)
    {
        const BOOL ok = StackWalk64(
            machine,
            process,
            thread,
            &frame,
            context_record,
            nullptr,
            SymFunctionTableAccess64,
            SymGetModuleBase64,
            nullptr);
        if (!ok || frame.AddrPC.Offset == 0)
            break;
        CallStackFrame item;
        item.pc = frame.AddrPC.Offset;
        item.sp = frame.AddrStack.Offset;
        item.frame = frame.AddrFrame.Offset;

        char symbol_buffer[sizeof(SYMBOL_INFO) + MAX_SYM_NAME] = {};
        SYMBOL_INFO* symbol = reinterpret_cast<SYMBOL_INFO*>(symbol_buffer);
        symbol->SizeOfStruct = sizeof(SYMBOL_INFO);
        symbol->MaxNameLen = MAX_SYM_NAME;
        DWORD64 displacement = 0;
        if (SymFromAddr(process, item.pc, &displacement, symbol))
        {
            item.symbol = symbol->Name;
            if (displacement != 0)
            {
                item.symbol += "+";
                item.symbol += FormatHex(static_cast<uintptr_t>(displacement));
            }
        }
        frames.push_back(item);
    }

    ResumeThread(thread);
    CloseHandle(thread);
    if (frames.empty())
    {
#if defined(_M_X64)
        if (!target_wow64)
        {
            std::string unwind_message;
            if (CollectRemoteX64UnwindCallStack(process, context, frames, unwind_message))
            {
                message = unwind_message;
                return true;
            }
        }
#endif
    }
    message = "Call stack collected.";
    return true;
}

#if defined(_M_X64)
static uint64_t ContextRegisterValue(const CONTEXT& context, uint8_t reg)
{
    switch (reg)
    {
    case 0: return context.Rax;
    case 1: return context.Rcx;
    case 2: return context.Rdx;
    case 3: return context.Rbx;
    case 4: return context.Rsp;
    case 5: return context.Rbp;
    case 6: return context.Rsi;
    case 7: return context.Rdi;
    case 8: return context.R8;
    case 9: return context.R9;
    case 10: return context.R10;
    case 11: return context.R11;
    case 12: return context.R12;
    case 13: return context.R13;
    case 14: return context.R14;
    case 15: return context.R15;
    default: return 0;
    }
}

static bool ReadRemoteU64(HANDLE process, uintptr_t address, uint64_t& value)
{
    SIZE_T read = 0;
    return ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), &value, sizeof(value), &read) && read == sizeof(value);
}

static std::string ResolveSymbolName(HANDLE process, uint64_t address)
{
    char symbol_buffer[sizeof(SYMBOL_INFO) + MAX_SYM_NAME] = {};
    SYMBOL_INFO* symbol = reinterpret_cast<SYMBOL_INFO*>(symbol_buffer);
    symbol->SizeOfStruct = sizeof(SYMBOL_INFO);
    symbol->MaxNameLen = MAX_SYM_NAME;
    DWORD64 displacement = 0;
    if (!SymFromAddr(process, address, &displacement, symbol))
        return {};

    std::string name = symbol->Name;
    if (displacement != 0)
    {
        name += "+";
        name += FormatHex(static_cast<uintptr_t>(displacement));
    }
    return name;
}

static bool FindRemoteRuntimeFunction(HANDLE process, uintptr_t pc, uintptr_t& module_base, DWORD& size_of_image, PeRuntimeFunctionEntry& function, std::string& message)
{
    MEMORY_BASIC_INFORMATION mbi = {};
    if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(pc), &mbi, sizeof(mbi)) != sizeof(mbi) || !mbi.AllocationBase)
    {
        message = "VirtualQueryEx failed for call-stack PC.";
        return false;
    }
    module_base = reinterpret_cast<uintptr_t>(mbi.AllocationBase);

    IMAGE_DATA_DIRECTORY directories[IMAGE_NUMBEROF_DIRECTORY_ENTRIES] = {};
    bool is_64 = false;
    if (!ReadPeDataDirectories(process, module_base, directories, size_of_image, is_64, message))
        return false;
    if (!is_64)
    {
        message = "Manual unwind target module is not x64.";
        return false;
    }

    const IMAGE_DATA_DIRECTORY& exception_directory = directories[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (exception_directory.VirtualAddress == 0 || exception_directory.Size < sizeof(PeRuntimeFunctionEntry))
    {
        message = "Module has no x64 exception directory.";
        return false;
    }
    if (exception_directory.VirtualAddress >= size_of_image || exception_directory.Size > size_of_image - exception_directory.VirtualAddress)
    {
        message = "Invalid x64 exception directory bounds.";
        return false;
    }

    DWORD entry_count = exception_directory.Size / sizeof(PeRuntimeFunctionEntry);
    constexpr DWORD kMaxRuntimeFunctionEntries = 262144;
    if (entry_count > kMaxRuntimeFunctionEntries)
        entry_count = kMaxRuntimeFunctionEntries;

    std::vector<PeRuntimeFunctionEntry> entries(entry_count);
    SIZE_T read = 0;
    const SIZE_T bytes = static_cast<SIZE_T>(entry_count) * sizeof(PeRuntimeFunctionEntry);
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(module_base + exception_directory.VirtualAddress), entries.data(), bytes, &read) || read < sizeof(PeRuntimeFunctionEntry))
    {
        message = "Cannot read x64 exception directory.";
        return false;
    }
    entries.resize(read / sizeof(PeRuntimeFunctionEntry));

    const DWORD rva = static_cast<DWORD>(pc - module_base);
    for (const PeRuntimeFunctionEntry& entry : entries)
    {
        if (entry.begin_address <= rva && rva < entry.end_address)
        {
            function = entry;
            return true;
        }
    }

    message = "No runtime function entry covers call-stack PC.";
    return false;
}

static bool ReadRemoteUnwindInfo(HANDLE process, uintptr_t module_base, DWORD size_of_image, DWORD unwind_rva, PeUnwindInfoHeader& header, std::vector<unsigned char>& raw_codes, std::string& message)
{
    raw_codes.clear();
    if (unwind_rva == 0 || unwind_rva + sizeof(PeUnwindInfoHeader) > size_of_image)
    {
        message = "Invalid unwind info RVA.";
        return false;
    }

    SIZE_T read = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(module_base + unwind_rva), &header, sizeof(header), &read) || read != sizeof(header))
    {
        message = "Cannot read unwind info.";
        return false;
    }

    const DWORD aligned_code_count = (static_cast<DWORD>(header.unwind_code_count) + 1u) & ~1u;
    const DWORD raw_code_bytes = aligned_code_count * 2u;
    if (unwind_rva + sizeof(PeUnwindInfoHeader) + raw_code_bytes > size_of_image)
    {
        message = "Invalid unwind code bounds.";
        return false;
    }
    raw_codes.resize(raw_code_bytes);
    if (!raw_codes.empty())
    {
        SIZE_T code_read = 0;
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(module_base + unwind_rva + sizeof(PeUnwindInfoHeader)), raw_codes.data(), raw_codes.size(), &code_read) || code_read < static_cast<SIZE_T>(header.unwind_code_count) * 2u)
        {
            message = "Cannot read unwind codes.";
            return false;
        }
    }
    return true;
}

static bool ResolveChainedUnwindInfo(HANDLE process, uintptr_t module_base, DWORD size_of_image, PeRuntimeFunctionEntry& function, PeUnwindInfoHeader& header, std::vector<unsigned char>& raw_codes, std::string& message)
{
    for (int depth = 0; depth < 8; ++depth)
    {
        if (!ReadRemoteUnwindInfo(process, module_base, size_of_image, function.unwind_data, header, raw_codes, message))
            return false;
        const uint8_t flags = header.version_and_flags >> 3;
        if ((flags & 0x04) == 0)
            return true;

        const DWORD aligned_code_count = (static_cast<DWORD>(header.unwind_code_count) + 1u) & ~1u;
        const uintptr_t chain_address = module_base + function.unwind_data + sizeof(PeUnwindInfoHeader) + aligned_code_count * 2u;
        PeRuntimeFunctionEntry chained = {};
        SIZE_T read = 0;
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(chain_address), &chained, sizeof(chained), &read) || read != sizeof(chained))
        {
            message = "Cannot read chained runtime function.";
            return false;
        }
        function = chained;
    }

    message = "Too many chained unwind records.";
    return false;
}

static bool UnwindOneRemoteX64Frame(HANDLE process, CONTEXT& context, std::string& message)
{
    if (context.Rip == 0 || context.Rsp == 0)
    {
        message = "Invalid x64 context for manual unwind.";
        return false;
    }

    uintptr_t module_base = 0;
    DWORD size_of_image = 0;
    PeRuntimeFunctionEntry function = {};
    if (!FindRemoteRuntimeFunction(process, static_cast<uintptr_t>(context.Rip), module_base, size_of_image, function, message))
    {
        uint64_t return_address = 0;
        if (!ReadRemoteU64(process, static_cast<uintptr_t>(context.Rsp), return_address))
            return false;
        context.Rip = return_address;
        context.Rsp += 8;
        return context.Rip != 0;
    }

    PeUnwindInfoHeader header = {};
    std::vector<unsigned char> raw_codes;
    if (!ResolveChainedUnwindInfo(process, module_base, size_of_image, function, header, raw_codes, message))
        return false;

    uint64_t virtual_rsp = context.Rsp;
    const uint8_t frame_register = header.frame_register_and_offset & 0x0f;
    const uint8_t frame_offset = header.frame_register_and_offset >> 4;
    if (frame_register != 0)
    {
        const uint64_t frame_value = ContextRegisterValue(context, frame_register);
        if (frame_value != 0)
            virtual_rsp = frame_value - static_cast<uint64_t>(frame_offset) * 16u;
    }

    for (uint8_t i = 0; i < header.unwind_code_count;)
    {
        const size_t offset = static_cast<size_t>(i) * 2u;
        if (offset + 1 >= raw_codes.size())
            break;
        const uint8_t op_and_info = raw_codes[offset + 1];
        const uint8_t operation = op_and_info & 0x0f;
        const uint8_t info = op_and_info >> 4;

        switch (operation)
        {
        case 0:
            virtual_rsp += 8;
            ++i;
            break;
        case 1:
            if (info == 0 && i + 1 < header.unwind_code_count)
            {
                const size_t extra = static_cast<size_t>(i + 1) * 2u;
                const uint16_t slots = static_cast<uint16_t>(raw_codes[extra] | (raw_codes[extra + 1] << 8));
                virtual_rsp += static_cast<uint64_t>(slots) * 8u;
                i += 2;
            }
            else if (info == 1 && i + 2 < header.unwind_code_count)
            {
                const size_t lo = static_cast<size_t>(i + 1) * 2u;
                const size_t hi = static_cast<size_t>(i + 2) * 2u;
                const uint32_t size = static_cast<uint32_t>(raw_codes[lo] | (raw_codes[lo + 1] << 8) | (raw_codes[hi] << 16) | (raw_codes[hi + 1] << 24));
                virtual_rsp += size;
                i += 3;
            }
            else
            {
                ++i;
            }
            break;
        case 2:
            virtual_rsp += static_cast<uint64_t>(info) * 8u + 8u;
            ++i;
            break;
        case 3:
            ++i;
            break;
        case 4:
        case 8:
            i += 2;
            break;
        case 5:
        case 9:
            i += 3;
            break;
        case 10:
            virtual_rsp += info ? 48u : 40u;
            ++i;
            break;
        default:
            ++i;
            break;
        }
    }

    uint64_t return_address = 0;
    if (!ReadRemoteU64(process, static_cast<uintptr_t>(virtual_rsp), return_address))
    {
        message = "Cannot read x64 return address.";
        return false;
    }

    context.Rip = return_address;
    context.Rsp = virtual_rsp + 8;
    return context.Rip != 0;
}

bool CollectRemoteX64UnwindCallStack(HANDLE process, const CONTEXT& start_context, std::vector<CallStackFrame>& frames, std::string& message)
{
    frames.clear();
    CONTEXT context = start_context;
    for (int depth = 0; depth < 64 && context.Rip != 0; ++depth)
    {
        CallStackFrame frame;
        frame.pc = context.Rip;
        frame.sp = context.Rsp;
        frame.frame = context.Rbp;
        frame.symbol = ResolveSymbolName(process, frame.pc);
        frames.push_back(frame);

        std::string unwind_message;
        if (!UnwindOneRemoteX64Frame(process, context, unwind_message))
            break;
    }

    message = frames.empty() ? "Manual x64 unwind produced no frames." : "Manual x64 UNWIND_INFO call stack collected.";
    return !frames.empty();
}
#endif

bool CollectSehChain(HANDLE process, DWORD tid, std::vector<SehFrame>& frames, std::string& message)
{
    frames.clear();
    if (!process || tid == 0)
    {
        message = "Invalid SEH target.";
        return false;
    }

#if defined(_M_X64)
    bool target_wow64 = false;
    USHORT process_machine = 0;
    USHORT native_machine = 0;
    if (IsWow64Process2(process, &process_machine, &native_machine))
        target_wow64 = process_machine == IMAGE_FILE_MACHINE_I386;
    if (!target_wow64)
    {
        message = "x64 uses table-based exception handling; linked SEH chain is only available for x86/WOW64 targets.";
        return false;
    }
#endif

    HANDLE thread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid);
    if (!thread)
    {
        message = "OpenThread for SEH failed.";
        return false;
    }

    using NtQueryInformationThreadFn = NTSTATUS (NTAPI*)(HANDLE, THREADINFOCLASS, PVOID, ULONG, PULONG);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto query_thread = ntdll ? reinterpret_cast<NtQueryInformationThreadFn>(GetProcAddress(ntdll, "NtQueryInformationThread")) : nullptr;
    if (!query_thread)
    {
        CloseHandle(thread);
        message = "NtQueryInformationThread unavailable.";
        return false;
    }

    ThreadBasicInformationLocal basic = {};
    const NTSTATUS status = query_thread(thread, static_cast<THREADINFOCLASS>(0), &basic, sizeof(basic), nullptr);
    CloseHandle(thread);
    if (status < 0 || !basic.TebBaseAddress)
    {
        message = "NtQueryInformationThread failed.";
        return false;
    }

    uint32_t seh_head = 0;
    SIZE_T read = 0;
    if (!ReadProcessMemory(process, basic.TebBaseAddress, &seh_head, sizeof(seh_head), &read) || read != sizeof(seh_head))
    {
        message = "Cannot read TEB SEH head.";
        return false;
    }

    for (int depth = 0; depth < 128 && seh_head != 0 && seh_head != 0xffffffffu; ++depth)
    {
        struct SehRecord32
        {
            uint32_t next;
            uint32_t handler;
        } record {};
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(seh_head)), &record, sizeof(record), &read) || read != sizeof(record))
            break;
        frames.push_back(SehFrame{ seh_head, record.handler });
        if (record.next == seh_head)
            break;
        seh_head = record.next;
    }

    message = "SEH chain collected.";
    return true;
}

static bool ReadRemoteCString(HANDLE process, uintptr_t address, std::string& value, size_t max_length = 512)
{
    value.clear();
    for (size_t i = 0; i < max_length; ++i)
    {
        char ch = 0;
        SIZE_T read = 0;
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address + i), &ch, sizeof(ch), &read) || read != sizeof(ch))
            return false;
        if (ch == '\0')
            return true;
        value.push_back(ch);
    }
    return true;
}

static bool ReadPeDataDirectories(HANDLE process, uintptr_t module_base, IMAGE_DATA_DIRECTORY directories[IMAGE_NUMBEROF_DIRECTORY_ENTRIES], DWORD& size_of_image, bool& is_64, std::string& message)
{
    std::fill(directories, directories + IMAGE_NUMBEROF_DIRECTORY_ENTRIES, IMAGE_DATA_DIRECTORY{});
    size_of_image = 0;
    is_64 = false;

    IMAGE_DOS_HEADER dos = {};
    SIZE_T read = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(module_base), &dos, sizeof(dos), &read) || read != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE)
    {
        message = "Invalid DOS header.";
        return false;
    }
    if (dos.e_lfanew <= 0 || dos.e_lfanew > 0x100000)
    {
        message = "Invalid PE header offset.";
        return false;
    }

    DWORD signature = 0;
    const uintptr_t nt_address = module_base + static_cast<uintptr_t>(dos.e_lfanew);
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(nt_address), &signature, sizeof(signature), &read) || read != sizeof(signature) || signature != IMAGE_NT_SIGNATURE)
    {
        message = "Invalid NT signature.";
        return false;
    }

    IMAGE_FILE_HEADER file_header = {};
    const uintptr_t file_header_address = nt_address + sizeof(DWORD);
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(file_header_address), &file_header, sizeof(file_header), &read) || read != sizeof(file_header))
    {
        message = "Cannot read PE file header.";
        return false;
    }
    if (file_header.SizeOfOptionalHeader == 0 || file_header.SizeOfOptionalHeader > 4096)
    {
        message = "Unsupported PE optional header.";
        return false;
    }

    std::vector<unsigned char> optional_header(file_header.SizeOfOptionalHeader);
    const uintptr_t optional_header_address = file_header_address + sizeof(file_header);
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(optional_header_address), optional_header.data(), optional_header.size(), &read) || read != optional_header.size())
    {
        message = "Cannot read PE optional header.";
        return false;
    }

    const WORD optional_magic = *reinterpret_cast<const WORD*>(optional_header.data());
    if (optional_magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC && optional_header.size() >= sizeof(IMAGE_OPTIONAL_HEADER64))
    {
        const IMAGE_OPTIONAL_HEADER64* opt = reinterpret_cast<const IMAGE_OPTIONAL_HEADER64*>(optional_header.data());
        std::copy(std::begin(opt->DataDirectory), std::end(opt->DataDirectory), directories);
        size_of_image = opt->SizeOfImage;
        is_64 = true;
        return true;
    }
    if (optional_magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC && optional_header.size() >= sizeof(IMAGE_OPTIONAL_HEADER32))
    {
        const IMAGE_OPTIONAL_HEADER32* opt = reinterpret_cast<const IMAGE_OPTIONAL_HEADER32*>(optional_header.data());
        std::copy(std::begin(opt->DataDirectory), std::end(opt->DataDirectory), directories);
        size_of_image = opt->SizeOfImage;
        is_64 = false;
        return true;
    }

    message = "Unsupported PE optional header.";
    return false;
}

bool CollectRuntimeFunctionTable(HANDLE process, uintptr_t module_base, std::vector<RuntimeFunctionInfo>& functions, std::string& message)
{
    functions.clear();
    if (!process || module_base == 0)
    {
        message = "Invalid exception table target.";
        return false;
    }

    IMAGE_DOS_HEADER dos = {};
    SIZE_T read = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(module_base), &dos, sizeof(dos), &read) || read != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE)
    {
        message = "Invalid DOS header.";
        return false;
    }
    if (dos.e_lfanew <= 0 || dos.e_lfanew > 0x100000)
    {
        message = "Invalid PE header offset.";
        return false;
    }

    DWORD signature = 0;
    const uintptr_t nt_address = module_base + static_cast<uintptr_t>(dos.e_lfanew);
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(nt_address), &signature, sizeof(signature), &read) || read != sizeof(signature) || signature != IMAGE_NT_SIGNATURE)
    {
        message = "Invalid NT signature.";
        return false;
    }

    IMAGE_FILE_HEADER file_header = {};
    const uintptr_t file_header_address = nt_address + sizeof(DWORD);
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(file_header_address), &file_header, sizeof(file_header), &read) || read != sizeof(file_header))
    {
        message = "Cannot read PE file header.";
        return false;
    }
    if (file_header.SizeOfOptionalHeader == 0 || file_header.SizeOfOptionalHeader > 4096)
    {
        message = "Unsupported PE optional header.";
        return false;
    }

    std::vector<unsigned char> optional_header(file_header.SizeOfOptionalHeader);
    const uintptr_t optional_header_address = file_header_address + sizeof(file_header);
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(optional_header_address), optional_header.data(), optional_header.size(), &read) || read != optional_header.size())
    {
        message = "Cannot read PE optional header.";
        return false;
    }

    const WORD optional_magic = *reinterpret_cast<const WORD*>(optional_header.data());
    IMAGE_DATA_DIRECTORY exception_directory = {};
    DWORD size_of_image = 0;
    if (optional_magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC && optional_header.size() >= sizeof(IMAGE_OPTIONAL_HEADER64))
    {
        const IMAGE_OPTIONAL_HEADER64* opt = reinterpret_cast<const IMAGE_OPTIONAL_HEADER64*>(optional_header.data());
        exception_directory = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        size_of_image = opt->SizeOfImage;
    }
    else if (optional_magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC && optional_header.size() >= sizeof(IMAGE_OPTIONAL_HEADER32))
    {
        const IMAGE_OPTIONAL_HEADER32* opt = reinterpret_cast<const IMAGE_OPTIONAL_HEADER32*>(optional_header.data());
        exception_directory = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        size_of_image = opt->SizeOfImage;
    }
    else
    {
        message = "Unsupported PE optional header.";
        return false;
    }

    if (exception_directory.VirtualAddress == 0 || exception_directory.Size == 0)
    {
        message = "Module has no exception directory.";
        return true;
    }
    if (size_of_image == 0 || exception_directory.VirtualAddress >= size_of_image || exception_directory.Size > size_of_image - exception_directory.VirtualAddress)
    {
        message = "Invalid exception directory bounds.";
        return false;
    }

    const DWORD entry_size = sizeof(PeRuntimeFunctionEntry);
    DWORD entry_count = exception_directory.Size / entry_size;
    constexpr DWORD kMaxRuntimeFunctionEntries = 262144;
    if (entry_count > kMaxRuntimeFunctionEntries)
        entry_count = kMaxRuntimeFunctionEntries;

    std::vector<PeRuntimeFunctionEntry> raw(entry_count);
    if (entry_count != 0)
    {
        const SIZE_T bytes_to_read = static_cast<SIZE_T>(entry_count) * sizeof(PeRuntimeFunctionEntry);
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(module_base + exception_directory.VirtualAddress), raw.data(), bytes_to_read, &read) || read < sizeof(PeRuntimeFunctionEntry))
        {
            message = "Cannot read exception directory.";
            return false;
        }
        raw.resize(read / sizeof(PeRuntimeFunctionEntry));
    }

    functions.reserve(raw.size());
    for (const PeRuntimeFunctionEntry& entry : raw)
    {
        if (entry.begin_address == 0 && entry.end_address == 0)
            continue;
        if (entry.begin_address >= size_of_image || entry.end_address > size_of_image || entry.begin_address >= entry.end_address)
            continue;
        RuntimeFunctionInfo item;
        item.module_base = module_base;
        item.begin = module_base + entry.begin_address;
        item.end = module_base + entry.end_address;
        item.unwind_info = module_base + entry.unwind_data;
        if (entry.unwind_data < size_of_image)
        {
            PeUnwindInfoHeader unwind = {};
            SIZE_T unwind_read = 0;
            if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(item.unwind_info), &unwind, sizeof(unwind), &unwind_read) && unwind_read == sizeof(unwind))
            {
                item.unwind_version = unwind.version_and_flags & 0x07;
                item.unwind_flags = unwind.version_and_flags >> 3;
                item.prolog_size = unwind.prolog_size;
                item.unwind_code_count = unwind.unwind_code_count;
                item.frame_register = unwind.frame_register_and_offset & 0x0f;
                item.frame_offset = unwind.frame_register_and_offset >> 4;
                item.unwind_decoded = true;

                const DWORD aligned_code_count = (static_cast<DWORD>(unwind.unwind_code_count) + 1u) & ~1u;
                const DWORD raw_code_bytes = aligned_code_count * 2u;
                if (raw_code_bytes != 0 && entry.unwind_data + sizeof(PeUnwindInfoHeader) + raw_code_bytes <= size_of_image)
                {
                    std::vector<unsigned char> raw_codes(raw_code_bytes);
                    SIZE_T code_read = 0;
                    if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(item.unwind_info + sizeof(PeUnwindInfoHeader)), raw_codes.data(), raw_codes.size(), &code_read) && code_read >= static_cast<SIZE_T>(unwind.unwind_code_count) * 2u)
                    {
                        raw_codes.resize(code_read);
                        item.unwind_codes = DecodeUnwindCodes(raw_codes, unwind.unwind_code_count);
                    }
                }
                const DWORD handler_rva_offset = sizeof(PeUnwindInfoHeader) + aligned_code_count * 2u;
                if ((item.unwind_flags & 0x07) != 0 && entry.unwind_data + handler_rva_offset + sizeof(DWORD) <= size_of_image)
                {
                    DWORD handler_or_chain_rva = 0;
                    SIZE_T handler_read = 0;
                    if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(item.unwind_info + handler_rva_offset), &handler_or_chain_rva, sizeof(handler_or_chain_rva), &handler_read) && handler_read == sizeof(handler_or_chain_rva))
                        item.handler_or_chain = module_base + handler_or_chain_rva;
                }
            }
        }
        functions.push_back(item);
    }

    message = "Exception table collected.";
    return true;
}

bool CollectModuleImports(HANDLE process, uintptr_t module_base, std::vector<ImportEntryInfo>& imports, std::string& message)
{
    imports.clear();
    IMAGE_DATA_DIRECTORY directories[IMAGE_NUMBEROF_DIRECTORY_ENTRIES] = {};
    DWORD size_of_image = 0;
    bool is_64 = false;
    if (!ReadPeDataDirectories(process, module_base, directories, size_of_image, is_64, message))
        return false;

    const IMAGE_DATA_DIRECTORY& import_dir = directories[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (import_dir.VirtualAddress == 0 || import_dir.Size == 0)
    {
        message = "Module has no import directory.";
        return true;
    }
    if (import_dir.VirtualAddress >= size_of_image)
    {
        message = "Invalid import directory bounds.";
        return false;
    }

    constexpr size_t kMaxDescriptors = 4096;
    constexpr size_t kMaxImports = 65536;
    for (size_t descriptor_index = 0; descriptor_index < kMaxDescriptors && imports.size() < kMaxImports; ++descriptor_index)
    {
        IMAGE_IMPORT_DESCRIPTOR descriptor = {};
        SIZE_T read = 0;
        const uintptr_t descriptor_address = module_base + import_dir.VirtualAddress + descriptor_index * sizeof(descriptor);
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(descriptor_address), &descriptor, sizeof(descriptor), &read) || read != sizeof(descriptor))
            break;
        if (descriptor.OriginalFirstThunk == 0 && descriptor.FirstThunk == 0 && descriptor.Name == 0)
            break;

        std::string dll;
        if (descriptor.Name != 0)
            ReadRemoteCString(process, module_base + descriptor.Name, dll, 260);
        if (dll.empty())
            dll = "?";

        const DWORD lookup_rva = descriptor.OriginalFirstThunk ? descriptor.OriginalFirstThunk : descriptor.FirstThunk;
        const DWORD iat_rva = descriptor.FirstThunk;
        if (lookup_rva == 0 || iat_rva == 0 || lookup_rva >= size_of_image || iat_rva >= size_of_image)
            continue;

        for (size_t thunk_index = 0; thunk_index < 16384 && imports.size() < kMaxImports; ++thunk_index)
        {
            const uintptr_t lookup_address = module_base + lookup_rva + thunk_index * (is_64 ? sizeof(uint64_t) : sizeof(uint32_t));
            const uintptr_t thunk_address = module_base + iat_rva + thunk_index * (is_64 ? sizeof(uint64_t) : sizeof(uint32_t));
            uint64_t lookup_value = 0;
            uint64_t iat_value = 0;
            SIZE_T read = 0;
            if (is_64)
            {
                if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(lookup_address), &lookup_value, sizeof(uint64_t), &read) || read != sizeof(uint64_t))
                    break;
                ReadProcessMemory(process, reinterpret_cast<LPCVOID>(thunk_address), &iat_value, sizeof(uint64_t), &read);
            }
            else
            {
                uint32_t value32 = 0;
                if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(lookup_address), &value32, sizeof(uint32_t), &read) || read != sizeof(uint32_t))
                    break;
                lookup_value = value32;
                value32 = 0;
                if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(thunk_address), &value32, sizeof(uint32_t), &read) && read == sizeof(uint32_t))
                    iat_value = value32;
            }
            if (lookup_value == 0)
                break;

            ImportEntryInfo item;
            item.dll = dll;
            item.thunk = thunk_address;
            item.address = static_cast<uintptr_t>(iat_value);
            const uint64_t ordinal_flag = is_64 ? IMAGE_ORDINAL_FLAG64 : IMAGE_ORDINAL_FLAG32;
            if ((lookup_value & ordinal_flag) != 0)
            {
                item.by_ordinal = true;
                item.ordinal = static_cast<uint16_t>(lookup_value & 0xffff);
            }
            else
            {
                const DWORD name_rva = static_cast<DWORD>(lookup_value & 0xffffffffu);
                if (name_rva < size_of_image)
                {
                    uint16_t hint = 0;
                    ReadProcessMemory(process, reinterpret_cast<LPCVOID>(module_base + name_rva), &hint, sizeof(hint), &read);
                    item.ordinal = hint;
                    ReadRemoteCString(process, module_base + name_rva + sizeof(uint16_t), item.name, 512);
                }
            }
            imports.push_back(std::move(item));
        }
    }
    message = "Imports collected.";
    return true;
}

bool CollectModuleExports(HANDLE process, uintptr_t module_base, std::vector<ExportEntryInfo>& exports, std::string& message)
{
    exports.clear();
    IMAGE_DATA_DIRECTORY directories[IMAGE_NUMBEROF_DIRECTORY_ENTRIES] = {};
    DWORD size_of_image = 0;
    bool is_64 = false;
    if (!ReadPeDataDirectories(process, module_base, directories, size_of_image, is_64, message))
        return false;

    const IMAGE_DATA_DIRECTORY& export_dir = directories[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (export_dir.VirtualAddress == 0 || export_dir.Size == 0)
    {
        message = "Module has no export directory.";
        return true;
    }
    if (export_dir.VirtualAddress >= size_of_image || export_dir.Size > size_of_image - export_dir.VirtualAddress)
    {
        message = "Invalid export directory bounds.";
        return false;
    }

    IMAGE_EXPORT_DIRECTORY directory = {};
    SIZE_T read = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(module_base + export_dir.VirtualAddress), &directory, sizeof(directory), &read) || read != sizeof(directory))
    {
        message = "Cannot read export directory.";
        return false;
    }

    const DWORD function_count = std::min<DWORD>(directory.NumberOfFunctions, 262144);
    const DWORD name_count = std::min<DWORD>(directory.NumberOfNames, 262144);
    if (directory.AddressOfFunctions == 0 || directory.AddressOfFunctions >= size_of_image)
    {
        message = "Invalid export address table.";
        return false;
    }

    std::unordered_map<DWORD, std::string> names_by_ordinal_index;
    for (DWORD i = 0; i < name_count; ++i)
    {
        DWORD name_rva = 0;
        WORD ordinal_index = 0;
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(module_base + directory.AddressOfNames + i * sizeof(DWORD)), &name_rva, sizeof(name_rva), &read) || read != sizeof(name_rva))
            break;
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(module_base + directory.AddressOfNameOrdinals + i * sizeof(WORD)), &ordinal_index, sizeof(ordinal_index), &read) || read != sizeof(ordinal_index))
            break;
        std::string name;
        if (name_rva < size_of_image && ReadRemoteCString(process, module_base + name_rva, name, 512))
            names_by_ordinal_index[ordinal_index] = name;
    }

    exports.reserve(function_count);
    for (DWORD i = 0; i < function_count; ++i)
    {
        DWORD rva = 0;
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(module_base + directory.AddressOfFunctions + i * sizeof(DWORD)), &rva, sizeof(rva), &read) || read != sizeof(rva))
            break;
        if (rva == 0)
            continue;
        ExportEntryInfo item;
        item.ordinal = static_cast<uint16_t>(directory.Base + i);
        item.rva = rva;
        item.address = module_base + rva;
        auto name_it = names_by_ordinal_index.find(i);
        if (name_it != names_by_ordinal_index.end())
            item.name = name_it->second;
        if (rva >= export_dir.VirtualAddress && rva < export_dir.VirtualAddress + export_dir.Size)
        {
            item.forwarded = true;
            ReadRemoteCString(process, module_base + rva, item.forwarder, 512);
        }
        exports.push_back(std::move(item));
    }
    message = "Exports collected.";
    return true;
}

void ReadMemoryAtAddress(ToolState& state)
{
    state.hex_bytes.clear();
    if (!state.process_handle)
    {
        AddLog(state, "No attached process.");
        return;
    }
    uintptr_t address = 0;
    if (!ParseHexAddress(state.address, address))
    {
        AddLog(state, "Invalid address.");
        return;
    }

    const size_t read_size = static_cast<size_t>(std::clamp(state.hex_read_size, 16, 4096));
    state.hex_bytes.resize(read_size);
    SIZE_T read = 0;
    if (!ReadProcessMemory(state.process_handle, reinterpret_cast<LPCVOID>(address), state.hex_bytes.data(), state.hex_bytes.size(), &read))
    {
        state.hex_bytes.clear();
        AddLog(state, "ReadProcessMemory failed.");
        return;
    }
    state.hex_bytes.resize(read);
    AddLog(state, "Memory read completed.");
}

void ReadStructureAtAddress(ToolState& state)
{
    state.structure_bytes.clear();
    if (!state.process_handle)
    {
        AddLog(state, "No attached process.");
        return;
    }
    uintptr_t address = 0;
    if (!ParseHexAddress(state.address, address))
    {
        AddLog(state, "Invalid structure address.");
        return;
    }

    const size_t size = static_cast<size_t>(std::clamp(state.structure_size, 16, 4096));
    state.structure_bytes.resize(size);
    SIZE_T read = 0;
    if (!ReadProcessMemory(state.process_handle, reinterpret_cast<LPCVOID>(address), state.structure_bytes.data(), state.structure_bytes.size(), &read))
    {
        state.structure_bytes.clear();
        AddLog(state, "ReadProcessMemory for structure failed.");
        return;
    }
    state.structure_bytes.resize(read);
    AddLog(state, "Structure read completed.");
}

void RecordPatch(DWORD pid, uintptr_t address, const std::vector<unsigned char>& old_bytes, const std::vector<unsigned char>& new_bytes)
{
    if (pid == 0 || old_bytes.empty() || new_bytes.empty())
        return;
    PatchRecord patch;
    patch.pid = pid;
    patch.address = address;
    patch.old_bytes = old_bytes;
    patch.new_bytes = new_bytes;
    g_patch_records.push_back(std::move(patch));
    constexpr size_t kMaxPatchRecords = 4096;
    if (g_patch_records.size() > kMaxPatchRecords)
        g_patch_records.erase(g_patch_records.begin());
}

bool RevertPatchByIndex(size_t index, std::string& message)
{
    if (index >= g_patch_records.size())
    {
        message = "Patch index out of range.";
        return false;
    }
    PatchRecord& patch = g_patch_records[index];
    if (patch.reverted)
    {
        message = "Patch already reverted.";
        return false;
    }
    HANDLE process = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, patch.pid);
    if (!process)
    {
        message = "OpenProcess for patch revert failed.";
        return false;
    }
    SIZE_T written = 0;
    const BOOL ok = WriteProcessMemory(process, reinterpret_cast<LPVOID>(patch.address), patch.old_bytes.data(), patch.old_bytes.size(), &written);
    if (ok && written == patch.old_bytes.size())
        FlushInstructionCache(process, reinterpret_cast<LPCVOID>(patch.address), patch.old_bytes.size());
    CloseHandle(process);
    if (!ok || written != patch.old_bytes.size())
    {
        message = "WriteProcessMemory for patch revert failed.";
        return false;
    }
    patch.reverted = true;
    message = "Patch reverted.";
    return true;
}

void WriteMemoryAtAddress(ToolState& state)
{
    if (!state.process_handle)
    {
        AddLog(state, "No attached process.");
        return;
    }
    uintptr_t address = 0;
    std::vector<unsigned char> bytes;
    if (!ParseHexAddress(state.address, address) || !ParseHexBytes(state.write_bytes, bytes))
    {
        AddLog(state, "Invalid write address or bytes. Use format: 90 90 CC");
        return;
    }

    std::vector<unsigned char> old_bytes(bytes.size());
    SIZE_T old_read = 0;
    ReadProcessMemory(state.process_handle, reinterpret_cast<LPCVOID>(address), old_bytes.data(), old_bytes.size(), &old_read);
    old_bytes.resize(old_read);

    SIZE_T written = 0;
    if (!WriteProcessMemory(state.process_handle, reinterpret_cast<LPVOID>(address), bytes.data(), bytes.size(), &written))
    {
        AddLog(state, "WriteProcessMemory failed.");
        return;
    }
    if (written == bytes.size())
        RecordPatch(state.attached_pid, address, old_bytes, bytes);
    std::string log = (written == bytes.size() ? "Memory write completed: " : "Memory write partially completed: ");
    log += FormatHex(address);
    log += " old=[";
    log += FormatBytes(old_bytes);
    log += "] new=[";
    log += FormatBytes(bytes);
    log += "]";
    AddLog(state, log.c_str());
}

void FillMemoryAtAddress(ToolState& state)
{
    if (!state.process_handle)
    {
        AddLog(state, "No attached process.");
        return;
    }

    uintptr_t address = 0;
    std::vector<unsigned char> pattern;
    const size_t size = static_cast<size_t>(std::clamp(state.fill_size, 1, 1024 * 1024));
    if (!ParseHexAddress(state.address, address) || !ParseHexBytes(state.write_bytes, pattern) || pattern.empty())
    {
        AddLog(state, "Invalid fill address or pattern.");
        return;
    }

    std::vector<unsigned char> bytes(size);
    for (size_t i = 0; i < bytes.size(); ++i)
        bytes[i] = pattern[i % pattern.size()];

    std::vector<unsigned char> old_bytes(bytes.size());
    SIZE_T old_read = 0;
    ReadProcessMemory(state.process_handle, reinterpret_cast<LPCVOID>(address), old_bytes.data(), old_bytes.size(), &old_read);
    old_bytes.resize(old_read);

    SIZE_T written = 0;
    if (!WriteProcessMemory(state.process_handle, reinterpret_cast<LPVOID>(address), bytes.data(), bytes.size(), &written))
    {
        AddLog(state, "WriteProcessMemory fill failed.");
        return;
    }
    if (written == bytes.size())
        RecordPatch(state.attached_pid, address, old_bytes, bytes);
    std::string log = "Memory fill completed: ";
    log += FormatHex(address);
    log += " size=";
    log += std::to_string(static_cast<unsigned long long>(written));
    AddLog(state, log.c_str());
}

void CopyMemoryToTargetAddress(ToolState& state)
{
    if (!state.process_handle)
    {
        AddLog(state, "No attached process.");
        return;
    }

    uintptr_t source = 0;
    uintptr_t target = 0;
    const size_t size = static_cast<size_t>(std::clamp(state.fill_size, 1, 1024 * 1024));
    if (!ParseHexAddress(state.address, source) || !ParseHexAddress(state.target_address, target))
    {
        AddLog(state, "Invalid copy source or target address.");
        return;
    }

    std::vector<unsigned char> bytes(size);
    SIZE_T read = 0;
    if (!ReadProcessMemory(state.process_handle, reinterpret_cast<LPCVOID>(source), bytes.data(), bytes.size(), &read) || read == 0)
    {
        AddLog(state, "ReadProcessMemory copy source failed.");
        return;
    }
    bytes.resize(read);

    std::vector<unsigned char> old_bytes(bytes.size());
    SIZE_T old_read = 0;
    ReadProcessMemory(state.process_handle, reinterpret_cast<LPCVOID>(target), old_bytes.data(), old_bytes.size(), &old_read);
    old_bytes.resize(old_read);

    SIZE_T written = 0;
    if (!WriteProcessMemory(state.process_handle, reinterpret_cast<LPVOID>(target), bytes.data(), bytes.size(), &written))
    {
        AddLog(state, "WriteProcessMemory copy target failed.");
        return;
    }
    if (written == bytes.size())
        RecordPatch(state.attached_pid, target, old_bytes, bytes);
    std::string log = "Memory copy completed: ";
    log += FormatHex(source);
    log += " -> ";
    log += FormatHex(target);
    log += " size=";
    log += std::to_string(static_cast<unsigned long long>(written));
    AddLog(state, log.c_str());
}

void AddWatchFromAddress(ToolState& state, uintptr_t address, size_t size)
{
    if (!state.process_handle)
    {
        AddLog(state, "No attached process.");
        return;
    }
    size = std::clamp<size_t>(size, 1, 64);
    WatchItem item;
    item.address = address;
    item.value.resize(size);
    SIZE_T read = 0;
    if (!ReadProcessMemory(state.process_handle, reinterpret_cast<LPCVOID>(address), item.value.data(), item.value.size(), &read) || read == 0)
    {
        AddLog(state, "ReadProcessMemory for watch failed.");
        return;
    }
    item.value.resize(read);
    item.current = item.value;
    g_watch_items.push_back(item);
    AddLog(state, "Watch item added.");
}

void AddWatchFromCurrentAddress(ToolState& state)
{
    uintptr_t address = 0;
    if (!ParseHexAddress(state.address, address))
    {
        AddLog(state, "Invalid address.");
        return;
    }
    AddWatchFromAddress(state, address, static_cast<size_t>(state.watch_size));
}

void AddWatchFromSelectedScan(ToolState& state)
{
    if (state.selected_scan_result < 0 || state.selected_scan_result >= static_cast<int>(g_scan_results.size()))
    {
        AddLog(state, "No selected scan result.");
        return;
    }
    const ScanResult& result = g_scan_results[state.selected_scan_result];
    AddWatchFromAddress(state, result.address, !result.value.empty() ? result.value.size() : static_cast<size_t>(state.watch_size));
}

void RefreshWatchValues(ToolState& state)
{
    if (!state.process_handle)
    {
        AddLog(state, "No attached process.");
        return;
    }
    for (WatchItem& item : g_watch_items)
    {
        item.current.resize(item.value.size());
        SIZE_T read = 0;
        if (!ReadProcessMemory(state.process_handle, reinterpret_cast<LPCVOID>(item.address), item.current.data(), item.current.size(), &read))
            item.current.clear();
        else
            item.current.resize(read);
    }
    AddLog(state, "Watch values refreshed.");
}

void WriteSelectedWatchValue(ToolState& state)
{
    if (!state.process_handle || state.selected_watch < 0 || state.selected_watch >= static_cast<int>(g_watch_items.size()))
    {
        AddLog(state, "No attached process or selected watch.");
        return;
    }

    std::vector<unsigned char> bytes;
    if (!ParseHexBytes(state.write_bytes, bytes) || bytes.empty())
    {
        AddLog(state, "Invalid watch write bytes. Use format: 90 90 CC");
        return;
    }

    WatchItem& item = g_watch_items[state.selected_watch];
    std::vector<unsigned char> old_bytes(bytes.size());
    SIZE_T old_read = 0;
    ReadProcessMemory(state.process_handle, reinterpret_cast<LPCVOID>(item.address), old_bytes.data(), old_bytes.size(), &old_read);
    old_bytes.resize(old_read);

    SIZE_T written = 0;
    if (!WriteProcessMemory(state.process_handle, reinterpret_cast<LPVOID>(item.address), bytes.data(), bytes.size(), &written))
    {
        AddLog(state, "WriteProcessMemory for watch failed.");
        return;
    }
    if (written == bytes.size())
        RecordPatch(state.attached_pid, item.address, old_bytes, bytes);
    item.value = bytes;
    item.current = bytes;
    std::string log = "Watch write completed: ";
    log += FormatHex(item.address);
    log += " new=[";
    log += FormatBytes(bytes);
    log += "]";
    AddLog(state, log.c_str());
}

void ApplyFrozenWatchValues(ToolState& state)
{
    if (!state.process_handle || g_watch_items.empty())
        return;
    const unsigned long long now = GetTickCount64();
    if (now - state.last_freeze_tick < 250)
        return;
    state.last_freeze_tick = now;

    for (const WatchItem& item : g_watch_items)
    {
        if (!item.frozen || item.value.empty())
            continue;
        SIZE_T written = 0;
        WriteProcessMemory(state.process_handle, reinterpret_cast<LPVOID>(item.address), item.value.data(), item.value.size(), &written);
    }
}

void StartMemoryScan(ToolState& state)
{
    g_scan_results.clear();
    state.selected_scan_result = -1;
    if (!state.process_handle)
    {
        AddLog(state, "No attached process.");
        return;
    }

    const bool unknown_initial = state.scan_filter == 5 && IsNumericScanType(state.scan_type);
    BytePattern pattern;
    const size_t unknown_value_size = ScanValueSize(state.scan_type);
    if (!unknown_initial && !BuildScanBytePattern(state, pattern))
    {
        AddLog(state, "Invalid scan value.");
        return;
    }
    if (unknown_initial)
    {
        pattern.bytes.resize(unknown_value_size);
        pattern.mask.assign(unknown_value_size, true);
    }
    if (g_regions.empty())
        RefreshMemoryRegions(state);

    ScanJobRequest request;
    request.kind = ScanJobKind::First;
    request.pid = state.attached_pid;
    request.scan_type = state.scan_type;
    request.scan_filter = state.scan_filter;
    request.scan_value = state.scan_value;
    request.regions = g_regions;
    StartScanJob(state, std::move(request));
}

void NextMemoryScan(ToolState& state)
{
    if (!state.process_handle)
    {
        AddLog(state, "No attached process.");
        return;
    }
    if (g_scan_results.empty())
    {
        AddLog(state, "No scan results to filter.");
        return;
    }
    ScanJobRequest request;
    request.kind = ScanJobKind::Next;
    request.pid = state.attached_pid;
    request.scan_type = state.scan_type;
    request.scan_filter = state.scan_filter;
    request.scan_value = state.scan_value;
    request.previous_results = g_scan_results;
    StartScanJob(state, std::move(request));
}

void WriteSelectedScanResult(ToolState& state)
{
    if (!state.process_handle || state.selected_scan_result < 0 || state.selected_scan_result >= static_cast<int>(g_scan_results.size()))
    {
        AddLog(state, "No attached process or selected scan result.");
        return;
    }

    std::vector<unsigned char> bytes;
    if (!BuildScanPattern(state, bytes) || bytes.empty())
    {
        AddLog(state, "Invalid scan write value for the current type.");
        return;
    }

    const uintptr_t address = g_scan_results[state.selected_scan_result].address;
    std::vector<unsigned char> old_bytes(bytes.size());
    SIZE_T old_read = 0;
    ReadProcessMemory(state.process_handle, reinterpret_cast<LPCVOID>(address), old_bytes.data(), old_bytes.size(), &old_read);
    old_bytes.resize(old_read);

    SIZE_T written = 0;
    if (!WriteProcessMemory(state.process_handle, reinterpret_cast<LPVOID>(address), bytes.data(), bytes.size(), &written))
    {
        AddLog(state, "WriteProcessMemory for scan result failed.");
        return;
    }
    if (written == bytes.size())
        RecordPatch(state.attached_pid, address, old_bytes, bytes);
    std::string log = "Scan result write completed: ";
    log += FormatHex(address);
    log += " new=[";
    log += FormatBytes(bytes);
    log += "]";
    AddLog(state, log.c_str());
}

void ExtractStrings(ToolState& state)
{
    g_string_results.clear();
    state.selected_string_result = -1;
    if (!state.process_handle)
    {
        AddLog(state, "No attached process.");
        return;
    }
    ScanJobRequest request;
    request.kind = ScanJobKind::Strings;
    request.pid = state.attached_pid;
    request.string_min_length = state.string_min_length;
    request.string_filter = state.string_filter;
    StartScanJob(state, std::move(request));
}

void StartPointerScan(ToolState& state)
{
    g_scan_results.clear();
    g_pointer_paths.clear();
    state.selected_scan_result = -1;
    if (!state.process_handle)
    {
        AddLog(state, "No attached process.");
        return;
    }
    uintptr_t target = 0;
    if (!ParseHexAddress(state.scan_value[0] ? state.scan_value : state.address, target))
    {
        AddLog(state, "Invalid pointer target address.");
        return;
    }

    ScanJobRequest request;
    request.kind = ScanJobKind::Pointer;
    request.pid = state.attached_pid;
    request.pointer_width = state.pointer_width;
    request.pointer_max_results = state.pointer_max_results;
    request.scan_value = state.scan_value;
    request.address_text = state.address;
    StartScanJob(state, std::move(request));
}

void StartPointerScanMulti(ToolState& state)
{
    g_scan_results.clear();
    g_pointer_paths.clear();
    state.selected_scan_result = -1;
    if (!state.process_handle)
    {
        AddLog(state, "No attached process.");
        return;
    }
    uintptr_t target = 0;
    if (!ParseHexAddress(state.scan_value[0] ? state.scan_value : state.address, target))
    {
        AddLog(state, "Invalid pointer target address.");
        return;
    }

    ScanJobRequest request;
    request.kind = ScanJobKind::PointerMulti;
    request.pid = state.attached_pid;
    request.pointer_width = state.pointer_width;
    request.pointer_depth = state.pointer_depth;
    request.pointer_max_results = state.pointer_max_results;
    request.scan_value = state.scan_value;
    request.address_text = state.address;
    StartScanJob(state, std::move(request));
}

bool ExportScanResultsToCsv(const std::string& path, size_t& count)
{
    count = 0;
    if (path.empty())
        return false;
    std::ofstream file(path, std::ios::binary);
    if (!file)
        return false;
    file << "address,value,preview\n";
    for (const ScanResult& result : g_scan_results)
    {
        file << FormatHex(result.address) << ",\""
             << FormatBytes(result.value) << "\",\""
             << FormatBytes(result.preview) << "\"\n";
        ++count;
    }
    return file.good();
}

bool ExportWatchListToCsv(const std::string& path, size_t& count)
{
    count = 0;
    if (path.empty())
        return false;
    std::ofstream file(path, std::ios::binary);
    if (!file)
        return false;
    file << "address,current,saved,frozen\n";
    for (const WatchItem& item : g_watch_items)
    {
        file << FormatHex(item.address) << ",\""
             << FormatBytes(item.current) << "\",\""
             << FormatBytes(item.value) << "\","
             << (item.frozen ? "true" : "false") << "\n";
        ++count;
    }
    return file.good();
}

void ExportScanResults(ToolState& state)
{
    std::string path = state.dump_path;
    if (path.empty() || path == "dump_region.bin")
        path = "scan_results.csv";
    size_t count = 0;
    AddLog(state, ExportScanResultsToCsv(path, count) ? "Scan results exported." : "Scan results export failed.");
}

void ExportWatchList(ToolState& state)
{
    std::string path = state.dump_path;
    if (path.empty() || path == "dump_region.bin")
        path = "watch_list.csv";
    size_t count = 0;
    AddLog(state, ExportWatchListToCsv(path, count) ? "Watch list exported." : "Watch list export failed.");
}

void DumpSelectedRegion(ToolState& state)
{
    if (!state.process_handle || state.selected_region < 0 || state.selected_region >= static_cast<int>(g_regions.size()))
    {
        AddLog(state, "No attached process or selected region.");
        return;
    }

    std::string path;
    if (!BrowseForSavePath(state, "dump_region.bin", L"Binary Files (*.bin)\0*.bin\0All Files (*.*)\0*.*\0", L"bin", path))
    {
        AddLog(state, "Dump cancelled.");
        return;
    }

    const MemoryRegion& region = g_regions[state.selected_region];
    std::vector<unsigned char> buffer(region.size);
    SIZE_T read = 0;
    if (!ReadProcessMemory(state.process_handle, reinterpret_cast<LPCVOID>(region.base), buffer.data(), buffer.size(), &read))
    {
        AddLog(state, "ReadProcessMemory for dump failed.");
        return;
    }

    std::ofstream file(path, std::ios::binary);
    if (!file)
    {
        AddLog(state, "Cannot open dump file.");
        return;
    }
    file.write(reinterpret_cast<const char*>(buffer.data()), static_cast<std::streamsize>(read));
    AddLog(state, "Region dump written.");
}

void DumpSelectedModule(ToolState& state)
{
    if (!state.process_handle || state.selected_module < 0 || state.selected_module >= static_cast<int>(g_modules.size()))
    {
        AddLog(state, "No attached process or selected module.");
        return;
    }

    const ModuleInfo& module = g_modules[state.selected_module];
    std::string path;
    const std::string default_name = module.name.empty() ? "module.dump.bin" : module.name + ".dump.bin";
    if (!BrowseForSavePath(state, default_name.c_str(), L"Binary Files (*.bin)\0*.bin\0All Files (*.*)\0*.*\0", L"bin", path))
    {
        AddLog(state, "Dump cancelled.");
        return;
    }

    std::vector<unsigned char> buffer(module.size);
    SIZE_T read = 0;
    if (!ReadProcessMemory(state.process_handle, reinterpret_cast<LPCVOID>(module.base), buffer.data(), buffer.size(), &read))
    {
        AddLog(state, "ReadProcessMemory for module dump failed.");
        return;
    }

    std::ofstream file(path, std::ios::binary);
    if (!file)
    {
        AddLog(state, "Cannot open module dump file.");
        return;
    }
    file.write(reinterpret_cast<const char*>(buffer.data()), static_cast<std::streamsize>(read));
    AddLog(state, "Module dump written.");
}

void DumpSelectedModulePeImage(ToolState& state)
{
    if (!state.process_handle || state.selected_module < 0 || state.selected_module >= static_cast<int>(g_modules.size()))
    {
        AddLog(state, "No attached process or selected module.");
        return;
    }

    std::string path;
    const std::string module_name = g_modules[state.selected_module].name.empty() ? "module" : g_modules[state.selected_module].name;
    const std::string default_name = module_name + ".pe_dump.exe";
    if (!BrowseForSavePath(state, default_name.c_str(), L"Executable Files (*.exe)\0*.exe\0All Files (*.*)\0*.*\0", L"exe", path))
    {
        AddLog(state, "Dump cancelled.");
        return;
    }

    size_t bytes_written = 0;
    std::string message;
    if (!DumpPeImageToFile(state.process_handle, g_modules[state.selected_module].base, path, bytes_written, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    std::string log = "PE image dump written: ";
    log += std::to_string(bytes_written);
    log += " bytes.";
    AddLog(state, log.c_str());
}

void DumpProcessMemoryMap(ToolState& state)
{
    if (!state.process_handle)
    {
        AddLog(state, "No attached process.");
        return;
    }

    std::string path;
    if (!BrowseForSavePath(state, "process_memory.ldmp", L"Light Dump Files (*.ldmp)\0*.ldmp\0All Files (*.*)\0*.*\0", L"ldmp", path))
    {
        AddLog(state, "Dump cancelled.");
        return;
    }

    uint64_t region_count = 0;
    uint64_t bytes_written = 0;
    if (!DumpProcessMemoryMapToFile(state.process_handle, path, region_count, bytes_written))
    {
        AddLog(state, "Cannot write process dump file.");
        return;
    }
    AddLog(state, "Process memory map dump written.");
}

void DumpProcessMiniDump(ToolState& state)
{
    const DWORD pid = state.attached_pid != 0 ? state.attached_pid : g_debug_pid.load();
    if (pid == 0)
    {
        AddLog(state, "No attached process.");
        return;
    }

    std::string path;
    if (!BrowseForSavePath(state, "process_minidump.dmp", L"Dump Files (*.dmp)\0*.dmp\0All Files (*.*)\0*.*\0", L"dmp", path))
    {
        AddLog(state, "Dump cancelled.");
        return;
    }

    std::string message;
    if (!DumpMiniDumpToFile(pid, path, true, message))
    {
        AddLog(state, message.c_str());
        return;
    }
    AddLog(state, message.c_str());
}

bool DumpMiniDumpToFile(DWORD pid, const std::string& path, bool full_memory, std::string& message)
{
    if (pid == 0 || path.empty())
    {
        message = "Invalid minidump target.";
        return false;
    }

    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!process)
    {
        message = "OpenProcess for MiniDump failed.";
        return false;
    }

    std::wstring wide_path = Utf8ToWide(path);
    if (wide_path.empty())
    {
        CloseHandle(process);
        message = "Invalid minidump path.";
        return false;
    }

    HANDLE file = CreateFileW(wide_path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE)
    {
        CloseHandle(process);
        message = "Cannot create minidump file.";
        return false;
    }

    MINIDUMP_TYPE type = static_cast<MINIDUMP_TYPE>(
        MiniDumpWithThreadInfo |
        MiniDumpWithHandleData |
        MiniDumpWithUnloadedModules |
        MiniDumpWithProcessThreadData);
    if (full_memory)
        type = static_cast<MINIDUMP_TYPE>(type | MiniDumpWithFullMemory | MiniDumpWithFullMemoryInfo);

    const BOOL ok = MiniDumpWriteDump(process, pid, file, type, nullptr, nullptr, nullptr);
    CloseHandle(file);
    CloseHandle(process);
    if (!ok)
    {
        message = "MiniDumpWriteDump failed.";
        return false;
    }
    message = full_memory ? "Full minidump written." : "Minidump written.";
    return true;
}

bool DumpProcessMemoryMapToFile(HANDLE process, const std::string& path, uint64_t& region_count, uint64_t& bytes_written)
{
    region_count = 0;
    bytes_written = 0;
    if (!process || path.empty())
        return false;

    std::ofstream file(path, std::ios::binary);
    if (!file)
        return false;

    constexpr uint32_t kMagic = 0x504D444C; // LDMP
    constexpr uint32_t kVersion = 1;
    file.write(reinterpret_cast<const char*>(&kMagic), sizeof(kMagic));
    file.write(reinterpret_cast<const char*>(&kVersion), sizeof(kVersion));
    const std::streampos count_pos = file.tellp();
    file.write(reinterpret_cast<const char*>(&region_count), sizeof(region_count));

    constexpr SIZE_T kMaxRegionBytes = 128ull * 1024ull * 1024ull;
    uintptr_t address = 0;
    MEMORY_BASIC_INFORMATION mbi = {};
    while (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == sizeof(mbi))
    {
        const uintptr_t base_address = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const uintptr_t end = base_address + mbi.RegionSize;
        const DWORD protect = mbi.Protect & 0xff;
        if (mbi.State == MEM_COMMIT && mbi.RegionSize > 0 && mbi.RegionSize <= kMaxRegionBytes && !(mbi.Protect & PAGE_GUARD) && protect != PAGE_NOACCESS)
        {
            std::vector<unsigned char> buffer(mbi.RegionSize);
            SIZE_T read = 0;
            if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base_address), buffer.data(), buffer.size(), &read) && read != 0)
            {
                const uint64_t base = static_cast<uint64_t>(base_address);
                const uint64_t size = static_cast<uint64_t>(read);
                const uint32_t region_protect = mbi.Protect;
                file.write(reinterpret_cast<const char*>(&base), sizeof(base));
                file.write(reinterpret_cast<const char*>(&size), sizeof(size));
                file.write(reinterpret_cast<const char*>(&region_protect), sizeof(region_protect));
                file.write(reinterpret_cast<const char*>(buffer.data()), static_cast<std::streamsize>(read));
                ++region_count;
                bytes_written += size;
            }
        }
        if (end <= address)
            break;
        address = end;
    }

    file.seekp(count_pos);
    file.write(reinterpret_cast<const char*>(&region_count), sizeof(region_count));
    return file.good();
}

bool DumpPeImageToFile(HANDLE process, uintptr_t module_base, const std::string& path, size_t& bytes_written, std::string& message)
{
    bytes_written = 0;
    if (!process || module_base == 0 || path.empty())
    {
        message = "Invalid PE dump target.";
        return false;
    }

    IMAGE_DOS_HEADER dos = {};
    SIZE_T read = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(module_base), &dos, sizeof(dos), &read) || read != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE)
    {
        message = "Invalid DOS header.";
        return false;
    }
    if (dos.e_lfanew <= 0 || dos.e_lfanew > 0x100000)
    {
        message = "Invalid PE header offset.";
        return false;
    }

    DWORD signature = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(module_base + dos.e_lfanew), &signature, sizeof(signature), &read) || read != sizeof(signature) || signature != IMAGE_NT_SIGNATURE)
    {
        message = "Invalid NT signature.";
        return false;
    }

    IMAGE_FILE_HEADER file_header = {};
    const uintptr_t file_header_address = module_base + dos.e_lfanew + sizeof(DWORD);
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(file_header_address), &file_header, sizeof(file_header), &read) || read != sizeof(file_header))
    {
        message = "Cannot read PE file header.";
        return false;
    }
    if (file_header.NumberOfSections == 0 || file_header.NumberOfSections > 96 || file_header.SizeOfOptionalHeader == 0 || file_header.SizeOfOptionalHeader > 4096)
    {
        message = "Unsupported PE section layout.";
        return false;
    }

    std::vector<unsigned char> optional_header(file_header.SizeOfOptionalHeader);
    const uintptr_t optional_header_address = file_header_address + sizeof(file_header);
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(optional_header_address), optional_header.data(), optional_header.size(), &read) || read != optional_header.size())
    {
        message = "Cannot read PE optional header.";
        return false;
    }

    const WORD optional_magic = *reinterpret_cast<const WORD*>(optional_header.data());
    DWORD size_of_image = 0;
    DWORD size_of_headers = 0;
    if (optional_magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC && optional_header.size() >= sizeof(IMAGE_OPTIONAL_HEADER64))
    {
        const IMAGE_OPTIONAL_HEADER64* opt = reinterpret_cast<const IMAGE_OPTIONAL_HEADER64*>(optional_header.data());
        size_of_image = opt->SizeOfImage;
        size_of_headers = opt->SizeOfHeaders;
    }
    else if (optional_magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC && optional_header.size() >= sizeof(IMAGE_OPTIONAL_HEADER32))
    {
        const IMAGE_OPTIONAL_HEADER32* opt = reinterpret_cast<const IMAGE_OPTIONAL_HEADER32*>(optional_header.data());
        size_of_image = opt->SizeOfImage;
        size_of_headers = opt->SizeOfHeaders;
    }
    else
    {
        message = "Unsupported PE optional header.";
        return false;
    }

    if (size_of_image == 0 || size_of_image > 512u * 1024u * 1024u || size_of_headers == 0 || size_of_headers > size_of_image)
    {
        message = "Invalid PE image size.";
        return false;
    }

    std::vector<IMAGE_SECTION_HEADER> sections(file_header.NumberOfSections);
    const uintptr_t section_address = optional_header_address + file_header.SizeOfOptionalHeader;
    const SIZE_T section_bytes = sections.size() * sizeof(IMAGE_SECTION_HEADER);
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(section_address), sections.data(), section_bytes, &read) || read != section_bytes)
    {
        message = "Cannot read PE section headers.";
        return false;
    }

    size_t output_size = static_cast<size_t>(size_of_headers);
    for (const IMAGE_SECTION_HEADER& section : sections)
    {
        const DWORD raw_start = section.PointerToRawData;
        const DWORD raw_size = section.SizeOfRawData;
        if (raw_start != 0 && raw_size != 0)
            output_size = std::max<size_t>(output_size, static_cast<size_t>(raw_start) + static_cast<size_t>(raw_size));
    }
    if (output_size == 0 || output_size > 512ull * 1024ull * 1024ull)
    {
        message = "Invalid PE output size.";
        return false;
    }

    std::vector<unsigned char> output(output_size, 0);
    const SIZE_T header_read_size = std::min<SIZE_T>(size_of_headers, output.size());
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(module_base), output.data(), header_read_size, &read) || read == 0)
    {
        message = "Cannot read PE headers from memory.";
        return false;
    }

    const size_t section_table_offset = static_cast<size_t>(dos.e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + file_header.SizeOfOptionalHeader;
    if (section_table_offset + section_bytes <= output.size())
        std::memcpy(output.data() + section_table_offset, sections.data(), section_bytes);

    for (const IMAGE_SECTION_HEADER& section : sections)
    {
        const DWORD raw_start = section.PointerToRawData;
        const DWORD raw_size = section.SizeOfRawData;
        const DWORD virtual_size = std::max(section.Misc.VirtualSize, raw_size);
        if (raw_start == 0 || raw_size == 0 || raw_start >= output.size())
            continue;

        const SIZE_T bytes_to_read = std::min<SIZE_T>(raw_size, std::min<DWORD>(virtual_size, size_of_image - std::min(section.VirtualAddress, size_of_image)));
        if (bytes_to_read == 0 || raw_start + bytes_to_read > output.size())
            continue;

        SIZE_T section_read = 0;
        ReadProcessMemory(
            process,
            reinterpret_cast<LPCVOID>(module_base + section.VirtualAddress),
            output.data() + raw_start,
            bytes_to_read,
            &section_read);
    }

    std::ofstream file(path, std::ios::binary);
    if (!file)
    {
        message = "Cannot open PE dump path.";
        return false;
    }
    file.write(reinterpret_cast<const char*>(output.data()), static_cast<std::streamsize>(output.size()));
    if (!file.good())
    {
        message = "PE dump write failed.";
        return false;
    }

    bytes_written = output.size();
    message = "PE image dump written.";
    return true;
}

struct EnumWindowContext
{
    ToolState* state = nullptr;
};

bool AddWindowInfo(HWND hwnd, ToolState& state, bool child)
{
    DWORD pid = 0;
    DWORD tid = GetWindowThreadProcessId(hwnd, &pid);
    if (state.attached_pid != 0 && pid != state.attached_pid)
        return false;

    wchar_t title[256] = {};
    wchar_t class_name[256] = {};
    GetWindowTextW(hwnd, title, IM_ARRAYSIZE(title));
    GetClassNameW(hwnd, class_name, IM_ARRAYSIZE(class_name));

    WindowInfo info;
    info.hwnd = hwnd;
    info.parent = GetParent(hwnd);
    info.pid = pid;
    info.tid = tid;
    info.title = WideToUtf8(title);
    info.class_name = WideToUtf8(class_name);
    info.visible = IsWindowVisible(hwnd) != FALSE;
    info.style = GetWindowLongPtrW(hwnd, GWL_STYLE);
    info.ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    info.enabled = IsWindowEnabled(hwnd) != FALSE;
    info.layered = (info.ex_style & WS_EX_LAYERED) != 0;
    if (info.layered)
    {
        BYTE alpha = 255;
        DWORD flags = 0;
        if (GetLayeredWindowAttributes(hwnd, nullptr, &alpha, &flags) && (flags & LWA_ALPHA))
            info.alpha = static_cast<int>(alpha);
    }
    info.child = child;
    GetWindowRect(hwnd, &info.rect);
    g_windows.push_back(info);
    return true;
}

BOOL CALLBACK EnumWindowProc(HWND hwnd, LPARAM lparam)
{
    EnumWindowContext* context = reinterpret_cast<EnumWindowContext*>(lparam);
    AddWindowInfo(hwnd, *context->state, false);
    EnumChildWindows(hwnd, [](HWND child, LPARAM child_param) -> BOOL {
        EnumWindowContext* child_context = reinterpret_cast<EnumWindowContext*>(child_param);
        AddWindowInfo(child, *child_context->state, true);
        return TRUE;
    }, lparam);
    return TRUE;
}

void RefreshWindows(ToolState& state)
{
    g_windows.clear();
    state.selected_window = -1;
    EnumWindowContext context;
    context.state = &state;
    EnumWindows(EnumWindowProc, reinterpret_cast<LPARAM>(&context));
    AddLog(state, "Windows refreshed.");
}

void ApplyWindowTitle(ToolState& state)
{
    if (state.selected_window < 0 || state.selected_window >= static_cast<int>(g_windows.size()))
    {
        AddLog(state, "No selected window.");
        return;
    }
    const int required = MultiByteToWideChar(CP_UTF8, 0, state.window_title, -1, nullptr, 0);
    std::wstring title(static_cast<size_t>(required), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, state.window_title, -1, title.data(), required);
    if (SetWindowTextW(g_windows[state.selected_window].hwnd, title.c_str()))
        AddLog(state, "Window title updated.");
    else
        AddLog(state, "SetWindowText failed.");
}

void ApplyWindowPosition(ToolState& state)
{
    if (state.selected_window < 0 || state.selected_window >= static_cast<int>(g_windows.size()))
    {
        AddLog(state, "No selected window.");
        return;
    }
    const int width = std::max(1, state.window_w);
    const int height = std::max(1, state.window_h);
    if (SetWindowPos(g_windows[state.selected_window].hwnd, nullptr, state.window_x, state.window_y, width, height, SWP_NOZORDER | SWP_NOACTIVATE))
        AddLog(state, "Window position updated.");
    else
        AddLog(state, "SetWindowPos failed.");
}

void ApplyWindowStyle(ToolState& state, bool extended)
{
    if (state.selected_window < 0 || state.selected_window >= static_cast<int>(g_windows.size()))
    {
        AddLog(state, "No selected window.");
        return;
    }
    uintptr_t value = 0;
    if (!ParseHexAddress(extended ? state.window_ex_style : state.window_style, value))
    {
        AddLog(state, extended ? "Invalid extended style value." : "Invalid style value.");
        return;
    }

    HWND hwnd = g_windows[state.selected_window].hwnd;
    SetLastError(ERROR_SUCCESS);
    const LONG_PTR previous = SetWindowLongPtrW(hwnd, extended ? GWL_EXSTYLE : GWL_STYLE, static_cast<LONG_PTR>(value));
    const DWORD error = GetLastError();
    if (previous == 0 && error != ERROR_SUCCESS)
    {
        AddLog(state, extended ? "SetWindowLongPtr ex-style failed." : "SetWindowLongPtr style failed.");
        return;
    }
    SetWindowPos(hwnd, nullptr, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    RefreshWindows(state);
    AddLog(state, extended ? "Window extended style updated." : "Window style updated.");
}

void SetSelectedWindowVisibility(ToolState& state, int command)
{
    if (state.selected_window < 0 || state.selected_window >= static_cast<int>(g_windows.size()))
    {
        AddLog(state, "No selected window.");
        return;
    }
    ShowWindow(g_windows[state.selected_window].hwnd, command);
    AddLog(state, "Window visibility command sent.");
}

void SetSelectedWindowTopMost(ToolState& state, bool topmost)
{
    if (state.selected_window < 0 || state.selected_window >= static_cast<int>(g_windows.size()))
    {
        AddLog(state, "No selected window.");
        return;
    }
    const HWND insert_after = topmost ? HWND_TOPMOST : HWND_NOTOPMOST;
    const BOOL ok = SetWindowPos(
        g_windows[state.selected_window].hwnd,
        insert_after,
        0,
        0,
        0,
        0,
        SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    AddLog(state, ok ? "Window z-order updated." : "SetWindowPos topmost failed.");
}

void SetSelectedWindowEnabled(ToolState& state, bool enabled)
{
    if (state.selected_window < 0 || state.selected_window >= static_cast<int>(g_windows.size()))
    {
        AddLog(state, "No selected window.");
        return;
    }

    HWND hwnd = g_windows[state.selected_window].hwnd;
    if (!IsWindow(hwnd))
    {
        AddLog(state, "Invalid window handle.");
        return;
    }

    EnableWindow(hwnd, enabled ? TRUE : FALSE);
    RefreshWindows(state);
    AddLog(state, enabled ? "Window enabled." : "Window disabled.");
}

void SetSelectedWindowAlpha(ToolState& state)
{
    if (state.selected_window < 0 || state.selected_window >= static_cast<int>(g_windows.size()))
    {
        AddLog(state, "No selected window.");
        return;
    }

    HWND hwnd = g_windows[state.selected_window].hwnd;
    if (!IsWindow(hwnd))
    {
        AddLog(state, "Invalid window handle.");
        return;
    }

    const BYTE alpha = static_cast<BYTE>(std::clamp(state.window_alpha, 0, 255));
    const LONG_PTR ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    if ((ex_style & WS_EX_LAYERED) == 0)
    {
        SetLastError(ERROR_SUCCESS);
        const LONG_PTR previous = SetWindowLongPtrW(hwnd, GWL_EXSTYLE, ex_style | WS_EX_LAYERED);
        const DWORD error = GetLastError();
        if (previous == 0 && error != ERROR_SUCCESS)
        {
            AddLog(state, "SetWindowLongPtr layered style failed.");
            return;
        }
    }

    if (!SetLayeredWindowAttributes(hwnd, 0, alpha, LWA_ALPHA))
    {
        AddLog(state, "SetLayeredWindowAttributes failed.");
        return;
    }

    RefreshWindows(state);
    AddLog(state, "Window alpha updated.");
}

bool CreateDeviceD3D(HWND hWnd)
{
    DXGI_SWAP_CHAIN_DESC sd = {};
    sd.BufferCount = 2;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hWnd;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    UINT createDeviceFlags = 0;
    D3D_FEATURE_LEVEL featureLevel;
    const D3D_FEATURE_LEVEL featureLevelArray[2] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0 };
    HRESULT res = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, createDeviceFlags,
        featureLevelArray, 2, D3D11_SDK_VERSION, &sd, &g_pSwapChain, &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext);
    if (res == DXGI_ERROR_UNSUPPORTED)
        res = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, createDeviceFlags,
            featureLevelArray, 2, D3D11_SDK_VERSION, &sd, &g_pSwapChain, &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext);
    if (res != S_OK)
        return false;

    IDXGIFactory* factory = nullptr;
    if (SUCCEEDED(g_pSwapChain->GetParent(IID_PPV_ARGS(&factory))))
    {
        factory->MakeWindowAssociation(hWnd, DXGI_MWA_NO_ALT_ENTER);
        factory->Release();
    }

    CreateRenderTarget();
    return true;
}

void CleanupDeviceD3D()
{
    CleanupRenderTarget();
    if (g_pSwapChain) { g_pSwapChain->Release(); g_pSwapChain = nullptr; }
    if (g_pd3dDeviceContext) { g_pd3dDeviceContext->Release(); g_pd3dDeviceContext = nullptr; }
    if (g_pd3dDevice) { g_pd3dDevice->Release(); g_pd3dDevice = nullptr; }
}

void CreateRenderTarget()
{
    ID3D11Texture2D* back_buffer = nullptr;
    g_pSwapChain->GetBuffer(0, IID_PPV_ARGS(&back_buffer));
    g_pd3dDevice->CreateRenderTargetView(back_buffer, nullptr, &g_mainRenderTargetView);
    back_buffer->Release();
}

void CleanupRenderTarget()
{
    if (g_mainRenderTargetView)
    {
        g_mainRenderTargetView->Release();
        g_mainRenderTargetView = nullptr;
    }
}

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (msg == WM_NCCALCSIZE && wParam)
        return 0;
    if (msg == WM_NCACTIVATE)
        return TRUE;

    if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam))
        return true;

    switch (msg)
    {
    case WM_NCHITTEST:
    {
        const POINT pt = {
            static_cast<LONG>(static_cast<SHORT>(LOWORD(lParam))),
            static_cast<LONG>(static_cast<SHORT>(HIWORD(lParam)))
        };
        RECT rc = {};
        GetWindowRect(hWnd, &rc);
        const int border = 8;
        const bool left = pt.x >= rc.left && pt.x < rc.left + border;
        const bool right = pt.x <= rc.right && pt.x > rc.right - border;
        const bool top = pt.y >= rc.top && pt.y < rc.top + border;
        const bool bottom = pt.y <= rc.bottom && pt.y > rc.bottom - border;
        if (top && left) return HTTOPLEFT;
        if (top && right) return HTTOPRIGHT;
        if (bottom && left) return HTBOTTOMLEFT;
        if (bottom && right) return HTBOTTOMRIGHT;
        if (left) return HTLEFT;
        if (right) return HTRIGHT;
        if (top) return HTTOP;
        if (bottom) return HTBOTTOM;
        return HTCLIENT;
    }
    case WM_GETMINMAXINFO:
    {
        MINMAXINFO* info = reinterpret_cast<MINMAXINFO*>(lParam);
        HMONITOR monitor = MonitorFromWindow(hWnd, MONITOR_DEFAULTTONEAREST);
        MONITORINFO monitor_info = {};
        monitor_info.cbSize = sizeof(monitor_info);
        if (GetMonitorInfoW(monitor, &monitor_info))
        {
            const RECT work = monitor_info.rcWork;
            const RECT monitor_rect = monitor_info.rcMonitor;
            info->ptMaxPosition.x = work.left - monitor_rect.left;
            info->ptMaxPosition.y = work.top - monitor_rect.top;
            info->ptMaxSize.x = work.right - work.left;
            info->ptMaxSize.y = work.bottom - work.top;
        }
        return 0;
    }
    case WM_SIZE:
        if (wParam == SIZE_MINIMIZED)
            return 0;
        g_ResizeWidth = static_cast<UINT>(LOWORD(lParam));
        g_ResizeHeight = static_cast<UINT>(HIWORD(lParam));
        return 0;
    case WM_DROPFILES:
    {
        HDROP drop = reinterpret_cast<HDROP>(wParam);
        wchar_t path[MAX_PATH] = {};
        if (DragQueryFileW(drop, 0, path, IM_ARRAYSIZE(path)) > 0)
        {
            std::string utf8 = WideToUtf8(path);
            std::lock_guard<std::mutex> lock(g_drop_path_mutex);
            g_pending_drop_path = utf8;
        }
        DragFinish(drop);
        return 0;
    }
    case WM_SYSCOMMAND:
        if ((wParam & 0xfff0) == SC_KEYMENU)
            return 0;
        break;
    case WM_DESTROY:
        ::PostQuitMessage(0);
        return 0;
    }
    return ::DefWindowProcW(hWnd, msg, wParam, lParam);
}
