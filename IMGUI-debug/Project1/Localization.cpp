#include "Localization.h"

const Text& Tr(Language language)
{
    static const Text en = {
        "Light Debug Tool", "File", "View", "Debug", "Tools", "Settings",
        "Attach Process", "Open Dump", "Exit", "Run", "Pause", "Step Into", "Step Over", "Breakpoint",
        "Memory Scan", "Pointer Scan", "Module Dump", "Language", "English", "Simplified Chinese", "Traditional Chinese",
        "Processes", "Memory Map", "Scan", "Watch", "Hex View", "Disassembly", "Modules", "Registers", "Threads", "Windows / HWND", "Dump", "MCP Server", "Script", "Plugins", "Log",
        "PID", "Arch", "Name", "Path", "State", "Attach", "Refresh", "Detached", "Click Refresh to enumerate processes",
        "Base", "End", "Size", "Protect", "Type", "Module", "Enum Regions", "Value / AOB", "First Scan", "Next Scan",
        "Read", "Write", "Go", "Suspend", "Resume", "Enum Windows", "Show", "Hide", "Set Title",
        "HWND is an identifier. Edits support title, style, position, z-order and visibility.",
        "Dump Region", "Dump Module", "Dump Process", "Endpoint", "Start", "Stop",
        "Ready: UI skeleton loaded.", "Use only on owned or explicitly authorized targets.",
        "Attach Debug", "Detach Debug", "Debug Status", "Debug Events", "active", "inactive"
    };
    static const Text zh_cn = {
        "Light 调试工具", "文件", "视图", "调试", "工具", "设置",
        "附加进程", "打开 Dump", "退出", "运行", "暂停", "步入", "步过", "断点",
        "内存扫描", "指针扫描", "模块 Dump", "语言", "English", "中文简体", "中文繁体",
        "进程", "内存映射", "扫描", "监视", "十六进制", "反汇编", "模块", "寄存器", "线程", "窗口 / HWND", "Dump", "MCP 服务", "脚本", "插件", "日志",
        "PID", "架构", "名称", "路径", "状态", "附加", "刷新", "未附加", "点击刷新枚举进程",
        "基址", "结束", "大小", "保护", "类型", "模块", "枚举区域", "数值 / AOB", "首次扫描", "再次扫描",
        "读取", "写入", "跳转", "挂起", "恢复", "枚举窗口", "显示", "隐藏", "设置标题",
        "HWND 是窗口标识符；支持修改标题、样式、位置、置顶和可见性。",
        "Dump 区域", "Dump 模块", "Dump 进程", "端点", "启动", "停止",
        "就绪：工具界面骨架已加载。", "仅用于自有或明确授权的目标。",
        "附加调试", "脱离调试", "调试状态", "调试事件", "活动", "未活动"
    };
    static const Text zh_tw = {
        "Light 偵錯工具", "檔案", "檢視", "偵錯", "工具", "設定",
        "附加行程", "開啟 Dump", "結束", "執行", "暫停", "步入", "步過", "中斷點",
        "記憶體掃描", "指標掃描", "模組 Dump", "語言", "English", "中文簡體", "中文繁體",
        "行程", "記憶體映射", "掃描", "監視", "十六進位", "反組譯", "模組", "暫存器", "執行緒", "視窗 / HWND", "Dump", "MCP 服務", "腳本", "外掛", "日誌",
        "PID", "架構", "名稱", "路徑", "狀態", "附加", "重新整理", "未附加", "點擊重新整理列舉行程",
        "基址", "結束", "大小", "保護", "類型", "模組", "列舉區域", "數值 / AOB", "首次掃描", "再次掃描",
        "讀取", "寫入", "跳轉", "暫停執行緒", "恢復", "列舉視窗", "顯示", "隱藏", "設定標題",
        "HWND 是視窗識別碼；支援修改標題、樣式、位置、置頂與可見性。",
        "Dump 區域", "Dump 模組", "Dump 行程", "端點", "啟動", "停止",
        "就緒：工具介面骨架已載入。", "僅用於自有或明確授權的目標。",
        "附加偵錯", "脫離偵錯", "偵錯狀態", "偵錯事件", "作用中", "未作用"
    };

    if (language == Language::English)
        return en;
    if (language == Language::TraditionalChinese)
        return zh_tw;
    return zh_cn;
}

const char* UiText(Language language, const char* en, const char* zh_cn, const char* zh_tw)
{
    if (language == Language::English)
        return en;
    if (language == Language::TraditionalChinese)
        return zh_tw;
    return zh_cn;
}
