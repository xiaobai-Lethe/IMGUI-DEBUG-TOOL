<div align="center">

# IMGUI-DEBUG-TOOL (LightDebugTool)

**Lightweight Windows DirectX 11 + Dear ImGui Docking Debugger with C Plugin API & MCP Command Bridge**

**English** | [简体中文](README.zh-CN.md)

[![Platform Windows](https://img.shields.io/badge/Platform-Windows-0078D6?logo=windows&logoColor=white)](IMGUI-debug/)
[![C++](https://img.shields.io/badge/Language-C%2B%2B-00599C?logo=cplusplus&logoColor=white)](IMGUI-debug/Project1/)
[![DirectX 11 + ImGui](https://img.shields.io/badge/UI-DirectX%2011%20%2B%20ImGui%20Docking-4F46E5)](imgui-docking/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

</div>

---

## Overview

**IMGUI-DEBUG-TOOL** (`LightDebugTool`) is a lightweight native Windows debugging and inspection tool built with **C++**, **DirectX 11**, and **Dear ImGui (docking branch)**. It features a clean C ABI plugin architecture and built-in localization support.

---

## Key Features

- **Native DX11 + Dear ImGui Docking UI**: Fast, dockable multi-window debugging workspace with minimal overhead.
- **Extensible C Plugin ABI (`LDT_PLUGIN_API_VERSION = 1`)**:
  - Lifecycle callbacks (`LdtPluginInitFn` / `LdtPluginShutdownFn`)
  - Structured debug events (`ATTACH`, `DETACH`, `BREAKPOINT_HIT`, `SCAN_COMPLETE`) via `LdtPluginEvent`
  - Host logging (`log_utf8`) and **MCP command execution bridge** (`run_mcp_command_utf8`) defined in [`LightDebugToolPlugin.h`](IMGUI-debug/Project1/LightDebugToolPlugin.h)
- **Built-in Localization**: Multi-language UI string support (`Localization.h` / `Localization.cpp`).

---

## Project Layout

```text
IMGUI-DEBUG-TOOL/
├── IMGUI-debug/
│   ├── Project1.slnx                      # Visual Studio solution
│   ├── Project1/
│   │   ├── main.cpp                       # DX11 + ImGui host & debugger UI
│   │   ├── LightDebugToolPlugin.h         # Native C plugin SDK & MCP bridge header
│   │   ├── Localization.h / .cpp          # UI localization module
│   │   └── Project1.vcxproj               # MSVC project file
│   └── scripts/                           # Helper scripts
└── imgui-docking/                         # Dear ImGui docking branch
```

---

## Building (Windows / MSVC)

1. Open `IMGUI-debug/Project1.slnx` (or `IMGUI-debug/Project1/Project1.vcxproj`) in **Visual Studio 2022+** with the **Desktop development with C++** workload.
2. Select `x64` / `Release` (or `Debug`) and build the solution.

---

## License

Licensed under the [MIT License](LICENSE).
