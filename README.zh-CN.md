<div align="center">

# IMGUI-DEBUG-TOOL (LightDebugTool)

**基于 Windows DirectX 11 + Dear ImGui Docking 的轻量级调试工具（支持原生 C 插件 ABI 与 MCP 命令桥接）**

[English](README.md) | **简体中文**

[![Platform Windows](https://img.shields.io/badge/Platform-Windows-0078D6?logo=windows&logoColor=white)](IMGUI-debug/)
[![C++](https://img.shields.io/badge/Language-C%2B%2B-00599C?logo=cplusplus&logoColor=white)](IMGUI-debug/Project1/)
[![DirectX 11 + ImGui](https://img.shields.io/badge/UI-DirectX%2011%20%2B%20ImGui%20Docking-4F46E5)](imgui-docking/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

</div>

---

## 项目简介

**IMGUI-DEBUG-TOOL**（`LightDebugTool`）是一款面向 Windows 平台的轻量级原生调试与分析工具，采用 **C++ + DirectX 11 + Dear ImGui Docking** 构建，内置多语言本地化与可扩展的原生插件接口。

---

## 核心特性

- **原生 DX11 + ImGui Docking 界面**：低开销、多面板自由停靠的实时调试工作台。
- **原生 C 插件扩展接口（`LDT_PLUGIN_API_VERSION = 1`）**：
  - 完整的插件生命周期（`LdtPluginInitFn` / `LdtPluginShutdownFn`）；
  - 支持 `ATTACH`、`DETACH`、`BREAKPOINT_HIT`、`SCAN_COMPLETE` 等调试事件回调；
  - 在 [`LightDebugToolPlugin.h`](IMGUI-debug/Project1/LightDebugToolPlugin.h) 中暴露宿主日志 `log_utf8` 与 **MCP 命令调用桥接** `run_mcp_command_utf8`。
- **多语言本地化**：通过 `Localization.h / Localization.cpp` 管理界面文案。

---

## 构建说明（Windows / Visual Studio）

1. 使用 **Visual Studio 2022+**（安装「使用 C++ 的桌面开发」工作负载）打开 `IMGUI-debug/Project1.slnx` 或 `IMGUI-debug/Project1/Project1.vcxproj`。
2. 选择 `x64` 平台并构建运行即可。

---

## 开源协议

本项目采用 [MIT License](LICENSE) 开源。
