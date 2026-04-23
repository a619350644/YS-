# SvmDebug

**[English](#english) | [中文简体](#中文简体)**

---

## English

### Overview

SvmDebug is a kernel-mode hypervisor framework built on **AMD-SVM (Secure Virtual Machine)** and **NPT (Nested Page Tables)** technology. It operates at Ring -1, below the operating system kernel, providing transparent process protection, stealth debugging, and deep kernel interception capabilities invisible to user-mode and kernel-mode inspection tools.

The project is designed for **debugging VMP/anti-cheat protected processes** without triggering detection mechanisms.

---

### Architecture

```
┌─────────────────────────────────────────────────────┐
│                  User Mode (Ring 3)                 │
│         Hello Engine / Cheat Engine (CE)            │
└────────────────────────┬────────────────────────────┘
                         │ IOCTL
┌────────────────────────▼────────────────────────────┐
│               Kernel Mode (Ring 0)                  │
│    DBKKernel.sys ──── SvmBridge ──── SvmDebug.sys   │
└────────────────────────┬────────────────────────────┘
                         │ VMEXIT / Hypercall
┌────────────────────────▼────────────────────────────┐
│              Hypervisor (Ring -1)                   │
│         AMD-SVM + NPT Hook VMEXIT Handler           │
└─────────────────────────────────────────────────────┘
```

---

### Module Overview

| Module | File | Description |
|--------|------|-------------|
| **SVM Core** | `SVM.cpp/h` | AMD-SVM VMEXIT dispatcher, VMCB initialization, per-CPU vCPU context management |
| **NPT** | `NPT.cpp/h` | Nested page table construction, 4-level page hierarchy, large page splitting |
| **Hook Framework** | `Hook.cpp/h` | NPT-based kernel function hooking, FakePage/TrampolinePage generation, HDE64 instruction decoder |
| **Process Protection** | `Hide.cpp/h` | Protected PID/HWND management, access control, process disguise |
| **Deep Hooks** | `DeepHook.cpp/h` | Pattern-scanning engine for undocumented NT internals (PspInsertThread, KiInsertQueueApc, etc.) |
| **Shadow Debugger** | `DebugApi.cpp/h` | Custom debug object pool, shadow debug port, hardware/software breakpoint system |
| **ETW Suppression** | `EtwSpoof.cpp/h` | Hook EtwEventEnabled to suppress sensitive ETW providers for protected processes |
| **HV Memory** | `HvMemory.cpp/h` | Secure R3↔R0↔VMM memory read/write channel via CPUID hypercalls |
| **HV Map Slot** | `HvMapSlot.cpp/h` | Per-CPU physical memory mapping slots, PTE-based fast-path page access |
| **Driver Main** | `DrvMain.cpp` | WDM driver entry, IOCTL dispatch, multi-core SVM initialization |

---

### Key Features

#### Process Protection
- Hooks **40+ kernel functions** via NPT hardware interception (no SSDT patching)
- Protects target processes from `NtOpenProcess`, `NtReadVirtualMemory`, `NtQueryInformationProcess`, etc.
- Hides windows from `NtUserFindWindowEx`, `NtUserBuildHwndList`, `ValidateHwnd`
- Strips `ObCallback`-based handle permissions via `ObReferenceObjectByHandle`

#### Stealth Debugging
- **Shadow Debug Port**: maintains internal `g_DebugProcessList` instead of writing `EPROCESS.DebugPort`, so anti-cheat reads `DebugPort = NULL`
- Custom `Hvm_DebugObject` pool — not discoverable via standard object enumeration
- Hardware breakpoints (DR0–DR3) set via CPUID hypercall at Ring -1
- INT3 software breakpoints hidden via NPT Execute/Read page separation

#### Anti-Detection
- **CPUID spoofing**: clears `ECX.HypervisorPresent` (bit 31) on leaf 1; returns zero for ACE VMM probe leaf `0x41414160`
- **ETW suppression** (v5.0.1): hooks `EtwEventEnabled` upstream of `EtwWrite` — events never generated, `EventsLost` counter unchanged
- **Network interception** (v5.0.1): hooks `NtDeviceIoControlFile` to silently drop AFD send operations from target process (`IOCTL_AFD_SEND 0x1201F`), blocking anti-cheat telemetry uploads
- EtwSpoof dynamically caches sensitive provider GUIDs (Kernel-Memory, Kernel-Process, Kernel-File)

#### Memory Access
- Batch scatter-gather physical memory read via CPUID hypercall (`CPUID_HV_BATCH_READ 0x41414151`)
- Layered mapping: fast path via page-table walk + safe path via `MmMapIoSpace` for user-mode pages
- Per-CPU 8-slot `HvMapSlot` pool for lock-free concurrent access across 32 cores

---

### Hook List (v5.0.1)

<details>
<summary>Click to expand full hook list</summary>

**SSDT / ntdll syscalls**
- `NtQuerySystemInformation` — filter process/handle lists
- `NtOpenProcess` — block handle acquisition for protected processes
- `NtQueryInformationProcess` — hide debug port, hide process details
- `NtQueryVirtualMemory` — block memory layout probing
- `NtDuplicateObject` — prevent indirect handle access
- `NtGetNextProcess` / `NtGetNextThread` — skip protected processes in enumeration
- `NtReadVirtualMemory` — return zeros (stealth, not denied)
- `NtWriteVirtualMemory` — block writes to protected processes
- `NtProtectVirtualMemory` — block permission changes
- `NtTerminateProcess` — prevent killing protected processes
- `NtCreateThreadEx` — block remote thread injection
- `NtSuspendThread` / `NtResumeThread` — block thread freeze
- `NtGetContextThread` — scrub DR0–DR7 hardware breakpoints
- `NtSetContextThread` — block RIP/register tampering
- `NtQueryInformationThread` / `NtSetInformationThread` — hide thread details

**Kernel Exports**
- `PsLookupProcessByProcessId` / `PsLookupThreadByThreadId`
- `ObReferenceObjectByHandle` — trim GrantedAccess
- `MmCopyVirtualMemory` — block cross-process kernel copy
- `KeStackAttachProcess`

**Win32k (SSSDT)**
- `NtUserFindWindowEx`, `NtUserWindowFromPoint`, `NtUserBuildHwndList`, `ValidateHwnd`

**Debug API**
- `NtCreateDebugObject`, `NtDebugActiveProcess`, `NtWaitForDebugEvent`, `NtDebugContinue`, `NtRemoveProcessDebug`

**Deep Kernel (Pattern-scanned)**
- `PspInsertThread`, `PspCallThreadNotifyRoutines`, `KiInsertQueueApc`
- `ObfDereferenceObject`, `ObfDereferenceObjectWithTag`, `ObReferenceObjectByHandleWithTag`
- `MmGetPhysicalAddress`, `MmMapIoSpace`

**ETW & Network**
- `EtwEventEnabled` — suppress ETW events for protected processes
- `NtDeviceIoControlFile` — block AFD send (anti-cheat telemetry)

</details>

---

### Requirements

- **CPU**: AMD processor with SVM (AMD-V) and NPT support
- **OS**: Windows 10 / Windows 11 x64
- **Build**: Visual Studio 2022 + WDK (Windows Driver Kit)
- **Boot**: Test signing enabled (`bcdedit /set testsigning on`) or EV code signing certificate

---

### Version History

| Version | Changes |
|---------|---------|
| **V5.0.1** | ETW event suppression (EtwSpoof), network interception (NtDeviceIoControlFile/AFD), CPUID ACE probe fix, full Chinese comment localization |
| **V4.3.2** | Fix process attach order (SetDebuggedPid before AttachProcess), BSOD 0x139 fix (CR register handling, RSP compensation) |
| **V4.x** | NPT hook framework, shadow debug port, batch memory read, deep kernel hooks |

---

### Disclaimer

This project is intended for **security research, reverse engineering, and game client debugging** in controlled environments. Do not use on systems or games without explicit authorization.

---

## 中文简体

### 概述

SvmDebug 是一个基于 **AMD-SVM（安全虚拟机）** 和 **NPT（嵌套页表）** 技术构建的内核态 Hypervisor 框架。它运行在 Ring -1 层，位于操作系统内核之下，能够透明地提供进程保护、隐蔽调试和深度内核拦截能力，对用户态和内核态的检测工具完全不可见。

本项目主要用于**调试 VMP/反作弊保护的进程**，同时规避检测机制。

---

### 架构图

```
┌─────────────────────────────────────────────────────┐
│                 用户态（Ring 3）                     │
│         Hello Engine / Cheat Engine (CE)            │
└────────────────────────┬────────────────────────────┘
                         │ IOCTL
┌────────────────────────▼────────────────────────────┐
│                内核态（Ring 0）                      │
│    DBKKernel.sys ──── SvmBridge ──── SvmDebug.sys   │
└────────────────────────┬────────────────────────────┘
                         │ VMEXIT / 超级调用
┌────────────────────────▼────────────────────────────┐
│              Hypervisor（Ring -1）                   │
│         AMD-SVM + NPT Hook VMEXIT 处理器            │
└─────────────────────────────────────────────────────┘
```

---

### 模块概览

| 模块 | 文件 | 描述 |
|------|------|------|
| **SVM 核心** | `SVM.cpp/h` | AMD-SVM VMEXIT 分派器、VMCB 初始化、每核 vCPU 上下文管理 |
| **嵌套页表** | `NPT.cpp/h` | 嵌套页表构建、4 级页层次结构、大页拆分 |
| **Hook 框架** | `Hook.cpp/h` | 基于 NPT 的内核函数 Hook、FakePage/TrampolinePage 生成、HDE64 指令解码器 |
| **进程保护** | `Hide.cpp/h` | 受保护 PID/HWND 管理、访问控制、进程伪装 |
| **深度 Hook** | `DeepHook.cpp/h` | 针对未导出 NT 内部函数的特征码扫描引擎（PspInsertThread、KiInsertQueueApc 等） |
| **影子调试器** | `DebugApi.cpp/h` | 自定义调试对象池、影子调试端口、硬件/软件断点系统 |
| **ETW 抑制** | `EtwSpoof.cpp/h` | Hook EtwEventEnabled，阻止受保护进程触发敏感 ETW 事件 |
| **HV 内存** | `HvMemory.cpp/h` | 通过 CPUID 超级调用实现安全的 R3↔R0↔VMM 内存读写通道 |
| **HV 映射槽** | `HvMapSlot.cpp/h` | 每核物理内存映射槽，基于 PTE 的快速路径页面访问 |
| **驱动入口** | `DrvMain.cpp` | WDM 驱动入口、IOCTL 分派、多核 SVM 初始化 |

---

### 主要特性

#### 进程保护
- 通过 NPT 硬件拦截 Hook **40+ 个内核函数**（无需 SSDT 补丁）
- 保护目标进程免受 `NtOpenProcess`、`NtReadVirtualMemory`、`NtQueryInformationProcess` 等调用影响
- 对 `NtUserFindWindowEx`、`NtUserBuildHwndList`、`ValidateHwnd` 实现窗口隐藏
- 通过 `ObReferenceObjectByHandle` 剥离 `ObCallback` 授权的句柄权限

#### 隐蔽调试
- **影子调试端口**：维护内部 `g_DebugProcessList`，不写入 `EPROCESS.DebugPort`，反作弊读取 `DebugPort` 结果为 NULL
- 自定义 `Hvm_DebugObject` 对象池，无法通过标准对象枚举发现
- 硬件断点（DR0–DR3）通过 Ring -1 层 CPUID 超级调用设置
- INT3 软件断点通过 NPT 执行/读写页分离实现透明替换

#### 反检测
- **CPUID 伪造**：清除 leaf 1 的 `ECX.HypervisorPresent`（第 31 位）；对 ACE VMM 探测 leaf `0x41414160` 返回全零
- **ETW 抑制**（v5.0.1）：在 `EtwWrite` 上游 Hook `EtwEventEnabled`，事件从未生成，`EventsLost` 计数器保持不变
- **网络拦截**（v5.0.1）：Hook `NtDeviceIoControlFile`，对目标进程的 AFD 发送请求（`IOCTL_AFD_SEND 0x1201F`）静默丢弃，阻断反作弊遥测数据上传
- EtwSpoof 动态缓存敏感 Provider GUID（Kernel-Memory、Kernel-Process、Kernel-File）

#### 内存访问
- 通过 CPUID 超级调用实现批量分散-聚集物理内存读取（`CPUID_HV_BATCH_READ 0x41414151`）
- 分层映射策略：快速路径（页表遍历）+ 安全路径（`MmMapIoSpace` 处理用户态页面）
- 每核 8 槽 `HvMapSlot` 池，支持 32 核并发无锁访问

---

### Hook 列表（v5.0.1）

<details>
<summary>点击展开完整 Hook 列表</summary>

**SSDT / ntdll 系统调用**
- `NtQuerySystemInformation` — 过滤进程/句柄列表
- `NtOpenProcess` — 阻止获取受保护进程句柄
- `NtQueryInformationProcess` — 隐藏调试端口及进程详情
- `NtQueryVirtualMemory` — 阻止探测内存布局
- `NtDuplicateObject` — 阻止间接句柄访问
- `NtGetNextProcess` / `NtGetNextThread` — 枚举时跳过受保护进程
- `NtReadVirtualMemory` — 返回全零（隐蔽，而非拒绝）
- `NtWriteVirtualMemory` — 阻止向受保护进程写入
- `NtProtectVirtualMemory` — 阻止修改内存属性
- `NtTerminateProcess` — 阻止杀死受保护进程
- `NtCreateThreadEx` — 阻止远程线程注入
- `NtSuspendThread` / `NtResumeThread` — 阻止线程冻结
- `NtGetContextThread` — 擦除 DR0–DR7 硬件断点
- `NtSetContextThread` — 阻止 RIP/寄存器篡改
- `NtQueryInformationThread` / `NtSetInformationThread` — 隐藏线程详情

**内核导出函数**
- `PsLookupProcessByProcessId` / `PsLookupThreadByThreadId`
- `ObReferenceObjectByHandle` — 裁剪 GrantedAccess 权限
- `MmCopyVirtualMemory` — 阻止内核跨进程内存复制
- `KeStackAttachProcess`

**Win32k（SSSDT）**
- `NtUserFindWindowEx`、`NtUserWindowFromPoint`、`NtUserBuildHwndList`、`ValidateHwnd`

**调试 API**
- `NtCreateDebugObject`、`NtDebugActiveProcess`、`NtWaitForDebugEvent`、`NtDebugContinue`、`NtRemoveProcessDebug`

**深度内核（特征码扫描定位）**
- `PspInsertThread`、`PspCallThreadNotifyRoutines`、`KiInsertQueueApc`
- `ObfDereferenceObject`、`ObfDereferenceObjectWithTag`、`ObReferenceObjectByHandleWithTag`
- `MmGetPhysicalAddress`、`MmMapIoSpace`

**ETW 与网络**
- `EtwEventEnabled` — 抑制受保护进程的 ETW 事件
- `NtDeviceIoControlFile` — 阻断 AFD 发包（反作弊遥测）

</details>

---

### 环境要求

- **CPU**：支持 SVM（AMD-V）和 NPT 的 AMD 处理器
- **操作系统**：Windows 10 / Windows 11 x64
- **构建工具**：Visual Studio 2022 + WDK（Windows 驱动工具包）
- **启动配置**：启用测试签名（`bcdedit /set testsigning on`）或 EV 代码签名证书

---

### 版本历史

| 版本 | 更新内容 |
|------|---------|
| **V5.0.1** | ETW 事件抑制（EtwSpoof）、网络拦截（NtDeviceIoControlFile/AFD）、CPUID ACE 探测修复、全项目注释中文化 |
| **V4.3.2** | 修复进程附加顺序（SetDebuggedPid 先于 AttachProcess），修复 BSOD 0x139（CR 寄存器处理、RSP 补偿） |
| **V4.x** | NPT Hook 框架、影子调试端口、批量内存读取、深度内核 Hook |

---

### 免责声明

本项目仅供**安全研究、逆向工程和游戏客户端调试**在受控环境中使用。请勿在未经明确授权的系统或游戏上使用。
