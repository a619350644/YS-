/**
 * @file EtwSpoof.h
 * @brief ETW 事件抑制 — 隐藏受保护进程的行为特征
 * @author yewilliam
 * @date 2026/04/01
 *
 * === 方案 E: Hook EtwEventEnabled (取代 Hook EtwWrite) ===
 *
 * 原理:
 *   内核 ETW Provider 在调用 EtwWrite 前，会先调用 EtwEventEnabled
 *   检查该事件是否有 Consumer 在监听:
 *
 *     if (EtwEventEnabled(RegHandle, &EventDesc)) {
 *         EtwWrite(RegHandle, &EventDesc, ...);
 *     }
 *
 *   如果 EtwEventEnabled 返回 FALSE，EtwWrite 根本不会被调用，
 *   事件从未生成 → EventsLost 不增加 → ACE 无法感知。
 *
 * 为什么比 Hook EtwWrite 更好:
 *   1. 签名简单: 只有 2 个参数 (RCX, RDX)，纯寄存器传参，零风险
 *   2. 返回值简单: BOOLEAN (TRUE/FALSE)，不是 NTSTATUS
 *   3. 调用频率更低: 很多 Provider 未启用，EtwEventEnabled 直接返回 FALSE
 *   4. 不触发 EtwpEventWriteFull: 事件从未进入写入路径，消除 BSOD 根因
 *   5. 调用链浅: 不会进入 EtwWriteEx → EtwpEventWriteFull 深层调用链，
 *      SuspendedHook 恢复时序窗口极小
 *
 * 敏感 Provider GUID:
 *   Microsoft-Windows-Kernel-Memory  {D1D93EF7-E1F2-4F45-9943-03D245FE6C00}
 *   Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
 *   Microsoft-Windows-Kernel-File    {EDD08927-9CC4-4E65-B970-C2560FB5C289}
 */

#pragma once
#include <ntifs.h>
#include <evntprov.h>     // 提供 EVENT_DESCRIPTOR, PEVENT_DESCRIPTOR, REGHANDLE 类型定义
#include "Hook.h"
#include "Hide.h"

#ifdef __cplusplus
extern "C" {
#endif


    /* ========================================================================
     *  ETW 类型说明
     *
     *  以下类型已由 WDK <evntprov.h> 定义，此处不再重复:
     *    EVENT_DESCRIPTOR / PEVENT_DESCRIPTOR
     *    REGHANDLE (ULONGLONG)
     *
     *  EtwEventEnabled 原型:
     *    BOOLEAN EtwEventEnabled(
     *        _In_ REGHANDLE          RegHandle,        // 寄存器 RCX
     *        _In_ PCEVENT_DESCRIPTOR EventDescriptor   // 寄存器 RDX
     *    );
     *    返回 TRUE 表示有 Consumer 监听此事件，FALSE 表示无人监听。
     * ======================================================================== */


     /* ========================================================================
      *  敏感 Provider GUID — 需要过滤的事件来源
      * ======================================================================== */

#define ETW_SENSITIVE_PROVIDER_COUNT  3

      // {D1D93EF7-E1F2-4F45-9943-03D245FE6C00} Microsoft-Windows-Kernel-Memory
    static const GUID ETW_GUID_KERNEL_MEMORY = {
        0xD1D93EF7, 0xE1F2, 0x4F45,
        { 0x99, 0x43, 0x03, 0xD2, 0x45, 0xFE, 0x6C, 0x00 }
    };

    // {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716} Microsoft-Windows-Kernel-Process
    static const GUID ETW_GUID_KERNEL_PROCESS = {
        0x22FB2CD6, 0x0E7B, 0x422B,
        { 0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16 }
    };

    // {EDD08927-9CC4-4E65-B970-C2560FB5C289} Microsoft-Windows-Kernel-File
    static const GUID ETW_GUID_KERNEL_FILE = {
        0xEDD08927, 0x9CC4, 0x4E65,
        { 0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89 }
    };


    /* ========================================================================
     *  ETW_REG_ENTRY — 内核 Provider 注册表项 (逆向结构)
     *
     *  EtwEventEnabled(RegHandle, ...) 中 RegHandle 编码方式与 EtwWrite 相同:
     *    Entry = (PETW_REG_ENTRY)(RegHandle & ~0xF)
     *    Provider GUID 在 Entry->GuidEntry->Guid
     * ======================================================================== */
    typedef struct _ETW_GUID_ENTRY {
        LIST_ENTRY  GuidList;   // +0x00
        LONG        RefCount;   // +0x10
        ULONG       Reserved;   // +0x14
        GUID        Guid;       // +0x18 ← 目标字段
    } ETW_GUID_ENTRY, * PETW_GUID_ENTRY;

    typedef struct _ETW_REG_ENTRY {
        LIST_ENTRY      RegList;        // +0x00
        PETW_GUID_ENTRY GuidEntry;      // +0x10 ← 读取 Provider GUID
    } ETW_REG_ENTRY, * PETW_REG_ENTRY;


    /* ========================================================================
     *  EtwSpoof 全局状态
     * ======================================================================== */

    extern REGHANDLE g_SensitiveRegHandles[ETW_SENSITIVE_PROVIDER_COUNT * 4];
    extern volatile LONG g_SensitiveRegHandleCount;
    extern volatile BOOLEAN g_EtwSpoofEnabled;


    /* ========================================================================
     *  函数声明
     * ======================================================================== */

    VOID EtwSpoofInit();
    BOOLEAN IsSensitiveEtwProvider(REGHANDLE RegHandle);
    PVOID ScanForEtwEventEnabled();
    VOID LinkEtwTrampolineAddress();

    /**
     * @brief EtwEventEnabled Fake 函数 — 对受保护进程的敏感事件返回 FALSE
     *
     * 签名与 ntoskrnl!EtwEventEnabled 完全一致 (2 参数):
     *   RCX = RegHandle
     *   RDX = EventDescriptor
     *   返回 BOOLEAN: TRUE=事件启用, FALSE=事件未启用(抑制)
     *
     * 注意: Hook 槽位仍复用 HOOK_EtwWrite 枚举值，避免修改 Hook.h
     */
    BOOLEAN NTAPI Fake_EtwEventEnabled(
        REGHANDLE          RegHandle,
        PCEVENT_DESCRIPTOR EventDescriptor);


#ifdef __cplusplus
}
#endif