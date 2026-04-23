/**
 * @file EtwSpoof.cpp
 * @brief ETW 事件抑制实现 (方案 E: Hook EtwEventEnabled)
 * @author yewilliam
 * @date 2026/04/01
 *
 */

#include "EtwSpoof.h"
#include "DeepHook.h"
#include "SvmLog.h"

 /* ========================================================================
  *  EtwEventEnabled 函数指针 typedef
  *
  *  BOOLEAN NTAPI EtwEventEnabled(
  *      REGHANDLE          RegHandle,        // 寄存器 RCX
  *      PCEVENT_DESCRIPTOR EventDescriptor   // 寄存器 RDX
  *  );
  * ======================================================================== */

typedef BOOLEAN(NTAPI* FnEtwEventEnabled)(
    REGHANDLE          RegHandle,
    PCEVENT_DESCRIPTOR EventDescriptor);

/** @brief 指向原始 EtwEventEnabled 的 Trampoline */
static FnEtwEventEnabled g_OrigEtwEventEnabled = NULL;

/** Trampoline 地址 (供外部引用, 兼容旧命名) */
ULONG64 g_Trampoline_EtwWrite = 0;


/* ========================================================================
 *  全局状态
 * ======================================================================== */

REGHANDLE       g_SensitiveRegHandles[ETW_SENSITIVE_PROVIDER_COUNT * 4] = { 0 };
volatile LONG   g_SensitiveRegHandleCount = 0;
volatile BOOLEAN g_EtwSpoofEnabled = FALSE;


/* ========================================================================
 *  EtwEventEnabled 地址获取
 * ======================================================================== */

PVOID ScanForEtwEventEnabled()
{
    UNICODE_STRING funcName;
    RtlInitUnicodeString(&funcName, L"EtwEventEnabled");
    PVOID addr = MmGetSystemRoutineAddress(&funcName);
    if (!addr) {
        SvmDebugPrint("[EtwSpoof] ScanForEtwEventEnabled: MmGetSystemRoutineAddress failed\n");
    }
    return addr;
}


/* ========================================================================
 *  敏感 Provider 检测 (与旧版相同, 无变化)
 * ======================================================================== */

static PETW_REG_ENTRY DecodeRegHandle(REGHANDLE h)
{
    return (PETW_REG_ENTRY)(h & ~(ULONGLONG)0xF);
}

static BOOLEAN SafeReadGuid(PETW_GUID_ENTRY GuidEntry, GUID* OutGuid)
{
    __try {
        RtlCopyMemory(OutGuid, &GuidEntry->Guid, sizeof(GUID));
        return TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
}

static BOOLEAN IsRegHandleCached(REGHANDLE RegHandle, LONG MaxCount)
{
    ULONGLONG aligned = RegHandle & ~(ULONGLONG)0xF;
    for (LONG i = 0; i < MaxCount; i++) {
        if ((g_SensitiveRegHandles[i] & ~(ULONGLONG)0xF) == aligned) {
            return TRUE;
        }
    }
    return FALSE;
}

BOOLEAN IsSensitiveEtwProvider(REGHANDLE RegHandle)
{
    if (!RegHandle) return FALSE;

    // ── 快速路径: 缓存命中 ──
    LONG count = InterlockedCompareExchange(&g_SensitiveRegHandleCount, 0, 0);
    if (IsRegHandleCached(RegHandle, count)) {
        return TRUE;
    }

    // ── 慢速路径: 实时解析 GUID ──
    PETW_REG_ENTRY entry = DecodeRegHandle(RegHandle);
    if (!entry) return FALSE;

    __try {
        PETW_GUID_ENTRY guidEntry = entry->GuidEntry;
        if (!guidEntry) return FALSE;

        GUID g = { 0 };
        if (!SafeReadGuid(guidEntry, &g)) return FALSE;

        if (RtlEqualMemory(&g, &ETW_GUID_KERNEL_MEMORY, sizeof(GUID)) ||
            RtlEqualMemory(&g, &ETW_GUID_KERNEL_PROCESS, sizeof(GUID)) ||
            RtlEqualMemory(&g, &ETW_GUID_KERNEL_FILE, sizeof(GUID)))
        {
            LONG idx = InterlockedIncrement(&g_SensitiveRegHandleCount) - 1;
            if (idx < (LONG)(ETW_SENSITIVE_PROVIDER_COUNT * 4)) {
                if (IsRegHandleCached(RegHandle, idx)) {
                    InterlockedDecrement(&g_SensitiveRegHandleCount);
                }
                else {
                    g_SensitiveRegHandles[idx] = RegHandle;
                    SvmDebugPrint("[EtwSpoof] Cached sensitive RegHandle=0x%llX\n", RegHandle);
                }
            }
            else {
                InterlockedDecrement(&g_SensitiveRegHandleCount);
            }
            return TRUE;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }

    return FALSE;
}


/* ========================================================================
 *  初始化
 * ======================================================================== */

VOID EtwSpoofInit()
{
    PVOID etwFunc = ScanForEtwEventEnabled();
    if (etwFunc) {
        SvmDebugPrint("[EtwSpoof] EtwEventEnabled @ 0x%p  (will be hooked via NPT)\n", etwFunc);
    }
    else {
        SvmDebugPrint("[EtwSpoof] WARNING: EtwEventEnabled not found\n");
        return;
    }

    SvmDebugPrint("[EtwSpoof] Init done (方案E: EtwEventEnabled), dynamic provider caching active\n");
    g_EtwSpoofEnabled = TRUE;
}


/* ========================================================================
 *  核心: Fake_EtwEventEnabled
 *
 *
 *  逻辑:
 *    1. 快速路径: g_EtwSpoofEnabled==FALSE → 透传
 *    2. 快速路径: 调用者不是受保护进程 → 透传
 *    3. 快速路径: Provider 不是敏感 Provider → 透传
 *    4. 抑制路径: 返回 FALSE → 调用者跳过 EtwWrite → 事件从未生成
 *
 *  性能:
 *    步骤 1-2 只需几十纳秒 (变量读取 + PID 查表)
 *    只有受保护进程 + 敏感 Provider 的组合才走到步骤 3-4
 * ======================================================================== */

BOOLEAN NTAPI Fake_EtwEventEnabled(
    REGHANDLE          RegHandle,
    PCEVENT_DESCRIPTOR EventDescriptor)
{
    // ── 快速路径: 功能未启用 ──
    if (!g_EtwSpoofEnabled || !g_OrigEtwEventEnabled) {
        goto passthrough;
    }

    {
        ULONG callerPid = HandleToUlong(PsGetCurrentProcessId());

        // ── 快速路径: 非受保护进程 ──
        if (!IsProtectedPid((HANDLE)(ULONG_PTR)callerPid)) {
            goto passthrough;
        }

        // ── 慢速路径: 检查是否为敏感 Provider ──
        if (!IsSensitiveEtwProvider(RegHandle)) {
            goto passthrough;
        }

        // ── 抑制路径: 返回 FALSE, 调用者将跳过 EtwWrite ──
        SvmDebugPrint("[EtwSpoof] Suppressed ETW event: PID=%lu EventId=%u\n",
            callerPid,
            EventDescriptor ? EventDescriptor->Id : 0);

        return FALSE;
    }

passthrough:
    return g_OrigEtwEventEnabled(RegHandle, EventDescriptor);
}


/* ========================================================================
 *  Trampoline 地址链接
 * ======================================================================== */

VOID LinkEtwTrampolineAddress()
{
    extern NPT_HOOK_CONTEXT g_HookList[];

    /* 注意: 槽位仍然是 HOOK_EtwWrite, 只是目标函数变了 */
    PVOID trampoline = g_HookList[HOOK_EtwWrite].TrampolinePage;
    if (trampoline) {
        g_Trampoline_EtwWrite = (ULONG64)trampoline;
        g_OrigEtwEventEnabled = (FnEtwEventEnabled)trampoline;
        SvmDebugPrint("[EtwSpoof] EtwEventEnabled trampoline linked @ 0x%p\n", trampoline);
    }
    else {
        SvmDebugPrint("[EtwSpoof] WARNING: EtwEventEnabled trampoline not ready\n");
    }
}