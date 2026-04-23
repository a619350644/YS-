/**
 * @file HvBatchRead_Guest.c
 * @brief Guest 侧批量散射读取实现 (DBKKernel 项目)
 *
 * ═══════════════════════════════════════════════════════════════════════
 * 添加到 DBKKernel 项目。需要在以下地方集成:
 *
 * 1. IOPLDispatcher.h 添加:
 *    #define IOCTL_CE_BATCH_READ CTL_CODE(IOCTL_UNKNOWN_BASE, 0x0860,
 *            METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
 *
 * 2. IOPLDispatcher.c 的 DispatchIoctl switch 中添加:
 *    case IOCTL_CE_BATCH_READ:
 *        ntStatus = HvBatchRead_HandleIoctl(Irp, ...);
 *        break;
 *
 * 3. HvBridge_Init() 后调用 HvBatchRead_Init()
 * 4. HvBridge_Cleanup() 前调用 HvBatchRead_Cleanup()
 * ═══════════════════════════════════════════════════════════════════════
 */

#include "HvBatchRead.h"
#include "HvMemBridge.h"
#include <intrin.h>

 /* CPUID leaf for batch read VMEXIT */
#ifndef CPUID_HV_BATCH_READ
#define CPUID_HV_BATCH_READ  0x41414151
#endif

/* [BUG FIX] ASM helper: sets RBX = context PA before CPUID
 * __cpuidex does NOT set RBX, causing VMM to read garbage context PA.
 * See dbkfunca.asm for implementation. */
extern void HvCpuidWithRbx(int leaf, int subleaf, UINT64 rbxValue, int* regs);

/* 前向声明 */
void HvBatchRead_Cleanup(void);

/* ========================================================================
 * 全局状态
 * ======================================================================== */

static PHV_BATCH_CONTEXT g_BatchContext = NULL;
static ULONG64           g_BatchContextPa = 0;
static BOOLEAN           g_BatchInitialized = FALSE;

/* 预分配散射表 (避免每次扫描时分配) */
static PHV_SCATTER_ENTRY g_ScatterTable = NULL;
static ULONG64           g_ScatterTablePa = 0;

/* 预分配输出缓冲区 (物理连续, 最大 4MB) */
static PVOID   g_OutputBuffer = NULL;
static ULONG64 g_OutputBufferPa = 0;
static ULONG32 g_OutputBufferSize = 0;

/* 同步锁 (一次只能有一个批量读取操作) */
static FAST_MUTEX g_BatchMutex;

/* ========================================================================
 * 初始化 / 清理
 * ======================================================================== */

 /**
  * @brief 初始化批量读取引擎
  *
  * 预分配所有物理连续缓冲区, 避免扫描时的内存分配开销。
  * 预分配大小:
  *   BatchContext: 1 PAGE = 4KB
  *   ScatterTable: 512 × 24 = ~12KB → 4 pages = 16KB
  *   OutputBuffer: 2MB (可配置)
  */
NTSTATUS HvBatchRead_Init(void)
{
    PHYSICAL_ADDRESS highAddr;
    highAddr.QuadPart = ~0ULL;

    if (g_BatchInitialized) return STATUS_SUCCESS;

    ExInitializeFastMutex(&g_BatchMutex);

    /* 1. BatchContext */
    g_BatchContext = (PHV_BATCH_CONTEXT)MmAllocateContiguousMemory(PAGE_SIZE, highAddr);
    if (!g_BatchContext) goto fail;
    RtlZeroMemory(g_BatchContext, PAGE_SIZE);
    g_BatchContextPa = MmGetPhysicalAddress(g_BatchContext).QuadPart;

    /* 2. ScatterTable (512 entries x 24 bytes = 12KB, 分配 16KB 对齐) */
    g_ScatterTable = (PHV_SCATTER_ENTRY)MmAllocateContiguousMemory(
        HV_BATCH_MAX_ENTRIES * sizeof(HV_SCATTER_ENTRY), highAddr);
    if (!g_ScatterTable) goto fail;
    RtlZeroMemory(g_ScatterTable, HV_BATCH_MAX_ENTRIES * sizeof(HV_SCATTER_ENTRY));
    g_ScatterTablePa = MmGetPhysicalAddress(g_ScatterTable).QuadPart;

    /* 3. OutputBuffer (预分配 2MB, 平衡内存占用和批量大小) */
    g_OutputBufferSize = 2 * 1024 * 1024;
    g_OutputBuffer = MmAllocateContiguousMemory(g_OutputBufferSize, highAddr);
    if (!g_OutputBuffer) goto fail;
    g_OutputBufferPa = MmGetPhysicalAddress(g_OutputBuffer).QuadPart;

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[BatchRead] Init OK: ctx=0x%llX scatter=0x%llX output=0x%llX (%uKB)\n",
        g_BatchContextPa, g_ScatterTablePa, g_OutputBufferPa,
        g_OutputBufferSize / 1024);

    g_BatchInitialized = TRUE;
    return STATUS_SUCCESS;

fail:
    HvBatchRead_Cleanup();
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[BatchRead] Init FAILED: insufficient contiguous memory\n");
    return STATUS_INSUFFICIENT_RESOURCES;
}

void HvBatchRead_Cleanup(void)
{
    g_BatchInitialized = FALSE;
    KeMemoryBarrier();

    ExAcquireFastMutex(&g_BatchMutex);

    if (g_OutputBuffer) { MmFreeContiguousMemory(g_OutputBuffer);  g_OutputBuffer = NULL; }
    if (g_ScatterTable) { MmFreeContiguousMemory(g_ScatterTable);  g_ScatterTable = NULL; }
    if (g_BatchContext) { MmFreeContiguousMemory(g_BatchContext);  g_BatchContext = NULL; }

    ExReleaseFastMutex(&g_BatchMutex);
}

/* ========================================================================
 * 获取进程 CR3
 * ======================================================================== */

static ULONG64 BatchGetCr3(ULONG64 pid)
{
    PEPROCESS proc = NULL;
    ULONG64 cr3;

    if (!NT_SUCCESS(PsLookupProcessByProcessId(
        (PVOID)(UINT_PTR)pid, &proc)) || !proc)
        return 0;

    cr3 = *(PULONG64)((PUCHAR)proc + 0x28) & 0x000FFFFFFFFFF000ULL;

    ObDereferenceObject(proc);
    return cr3;
}

#ifndef MM_COPY_MEMORY_PHYSICAL
#define MM_COPY_MEMORY_PHYSICAL 0x1
#endif

#ifndef _MM_COPY_ADDRESS_DEFINED
#define _MM_COPY_ADDRESS_DEFINED
typedef union _MM_COPY_ADDRESS {
    PVOID            VirtualAddress;
    PHYSICAL_ADDRESS PhysicalAddress;
} MM_COPY_ADDRESS, * PMMCOPY_ADDRESS;
#endif

/* ========================================================================
 * [FIX-v41] MmCopyMemory physical read helpers
 * KeStackAttachProcess broken by NPT Hook -> use pure physical reads
 * ======================================================================== */

NTKERNELAPI NTSTATUS MmCopyMemory(
    PVOID TargetAddress, MM_COPY_ADDRESS SourceAddress,
    SIZE_T NumberOfBytes, ULONG Flags, PSIZE_T NumberOfBytesTransferred);


static UINT64 BatchTranslateVa(UINT64 cr3, UINT64 va)
{
    UINT64 indices[4];
    UINT64 tablePA = cr3 & 0x000FFFFFFFFFF000ULL;
    int i;

    indices[0] = (va >> 39) & 0x1FF;
    indices[1] = (va >> 30) & 0x1FF;
    indices[2] = (va >> 21) & 0x1FF;
    indices[3] = (va >> 12) & 0x1FF;

    for (i = 0; i < 4; i++) {
        MM_COPY_ADDRESS src;
        UINT64 entry = 0;
        SIZE_T got = 0;

        src.PhysicalAddress.QuadPart = (LONGLONG)(tablePA + indices[i] * 8);
        if (!NT_SUCCESS(MmCopyMemory(&entry, src, 8, MM_COPY_MEMORY_PHYSICAL, &got)) || got < 8)
            return 0;
        if (!(entry & 1)) return 0;
        if (i == 1 && (entry & 0x80)) return (entry & 0x000FFFFFC0000000ULL) | (va & 0x3FFFFFFF);
        if (i == 2 && (entry & 0x80)) return (entry & 0x000FFFFFFFE00000ULL) | (va & 0x1FFFFF);
        tablePA = entry & 0x000FFFFFFFFFF000ULL;
    }
    return tablePA | (va & 0xFFF);
}

static BOOLEAN BatchReadPhys(UINT64 pa, PVOID buf, SIZE_T len)
{
    MM_COPY_ADDRESS src;
    SIZE_T got = 0;
    src.PhysicalAddress.QuadPart = (LONGLONG)pa;
    return NT_SUCCESS(MmCopyMemory(buf, src, len, MM_COPY_MEMORY_PHYSICAL, &got)) && got == len;
}

/* ========================================================================
 * DoBatchRead [FIX-v41]
 * Removed KeStackAttachProcess + CPUID (broken by NPT Hook)
 * Now: kernel handle ZwReadVirtualMemory page-in + physical page walk
 * ======================================================================== */
static NTSTATUS DoBatchRead(
    ULONG64          pid,
    PBATCH_READ_ENTRY entries,
    ULONG32          count,
    PVOID            output,
    ULONG32          outputSize,
    PULONG32         pSuccess)
{
    ULONG64 cr3;
    ULONG32 totalDataSize = 0;
    ULONG32 successCount = 0;
    PUCHAR outBuf = (PUCHAR)output;

    *pSuccess = 0;

    if (!g_BatchInitialized)
        return STATUS_DEVICE_NOT_READY;

    if (count == 0 || count > HV_BATCH_MAX_ENTRIES) return STATUS_INVALID_PARAMETER;

    for (ULONG32 i = 0; i < count; i++) {
        if (entries[i].Size == 0 || entries[i].Size > PAGE_SIZE)
            return STATUS_INVALID_PARAMETER;
        totalDataSize += entries[i].Size;
    }
    if (totalDataSize > outputSize)
        return STATUS_BUFFER_TOO_SMALL;

    __try { RtlZeroMemory(output, totalDataSize); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return STATUS_ACCESS_VIOLATION; }

    cr3 = BatchGetCr3(pid);
    if (!cr3) return STATUS_NOT_FOUND;

    /* [v41] Page-in via kernel handle + ZwReadVirtualMemory */
    {
        PEPROCESS touchProc = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId(
            (HANDLE)(UINT_PTR)pid, &touchProc)) && touchProc)
        {
            HANDLE kh = NULL;
            NTSTATUS khSt = ObOpenObjectByPointer(
                touchProc, OBJ_KERNEL_HANDLE, NULL,
                PROCESS_VM_READ, *PsProcessType, KernelMode, &kh);
            ObDereferenceObject(touchProc);
            if (NT_SUCCESS(khSt) && kh) {
                /* Resolve ZwReadVirtualMemory dynamically */
                typedef NTSTATUS(NTAPI* fn_ZwRVM)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
                static fn_ZwRVM s_pZwRVM = NULL;
                static BOOLEAN  s_resolved = FALSE;
                if (!s_resolved) {
                    UNICODE_STRING fnName;
                    RtlInitUnicodeString(&fnName, L"ZwReadVirtualMemory");
                    s_pZwRVM = (fn_ZwRVM)MmGetSystemRoutineAddress(&fnName);
                    s_resolved = TRUE;
                }
                if (s_pZwRVM) {
                    for (ULONG32 i = 0; i < count; i++) {
                        UCHAR dummyByte;
                        SIZE_T retLen;
                        UINT64 pgVa;
                        UINT64 endAddr = entries[i].Address + entries[i].Size;
                        for (pgVa = entries[i].Address & ~0xFFFULL;
                            pgVa < endAddr; pgVa += 0x1000)
                        {
                            s_pZwRVM(kh, (PVOID)(ULONG_PTR)pgVa,
                                &dummyByte, 1, &retLen);
                        }
                    }
                }
                ZwClose(kh);
            }
        }
    }

    /* Physical page walk + MmCopyMemory read */
    {
        ULONG32 outOff = 0;
        static volatile LONG s_v41Diag = 0;

        for (ULONG32 i = 0; i < count; i++) {
            UINT64 addr = entries[i].Address;
            ULONG32 size = entries[i].Size;
            ULONG32 done = 0;
            BOOLEAN entryOk = TRUE;

            while (done < size) {
                UINT64 curVa = addr + done;
                ULONG32 pageOff = (ULONG32)(curVa & 0xFFF);
                ULONG32 chunk = 0x1000 - pageOff;
                if (chunk > size - done) chunk = size - done;

                {
                    UINT64 pa = BatchTranslateVa(cr3, curVa);
                    if (pa) {
                        if (!BatchReadPhys(pa, outBuf + outOff + done, chunk))
                            entryOk = FALSE;
                    }
                    else {
                        entryOk = FALSE;
                    }
                }
                done += chunk;
            }

            if (entryOk) successCount++;

            {
                LONG hit = InterlockedIncrement(&s_v41Diag);
                if (hit <= 10) {
                    ULONG32 d0 = 0;
                    if (size >= 4) d0 = *(PULONG32)(outBuf + outOff);
                    DbgPrint("[v41-BATCH] pid=%llu addr=0x%llX size=%u data=%08X ok=%d (hit#%ld)\n",
                        pid, addr, size, d0, (int)entryOk, hit);
                }
            }

            outOff += size;
        }
    }

    *pSuccess = successCount;
    return STATUS_SUCCESS;
}

/* ========================================================================
 * 单次读取 — 供 IOCTL_CE_READMEMORY 使用
 *
 * [FIX-v34] 完全移除 KeStackAttachProcess 路径 (NPT Hook 破坏上下文切换)
 * 改用 MmCopyVirtualMemory (内部自己处理进程上下文, 不受 NPT hook 影响)
 * ======================================================================== */

 /* MmCopyVirtualMemory 声明 */
NTSYSAPI NTSTATUS NTAPI MmCopyVirtualMemory(
    PEPROCESS SourceProcess, PVOID SourceAddress,
    PEPROCESS TargetProcess, PVOID TargetAddress,
    SIZE_T BufferSize, KPROCESSOR_MODE PreviousMode,
    PSIZE_T ReturnSize
);

BOOLEAN HvBatchRead_SingleRead(ULONG64 pid, ULONG64 address, PVOID output, ULONG32 size)
{
    PEPROCESS proc = NULL;
    BOOLEAN ok = FALSE;
    SIZE_T copied = 0;
    NTSTATUS st;

    /* [DIAG] 确认此版本正在运行 */
    {
        static volatile LONG s_v34Once = 0;
        LONG n = InterlockedIncrement(&s_v34Once);
        if (n <= 10) {
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                "[BatchRead-v34] SingleRead ENTER: pid=%llu addr=0x%llX size=%u (hit#%ld)\n",
                pid, address, size, n);
        }
    }

    if (size == 0 || !output)
        return FALSE;

    if (!g_BatchInitialized)
        HvBatchRead_Init();

    st = PsLookupProcessByProcessId((HANDLE)(UINT_PTR)pid, &proc);
    if (!NT_SUCCESS(st) || !proc) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "[BatchRead-v34] PsLookup FAILED: pid=%llu status=0x%X\n", pid, st);
        return FALSE;
    }

    st = MmCopyVirtualMemory(
        proc, (PVOID)(ULONG_PTR)address,
        PsGetCurrentProcess(), output,
        (SIZE_T)size, KernelMode, &copied);

    ObDereferenceObject(proc);

    if (NT_SUCCESS(st) && copied > 0) {
        ok = TRUE;
    }
    else {
        /* [DIAG] 打印失败详情 */
        {
            static volatile LONG s_failOnce = 0;
            LONG n = InterlockedIncrement(&s_failOnce);
            if (n <= 10) {
                DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                    "[BatchRead-v34] MmCopy FAILED: pid=%llu addr=0x%llX st=0x%X copied=%llu (hit#%ld)\n",
                    pid, address, st, (ULONG64)copied, n);
            }
        }
        RtlZeroMemory(output, size);
    }

    return ok;
}


/* ========================================================================
 * IOCTL 处理器
 * ======================================================================== */

NTSTATUS HvBatchRead_Dispatch(
    PVOID       SystemBuffer,
    ULONG       InputLength,
    ULONG       OutputLength,
    PULONG_PTR  BytesReturned)
{
    NTSTATUS status;
    PBATCH_READ_INPUT inp;
    PBATCH_READ_ENTRY entries;
    ULONG32 count;
    ULONG32 headerSize;
    ULONG32 totalDataSize;
    ULONG32 successCount = 0;

    *BytesReturned = 0;

    if (!g_BatchInitialized) {
        NTSTATUS initSt = HvBatchRead_Init();
        if (!NT_SUCCESS(initSt))
            return initSt;
    }

    if (!SystemBuffer)
        return STATUS_INVALID_PARAMETER;

    if (InputLength < sizeof(BATCH_READ_INPUT))
        return STATUS_BUFFER_TOO_SMALL;

    inp = (PBATCH_READ_INPUT)SystemBuffer;
    count = inp->Count;

    if (count == 0 || count > HV_BATCH_MAX_ENTRIES)
        return STATUS_INVALID_PARAMETER;

    headerSize = sizeof(BATCH_READ_INPUT);
    if (InputLength < headerSize + count * sizeof(BATCH_READ_ENTRY))
        return STATUS_BUFFER_TOO_SMALL;

    entries = (PBATCH_READ_ENTRY)((PUCHAR)SystemBuffer + headerSize);

    totalDataSize = 0;
    for (ULONG32 i = 0; i < count; i++) {
        if (entries[i].Size > PAGE_SIZE) return STATUS_INVALID_PARAMETER;
        totalDataSize += entries[i].Size;
    }

    if (OutputLength < sizeof(BATCH_READ_OUTPUT) + totalDataSize)
        return STATUS_BUFFER_TOO_SMALL;

    ExAcquireFastMutex(&g_BatchMutex);

    status = DoBatchRead(
        inp->ProcessID,
        entries,
        count,
        (PUCHAR)SystemBuffer + sizeof(BATCH_READ_OUTPUT),
        OutputLength - sizeof(BATCH_READ_OUTPUT),
        &successCount);

    ExReleaseFastMutex(&g_BatchMutex);

    if (NT_SUCCESS(status)) {
        PBATCH_READ_OUTPUT outp = (PBATCH_READ_OUTPUT)SystemBuffer;
        outp->SuccessCount = successCount;
        outp->TotalSize = totalDataSize;
        *BytesReturned = sizeof(BATCH_READ_OUTPUT) + totalDataSize;
    }

    return status;
}