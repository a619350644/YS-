/**
 * @file HvMemory.h
 * @brief 超级调用内存操作头文件 - 通信结构体与接口声明
 * @author yewilliam
 * @date 2026/03/16
 */

#pragma once
#include <ntifs.h>
#include "Common.h"

/* ========================================================================
 *  超级监视器内存读写接口 *   *  架构说明: *  CE (R3) -> IOCTL -> 驱动 (R0) -> CPUID 超级调用 -> VMM (Host) *  VMM 遍历目标进程 CR3 页表, 执行物理内存拷贝 *  ACE 对此完全不可见 - 无系统调用, 无内核 API 调用
 * ======================================================================== */

// 内存操作的 CPUID 叶号
#define CPUID_HV_MEMORY_OP          0x41414150

// 子命令 (通过 ECX 传入)
#define HV_MEM_OP_READ              0x01
#define HV_MEM_OP_WRITE             0x02
#define HV_MEM_OP_GET_MODULE_BASE   0x03
#define HV_MEM_OP_GET_PEB           0x04

// R3 通信所用的 IOCTL 码
#define IOCTL_HV_READ_MEMORY   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x810, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_HV_WRITE_MEMORY  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x811, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_HV_GET_MODULE    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x812, METHOD_BUFFERED, FILE_ANY_ACCESS)

// R3 <-> R0 内存操作通信结构体
typedef struct _HV_MEMORY_REQUEST {
    ULONG64 TargetPid;         // 目标进程 PID
    ULONG64 Address;           // 目标进程中的虚拟地址
    ULONG64 Size;              // 读写字节数
    ULONG64 BufferAddress;     // 调用方的用户态缓冲区地址
} HV_MEMORY_REQUEST, * PHV_MEMORY_REQUEST;

// 通过共享内存传递给 VMM 的内部结构体
// (由于 CPUID 只有 4 个寄存器, 改用共享页面传递)
typedef struct _HV_RW_CONTEXT {
    ULONG64 TargetCr3;        // 目标进程的 CR3
    ULONG64 SourceVa;         // 目标进程中待读取(或写入)的 VA
    ULONG64 DestPa;           // 内核缓冲区的物理地址
    ULONG64 Size;             // 传输字节数
    ULONG64 IsWrite;          // 0 = 读, 1 = 写
    volatile LONG Status;     // 结果: 0 = 成功, 负数 = 错误
} HV_RW_CONTEXT, * PHV_RW_CONTEXT;

// 前向声明
typedef struct _VCPU_CONTEXT VCPU_CONTEXT, * PVCPU_CONTEXT;

// VMM 层函数 (在 VMEXIT 期间的 Host 上下文中运行)
VOID HvHandleMemoryOp(PVCPU_CONTEXT vpData);

// 驱动层函数 (在 Guest 上下文的 PASSIVE_LEVEL 下运行)
NTSTATUS HvReadProcessMemory(ULONG64 TargetPid, PVOID Address, PVOID Buffer, SIZE_T Size);
NTSTATUS HvWriteProcessMemory(ULONG64 TargetPid, PVOID Address, PVOID Buffer, SIZE_T Size);

// 共享上下文页 (分配一次, 用于与 VMM 通信)
extern PHV_RW_CONTEXT g_HvSharedContext;
extern ULONG64 g_HvSharedContextPa;

NTSTATUS HvInitSharedContext();
VOID HvFreeSharedContext();

/* DebugApi VMM 侧页表地址转换导出函数 */
ULONG64 TranslateGuestVaToPa_Ext(ULONG64 GuestCr3, ULONG64 GuestVa);
