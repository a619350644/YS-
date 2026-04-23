/**
 * @file SvmLog.h
 * @brief SVM 日志系统 - 内核环形缓冲区 + R3 IOCTL 通信
 * @author yewilliam
 * @date 2026/03/21
 *
 * DEBUG 模式:   SvmDebugPrint → DbgPrint (本地内核调试输出)
 * Release 模式: SvmDebugPrint → 环形缓冲区 → R3 通过 IOCTL 轮询读取
 *
 * 此头文件同时在 R0 (驱动) 和 R3 (Qt程序) 中使用,
 * 提供共享的 IOCTL 码和数据结构定义。
 */

#pragma once

/* ------------------------------------------------------------------
 * 共享常量 (R0 + R3)
 * ------------------------------------------------------------------ */

/** @brief 读取日志的 IOCTL 码 (0x840, 避开已用的 0x810-0x838) */
#define IOCTL_SVM_READ_LOG  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x840, METHOD_BUFFERED, FILE_ANY_ACCESS)

/** @brief 环形缓冲区中单条日志最大长度 (含 '\0') */
#define SVM_LOG_ENTRY_SIZE      512

/** @brief 环形缓冲区条目数量 (2的幂方便取模) */
#define SVM_LOG_RING_COUNT      256

/** @brief R3 单次 IOCTL 最大读取的输出缓冲区大小 */
#define SVM_LOG_READ_BUF_SIZE   (SVM_LOG_ENTRY_SIZE * 64)


/* ------------------------------------------------------------------
 * R0 专用 (内核驱动端)
 * ------------------------------------------------------------------ */
#ifdef _KERNEL_MODE

#include <ntifs.h>
#include <stdarg.h>

/**
 * @brief 日志环形缓冲区结构体
 *
 * 无锁单生产者(SvmDebugPrint)多消费者(IOCTL读取)设计:
 *   - WriteIndex 用 InterlockedIncrement 原子递增
 *   - ReadIndex  在 IOCTL 处理中串行推进
 *   - 缓冲区满时旧日志被覆盖 (环形语义)
 */
typedef struct _SVM_LOG_RING_BUFFER {
    volatile LONG WriteIndex;                                   ///< 下一个写入位置 (原子递增)
    volatile LONG ReadIndex;                                    ///< 下一个读取位置
    CHAR Entries[SVM_LOG_RING_COUNT][SVM_LOG_ENTRY_SIZE];       ///< 日志条目数组
} SVM_LOG_RING_BUFFER, *PSVM_LOG_RING_BUFFER;

/** @brief 全局日志环形缓冲区指针 (在 SvmLog.cpp 中定义) */
extern PSVM_LOG_RING_BUFFER g_SvmLogRing;

/**
 * @brief 初始化日志系统 — 分配环形缓冲区
 * @return STATUS_SUCCESS 或 STATUS_INSUFFICIENT_RESOURCES
 */
NTSTATUS SvmLogInit(VOID);

/**
 * @brief 释放日志系统资源
 */
VOID SvmLogFree(VOID);

/**
 * @brief 向环形缓冲区写入一条日志 (格式化)
 * @param Format - printf 格式字符串
 * @note 线程安全, 可在 <= DISPATCH_LEVEL 调用
 */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID SvmLogWrite(_In_z_ _Printf_format_string_ PCSTR Format, ...);

/**
 * @brief IOCTL 处理: 从环形缓冲区读取所有未读日志, 拼接后写入输出缓冲区
 * @param OutBuffer   - IOCTL 输出缓冲区
 * @param OutBufSize  - 输出缓冲区大小 (字节)
 * @param BytesWritten - [out] 实际写入字节数
 * @return STATUS_SUCCESS (即使无日志也返回成功, BytesWritten=0)
 */
NTSTATUS SvmLogRead(PVOID OutBuffer, ULONG OutBufSize, PULONG BytesWritten);

#endif /* _KERNEL_MODE */
