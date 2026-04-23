// UnloadSvmDebug.h
// SvmDebug 控制器公共接口
// 对应 UnloadSvmDebug.cpp 中的核心功能
// 注意：使用前请确保以管理员身份运行，并启用必要特权

#pragma once

#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <userenv.h>   // 需链接 userenv.lib

// ------------------------------------------------------------------
// 常量定义
// ------------------------------------------------------------------
#define SVM_DEVICE_PATH         L"\\\\.\\SvmDebug"
#define SVM_SERVICE_NAME        L"SvmDebug"
#define YESHEN_SERVICE_NAME     L"yeshen"
#define CPUID_HV_VENDOR         0x40000000

#define IOCTL_SVM_PROTECT_PID    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x820, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SVM_CLEAR_ALL      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x823, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SVM_ELEVATE_PID    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x828, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SVM_UNELEVATE_PID  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x829, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DBG_REGISTER_DEBUGGER  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x830, METHOD_BUFFERED, FILE_ANY_ACCESS)

// 日志读取 IOCTL (与驱动端 SvmLog.h 中定义保持一致)
#define IOCTL_SVM_READ_LOG       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x840, METHOD_BUFFERED, FILE_ANY_ACCESS)

// R3 单次读取日志的缓冲区大小
#define SVM_LOG_READ_BUF_SIZE    (512 * 64)

// ------------------------------------------------------------------
// 数据结构
// ------------------------------------------------------------------
typedef struct _PROTECT_INFO {
    ULONG64 Pid;
    WCHAR   ProcessName[260];
} PROTECT_INFO, *PPROTECT_INFO;

// ------------------------------------------------------------------
// 函数声明
// ------------------------------------------------------------------
#ifdef __cplusplus
extern "C" {
#endif

// 检测 Hypervisor 是否存在
BOOL IsHypervisorPresent(void);

// 检测 SvmDebug 设备是否可用
BOOL IsDeviceAvailable(void);

// 发送 IOCTL（不输出详细日志）
BOOL SendIoctl(DWORD code, PVOID inBuf, DWORD inSize);

// 发送 IOCTL 并打印详细日志（name 用于标识操作）
BOOL SendIoctlVerbose(DWORD code, PVOID inBuf, DWORD inSize, const char* name);

// 通过进程名获取 PID
DWORD GetProcessIdByName(const wchar_t* processName);

// 交互式输入 PID（控制台专用，GUI 不使用）
DWORD InputPid(void);

// 启用指定特权（如 SE_ASSIGNPRIMARYTOKEN_NAME）
BOOL EnablePrivilege(LPCWSTR privilegeName);

// 以 SYSTEM 账户启动进程（通过 winlogon.exe 令牌）
BOOL CreateProcessAsSystem(LPCWSTR lpCommandLine, LPPROCESS_INFORMATION lpProcessInformation);

// 终止指定进程名的所有实例
void KillProcessByName(const wchar_t* processName);

// 停止并删除服务（不等待完成）
void TryStopService(LPCWSTR serviceName);

// 加载 SvmDebug 驱动
BOOL LoadDriver(void);

// 卸载驱动（含 yeshen 等）
BOOL UnloadDriver(void);

// 升权：让目标进程绕过 ACE 句柄降权
void ElevateForDebug(void);

// 降权：移除升权
void UnelevateProcess(void);

// 清除所有保护和升权
void ClearAll(void);

// 测试升权效果（控制台输出）
void TestElevation(void);

// 显示 SVM 状态
void ShowStatus(void);

// 保护指定进程（通过 InputPid 交互）
void ProtectProcess(void);

// 启动 CE（yeshen.vmp.exe）并以 SYSTEM 权限自动保护
void LaunchAndProtectCE(void);

/**
 * @brief 从驱动环形缓冲区读取日志
 * @param [out] outBuf  - 接收日志的缓冲区 (UTF-8 文本, '\0' 结尾)
 * @param [in]  bufSize - 缓冲区大小 (建议 SVM_LOG_READ_BUF_SIZE)
 * @return 实际读取的字节数, 0 表示无新日志, -1 表示设备不可用
 */
int ReadDriverLog(char* outBuf, DWORD bufSize);

#ifdef __cplusplus
}
#endif
