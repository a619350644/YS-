#define _SAL_DISABLED 1
#define __SAL_H_FORCE_INCLUDED
#define _SAL_NO_SAL
// Controller.cpp
// 编译：cl.exe Controller.cpp /Fe:Controller.exe /O2 /EHsc
//
// SvmDebug 控制器
// 功能：加载驱动 / 卸载驱动(含yeshen) / 查看SVM状态 / 进程保护 / 句柄升权降权

#include "UnloadSvmDebug.h"
#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <intrin.h>
#include <userenv.h>  // CreateEnvironmentBlock / DestroyEnvironmentBlock

#pragma comment(lib, "userenv.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ntdll.lib")

#define SVM_DEVICE_PATH    L"\\\\.\\SvmDebug"
#define SVM_SERVICE_NAME   L"SvmDebug"
#define YESHEN_SERVICE_NAME L"yeshen"
#define CPUID_HV_VENDOR    0x40000000

#define IOCTL_SVM_PROTECT_PID    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x820, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SVM_CLEAR_ALL      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x823, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SVM_ELEVATE_PID    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x828, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SVM_UNELEVATE_PID  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x829, METHOD_BUFFERED, FILE_ANY_ACCESS)



BOOL IsHypervisorPresent()
{
    int regs[4] = { 0 };
    __cpuid(regs, CPUID_HV_VENDOR);
    char vendor[13] = { 0 };
    memcpy(vendor, &regs[1], 4);
    memcpy(vendor + 4, &regs[2], 4);
    memcpy(vendor + 8, &regs[3], 4);
    return (strcmp(vendor, "VtDebugView ") == 0);
}

BOOL IsDeviceAvailable()
{
    HANDLE h = CreateFileW(SVM_DEVICE_PATH, GENERIC_READ | GENERIC_WRITE,
                           0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    CloseHandle(h);
    return TRUE;
}

BOOL SendIoctl(DWORD code, PVOID inBuf, DWORD inSize)
{
    HANDLE hDevice = CreateFileW(SVM_DEVICE_PATH, GENERIC_READ | GENERIC_WRITE,
                                 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hDevice == INVALID_HANDLE_VALUE) {
        printf("[-] Cannot open device (err=%lu)\n", GetLastError());
        return FALSE;
    }
    DWORD br = 0;
    BOOL ok = DeviceIoControl(hDevice, code, inBuf, inSize, NULL, 0, &br, NULL);
    CloseHandle(hDevice);
    return ok;
}

BOOL SendIoctlVerbose(DWORD code, PVOID inBuf, DWORD inSize, const char* name)
{
    HANDLE hDevice = CreateFileW(SVM_DEVICE_PATH, GENERIC_READ | GENERIC_WRITE,
                                 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hDevice == INVALID_HANDLE_VALUE) {
        printf("  [FAIL] %s: Cannot open device (err=%lu)\n", name, GetLastError());
        return FALSE;
    }
    DWORD br = 0;
    BOOL ok = DeviceIoControl(hDevice, code, inBuf, inSize, NULL, 0, &br, NULL);
    CloseHandle(hDevice);
    if (ok)
        printf("  [OK]   %s (IOCTL=0x%08X)\n", name, code);
    else
        printf("  [FAIL] %s (IOCTL=0x%08X, err=%lu)\n", name, code, GetLastError());
    return ok;
}

DWORD GetProcessIdByName(const wchar_t* processName)
{
    PROCESSENTRY32W pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32W);
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) return 0;
    DWORD result = 0;
    if (Process32FirstW(hSnapshot, &pe32)) {
        do {
            if (_wcsicmp(pe32.szExeFile, processName) == 0) {
                result = pe32.th32ProcessID;
                break;
            }
        } while (Process32NextW(hSnapshot, &pe32));
    }
    CloseHandle(hSnapshot);
    return result;
}

DWORD InputPid(void)
{
    printf("  1 - By PID\n");
    printf("  2 - By process name\n");
    printf("Choice: ");

    int c = getchar();
    while (getchar() != '\n');

    DWORD pid = 0;

    if (c == '1') {
        printf("PID: ");
        scanf_s("%lu", &pid);
        while (getchar() != '\n');
    }
    else if (c == '2') {
        printf("Name: ");
        wchar_t name[260] = { 0 };
        wscanf_s(L"%259s", name, 260);
        while (getwchar() != L'\n');
        pid = GetProcessIdByName(name);
        if (!pid) { printf("[-] Not found.\n"); return 0; }
        printf("[+] %ws -> PID %lu\n", name, pid);
    }
    else {
        printf("[-] Invalid.\n");
    }
    return pid;
}

BOOL EnablePrivilege(LPCWSTR privilegeName)
{
    HANDLE hToken;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken))
        return FALSE;

    TOKEN_PRIVILEGES tp;
    LUID luid;
    if (!LookupPrivilegeValueW(NULL, privilegeName, &luid)) {
        CloseHandle(hToken);
        return FALSE;
    }

    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    BOOL success = AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL);
    DWORD err = GetLastError();
    CloseHandle(hToken);
    return success && (err == ERROR_SUCCESS);
}

// 以 SYSTEM 账户启动进程（通过 winlogon.exe 令牌）
BOOL CreateProcessAsSystem(LPCWSTR lpCommandLine, LPPROCESS_INFORMATION lpProcessInformation)
{
    // 1. 查找 winlogon.exe 进程
    DWORD winlogonPid = 0;
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe32 = { sizeof(pe32) };
        if (Process32FirstW(hSnapshot, &pe32)) {
            do {
                if (_wcsicmp(pe32.szExeFile, L"winlogon.exe") == 0) {
                    winlogonPid = pe32.th32ProcessID;
                    break;
                }
            } while (Process32NextW(hSnapshot, &pe32));
        }
        CloseHandle(hSnapshot);
    }
    if (winlogonPid == 0) {
        printf("[-] Could not find winlogon.exe\n");
        return FALSE;
    }

    // 2. 打开 winlogon.exe 并获取令牌
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, winlogonPid);
    if (!hProcess) {
        printf("[-] OpenProcess(winlogon) failed: %lu\n", GetLastError());
        return FALSE;
    }

    HANDLE hToken = NULL;
    if (!OpenProcessToken(hProcess, TOKEN_DUPLICATE | TOKEN_QUERY, &hToken)) {
        printf("[-] OpenProcessToken failed: %lu\n", GetLastError());
        CloseHandle(hProcess);
        return FALSE;
    }

    // 3. 复制令牌（主令牌）
    HANDLE hDupToken = NULL;
    if (!DuplicateTokenEx(hToken, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenPrimary, &hDupToken)) {
        printf("[-] DuplicateTokenEx failed: %lu\n", GetLastError());
        CloseHandle(hToken);
        CloseHandle(hProcess);
        return FALSE;
    }

    // 4. 创建环境块（可选）
    LPVOID lpEnvironment = NULL;
    if (!CreateEnvironmentBlock(&lpEnvironment, hDupToken, FALSE)) {
        lpEnvironment = NULL;  // 失败时使用默认环境
    }

    // 5. 配置启动信息（交互式桌面）
    STARTUPINFOW si = { sizeof(si) };
    static wchar_t desktop[] = L"winsta0\\default";
    si.lpDesktop = desktop;

    // 6. 以 SYSTEM 账户创建进程
    size_t cmdLen = wcslen(lpCommandLine) + 1;
    wchar_t* cmdLine = new wchar_t[cmdLen];
    wcscpy_s(cmdLine, cmdLen, lpCommandLine);

    BOOL bResult = CreateProcessAsUserW(
        hDupToken,
        NULL,
        cmdLine,
        NULL,
        NULL,
        FALSE,
        CREATE_UNICODE_ENVIRONMENT,
        lpEnvironment,
        NULL,
        &si,
        lpProcessInformation
        );

    delete[] cmdLine;

    if (!bResult) {
        printf("[-] CreateProcessAsUserW failed: %lu\n", GetLastError());
    }

    if (lpEnvironment) DestroyEnvironmentBlock(lpEnvironment);
    CloseHandle(hDupToken);
    CloseHandle(hToken);
    CloseHandle(hProcess);
    return bResult;
}

void KillProcessByName(const wchar_t* processName)
{
    PROCESSENTRY32W pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32W);
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) return;

    if (Process32FirstW(hSnapshot, &pe32)) {
        do {
            if (_wcsicmp(pe32.szExeFile, processName) == 0) {
                HANDLE hProc = OpenProcess(PROCESS_TERMINATE, FALSE, pe32.th32ProcessID);
                if (hProc) {
                    TerminateProcess(hProc, 0);
                    CloseHandle(hProc);
                    printf("  Killed %ws (PID %lu)\n", processName, pe32.th32ProcessID);
                }
            }
        } while (Process32NextW(hSnapshot, &pe32));
    }
    CloseHandle(hSnapshot);
}

void TryStopService(LPCWSTR serviceName)
{
    SC_HANDLE hSCM = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!hSCM) return;

    SC_HANDLE hService = OpenServiceW(hSCM, serviceName, SERVICE_ALL_ACCESS);
    if (hService) {
        SERVICE_STATUS ss;
        ControlService(hService, SERVICE_CONTROL_STOP, &ss);
        DeleteService(hService);
        CloseServiceHandle(hService);
        printf("  [%ws] stop+delete sent.\n", serviceName);
    }
    else {
        DWORD err = GetLastError();
        if (err == ERROR_SERVICE_DOES_NOT_EXIST)
            printf("  [%ws] not found.\n", serviceName);
    }

    CloseServiceHandle(hSCM);
}

BOOL LoadDriver()
{
    wchar_t sysPath[MAX_PATH] = { 0 };
    GetCurrentDirectoryW(MAX_PATH, sysPath);
    wcscat_s(sysPath, L"\\SvmDebug.sys");

    if (GetFileAttributesW(sysPath) == INVALID_FILE_ATTRIBUTES) {
        printf("[-] SvmDebug.sys not found.\n");
        return FALSE;
    }

    SC_HANDLE hSCM = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!hSCM) { printf("[-] Need admin.\n"); return FALSE; }

    SC_HANDLE hService = OpenServiceW(hSCM, SVM_SERVICE_NAME, SERVICE_ALL_ACCESS);
    if (!hService) {
        hService = CreateServiceW(hSCM, SVM_SERVICE_NAME, SVM_SERVICE_NAME,
                                  SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
                                  SERVICE_ERROR_NORMAL, sysPath, NULL, NULL, NULL, NULL, NULL);
        if (!hService) {
            printf("[-] CreateService failed: %lu\n", GetLastError());
            CloseServiceHandle(hSCM);
            return FALSE;
        }
        printf("[+] Service created.\n");
    }

    if (!StartServiceW(hService, 0, NULL)) {
        DWORD err = GetLastError();
        if (err == ERROR_SERVICE_ALREADY_RUNNING)
            printf("[*] Already running.\n");
        else {
            printf("[-] StartService failed: %lu\n", err);
            CloseServiceHandle(hService);
            CloseServiceHandle(hSCM);
            return FALSE;
        }
    }
    else {
        printf("[+] Driver started.\n");
    }

    CloseServiceHandle(hService);
    CloseServiceHandle(hSCM);

    printf("[*] Waiting for SVM init");
    for (int i = 0; i < 15; i++) {
        Sleep(1000);
        if (IsHypervisorPresent()) { printf("\n[+] Hypervisor active!\n"); return TRUE; }
        printf(".");
    }
    printf("\n[-] Timeout.\n");
    return FALSE;
}

BOOL UnloadDriver()
{
    printf("[*] Step 1: Closing CE processes...\n");
    KillProcessByName(L"yeshen.vmp.exe");
    KillProcessByName(L"cheatengine-x86_64.exe");
    KillProcessByName(L"cheatengine-i386.exe");
    KillProcessByName(L"Cheat Engine.exe");
    Sleep(2000);

    printf("[*] Step 2: Signaling CE driver unload...\n");
    TryStopService(YESHEN_SERVICE_NAME);
    TryStopService(L"yeshen64");
    TryStopService(L"dbk64");

    printf("[*] Step 3: Unloading SvmDebug...\n");

    SC_HANDLE hSCM = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!hSCM) { printf("[-] OpenSCManager failed.\n"); return FALSE; }

    SC_HANDLE hService = OpenServiceW(hSCM, SVM_SERVICE_NAME, SERVICE_ALL_ACCESS);
    if (!hService) {
        DWORD err = GetLastError();
        CloseServiceHandle(hSCM);
        if (err == ERROR_SERVICE_DOES_NOT_EXIST) { printf("[*] Not found.\n"); return TRUE; }
        printf("[-] OpenService failed: %lu\n", err);
        return FALSE;
    }

    SERVICE_STATUS ss;
    if (ControlService(hService, SERVICE_CONTROL_STOP, &ss)) {
        printf("[*] Waiting for cleanup");
        for (int i = 0; i < 20; i++) {
            Sleep(1000);
            if (QueryServiceStatus(hService, &ss) && ss.dwCurrentState == SERVICE_STOPPED) {
                printf("\n[+] Stopped.\n");
                goto done;
            }
            printf(".");
        }
        printf("\n[!] Timeout — forcing delete.\n");
    }
    else {
        DWORD err = GetLastError();
        if (err == ERROR_SERVICE_NOT_ACTIVE) printf("[*] Already stopped.\n");
        else printf("[-] Stop failed: %lu\n", err);
    }

done:
    Sleep(500);
    DeleteService(hService);
    printf("[+] Service deleted.\n");
    CloseServiceHandle(hService);
    CloseServiceHandle(hSCM);

    Sleep(1000);
    if (!IsHypervisorPresent())
        printf("[+] Hypervisor fully unloaded.\n");
    else {
        printf("[+] Driver unloaded. SVM transparent (no hooks).\n");
        printf("    Reboot to fully exit SVM.\n");
    }
    return TRUE;
}

void ElevateForDebug()
{
    if (!IsHypervisorPresent() || !IsDeviceAvailable()) {
        printf("[-] Driver not ready.\n");
        return;
    }

    printf("\n--- Elevate Handle for Debugging ---\n");
    printf("  After elevating, the target process bypasses ACE handle stripping.\n\n");

    DWORD pid = InputPid();
    if (!pid) return;

    PROTECT_INFO pi = { 0 };
    pi.Pid = (ULONG64)pid;

    printf("\n  Sending IOCTL_SVM_ELEVATE_PID (0x%08X)...\n", (DWORD)IOCTL_SVM_ELEVATE_PID);
    printf("  sizeof(PROTECT_INFO) = %zu, Pid = %llu\n", sizeof(pi), pi.Pid);

    if (SendIoctlVerbose(IOCTL_SVM_ELEVATE_PID, &pi, sizeof(pi), "ElevatePid")) {
        printf("\n[+] PID %lu elevated!\n", pid);
        printf("    Game process can now bypass ACE handle restrictions.\n");
        printf("    Check DbgView for: [Elevate] PID %lu added\n", pid);
    }
}

void UnelevateProcess()
{
    if (!IsHypervisorPresent() || !IsDeviceAvailable()) {
        printf("[-] Driver not ready.\n");
        return;
    }

    printf("\n--- Unelevate (Remove Handle Bypass) ---\n\n");

    DWORD pid = InputPid();
    if (!pid) return;

    PROTECT_INFO pi = { 0 };
    pi.Pid = (ULONG64)pid;

    if (SendIoctlVerbose(IOCTL_SVM_UNELEVATE_PID, &pi, sizeof(pi), "UnelevatePid")) {
        printf("\n[+] PID %lu unelevated. Handle bypass removed.\n", pid);
    }
}

void ClearAll()
{
    if (!IsDeviceAvailable()) {
        printf("[-] Device not available.\n");
        return;
    }

    printf("\n--- Clear All Protections + Elevations ---\n");

    if (SendIoctlVerbose(IOCTL_SVM_CLEAR_ALL, NULL, 0, "ClearAll")) {
        printf("\n[+] All protections and elevations cleared.\n");
    }
}

void TestElevation()
{
    if (!IsHypervisorPresent() || !IsDeviceAvailable()) {
        printf("[-] Driver not ready.\n");
        return;
    }

    printf("\n--- Test Elevation ---\n");
    printf("  This will:\n");
    printf("    1. Elevate the target PID\n");
    printf("    2. Try OpenProcess(ALL_ACCESS) from this process\n");
    printf("    3. Try ReadProcessMemory\n");
    printf("    4. Report results\n\n");

    printf("  NOTE: This tests from Controller.exe's context.\n");
    printf("  The real effect is inside the game process itself.\n");
    printf("  Use DbgView to verify [DIAG-Hide] / [DIAG-Deep] messages.\n\n");

    DWORD pid = InputPid();
    if (!pid) return;

    printf("\n  Step 1: Register + elevate self (simulate CE)...\n");
    PROTECT_INFO selfInfo = { 0 };
    selfInfo.Pid = (ULONG64)GetCurrentProcessId();
    SendIoctlVerbose(IOCTL_SVM_PROTECT_PID, &selfInfo, sizeof(selfInfo), "ProtectPid(self)");
    SendIoctlVerbose(IOCTL_SVM_ELEVATE_PID, &selfInfo, sizeof(selfInfo), "ElevatePid(self)");

    printf("\n  Step 2: Elevate target PID %lu...\n", pid);
    PROTECT_INFO pi = { 0 };
    pi.Pid = (ULONG64)pid;
    SendIoctlVerbose(IOCTL_SVM_ELEVATE_PID, &pi, sizeof(pi), "ElevatePid(target)");

    printf("\n  Step 3: Testing OpenProcess...\n");

    HANDLE hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (hProc) {
        printf("  [OK]   OpenProcess(PROCESS_ALL_ACCESS) = 0x%p\n", hProc);

        BYTE buf[16] = { 0 };
        SIZE_T bytesRead = 0;
        if (ReadProcessMemory(hProc, (PVOID)0x7FFE0000, buf, sizeof(buf), &bytesRead)) {
            printf("  [OK]   ReadProcessMemory: %zu bytes, first4=[%02X %02X %02X %02X]\n",
                   bytesRead, buf[0], buf[1], buf[2], buf[3]);
        }
        else {
            printf("  [FAIL] ReadProcessMemory err=%lu\n", GetLastError());
        }

        PROCESS_BASIC_INFORMATION pbi = { 0 };
        typedef NTSTATUS(NTAPI* FnNtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        FnNtQueryInformationProcess pNtQIP = (FnNtQueryInformationProcess)
            GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
        if (pNtQIP) {
            NTSTATUS st = pNtQIP(hProc, 0, &pbi, sizeof(pbi), NULL);
            if (st >= 0) {
                printf("  [OK]   NtQueryInformationProcess: PEB=0x%p\n", pbi.PebBaseAddress);
            }
            else {
                printf("  [FAIL] NtQueryInformationProcess: 0x%08X\n", (DWORD)st);
            }
        }

        CloseHandle(hProc);
    }
    else {
        DWORD err = GetLastError();
        printf("  [FAIL] OpenProcess(ALL_ACCESS) err=%lu", err);
        if (err == 5) printf(" (ACCESS_DENIED)");
        printf("\n");

        hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (hProc) {
            printf("  [INFO] OpenProcess(QUERY_LIMITED) works — ACE is stripping access\n");
            CloseHandle(hProc);
        }
        else {
            printf("  [INFO] Even QUERY_LIMITED failed — process may not exist\n");
        }
    }

    printf("\n  === Check DbgView for kernel logs: ===\n");
    printf("  [IOCTL] ELEVATE_PID: %lu          <- IOCTL received\n", pid);
    printf("  [Elevate] PID %lu added (count=N)  <- Added to list\n", pid);
    printf("  [DIAG-Hide] ElevatedPid branch HIT <- Hook working\n");
    printf("  [DIAG-Deep] ElevatedPid branch HIT <- DeepHook working\n\n");
    printf("  If you see IOCTL but no DIAG, the hook is not active.\n");
    printf("  If you see nothing, the IOCTL didn't reach the driver.\n");
}

void ShowStatus()
{
    printf("\n--- SVM Status ---\n");
    BOOL hv = IsHypervisorPresent(), dev = IsDeviceAvailable();
    printf("  Hypervisor:  %s\n", hv ? "ACTIVE" : "NOT RUNNING");
    printf("  Device:      %s\n", dev ? "OK" : "NOT AVAILABLE");
    SYSTEM_INFO si; GetSystemInfo(&si);
    printf("  CPU cores:   %lu\n", si.dwNumberOfProcessors);

    printf("\n  IOCTL codes:\n");
    printf("    PROTECT_PID    = 0x%08X\n", (DWORD)IOCTL_SVM_PROTECT_PID);
    printf("    ELEVATE_PID    = 0x%08X\n", (DWORD)IOCTL_SVM_ELEVATE_PID);
    printf("    UNELEVATE_PID  = 0x%08X\n", (DWORD)IOCTL_SVM_UNELEVATE_PID);
    printf("    CLEAR_ALL      = 0x%08X\n", (DWORD)IOCTL_SVM_CLEAR_ALL);

    if (hv && dev) printf("\n  [OK] SVM Guest mode active.\n");
    else if (hv) printf("\n  [WARN] HV active but device gone.\n");
    else printf("\n  [--] Not active.\n");
}

void ProtectProcess()
{
    if (!IsHypervisorPresent() || !IsDeviceAvailable()) {
        printf("[-] Driver not ready.\n"); return;
    }
    printf("\n--- Protect Process ---\n\n");
    DWORD pid = InputPid();
    if (!pid) return;

    PROTECT_INFO pi = { 0 }; pi.Pid = (ULONG64)pid;
    if (SendIoctlVerbose(IOCTL_SVM_PROTECT_PID, &pi, sizeof(pi), "ProtectPid"))
        printf("[+] PID %lu protected.\n", pid);
}

void LaunchAndProtectCE()
{
    if (!IsHypervisorPresent() || !IsDeviceAvailable()) {
        printf("[-] Driver not ready. Load driver first.\n");
        return;
    }

    wchar_t cePath[MAX_PATH] = { 0 };
    GetCurrentDirectoryW(MAX_PATH, cePath);
    wcscat_s(cePath, L"\\yeshen.vmp.exe");

    if (GetFileAttributesW(cePath) == INVALID_FILE_ATTRIBUTES) {
        printf("[-] yeshen.vmp.exe not found in current directory.\n");
        return;
    }

    printf("[*] Launching CE with SYSTEM privileges...\n");

    wchar_t cmdLine[MAX_PATH + 2];
    if (wcschr(cePath, L' '))
        swprintf_s(cmdLine, L"\"%s\"", cePath);
    else
        wcscpy_s(cmdLine, cePath);

    EnablePrivilege(SE_ASSIGNPRIMARYTOKEN_NAME);
    EnablePrivilege(SE_INCREASE_QUOTA_NAME);

    PROCESS_INFORMATION pi = { 0 };
    BOOL bResult = CreateProcessAsSystem(cmdLine, &pi);

    if (!bResult) {
        printf("[-] Failed to launch CE as SYSTEM.\n");
        return;
    }

    printf("[+] CE launched as SYSTEM (PID=%lu). Waiting for initialization...\n", pi.dwProcessId);

    WaitForInputIdle(pi.hProcess, 30000);
    Sleep(2000);

    DWORD exitCode = 0;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    if (exitCode != STILL_ACTIVE) {
        printf("[-] CE exited (code=0x%lX).\n", exitCode);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return;
    }

    printf("[*] Protecting PID %lu...\n", pi.dwProcessId);

    PROTECT_INFO protInfo = { 0 };
    protInfo.Pid = (ULONG64)pi.dwProcessId;
    wcscpy_s(protInfo.ProcessName, L"yeshen.vmp.exe");
    SendIoctlVerbose(IOCTL_SVM_PROTECT_PID, &protInfo, sizeof(protInfo), "ProtectPid(CE)");

    printf("[*] Waiting for protection...\n");
    Sleep(8000);

    printf("[+] CE (PID=%lu) protected.\n", pi.dwProcessId);
    printf("\n    >>> NOW start the game. <<<\n");

    Sleep(1000);
    DWORD cePid = GetProcessIdByName(L"cheatengine-x86_64.exe");
    if (cePid && cePid != pi.dwProcessId) {
        PROTECT_INFO pi2 = { 0 };
        pi2.Pid = (ULONG64)cePid;
        SendIoctlVerbose(IOCTL_SVM_PROTECT_PID, &pi2, sizeof(pi2), "ProtectPid(CE-child)");
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

int Lauchmain()
{
    SetConsoleTitleA("SvmDebug Controller");
    while (true) {
        system("cls");
        BOOL hv = IsHypervisorPresent();
        printf("========================================\n");
        printf("       SvmDebug Controller\n");
        printf("========================================\n");
        printf("  SVM: %s\n", hv ? "ACTIVE" : "inactive");
        printf("========================================\n\n");
        printf("  1 - Load driver\n");
        printf("  2 - Unload (yeshen + SvmDebug)\n");
        printf("  3 - Status\n");
        printf("  4 - Protect process\n");
        printf("  5 - Launch CE (auto-protect)\n");
        printf("  --- Handle Elevation ---\n");
        printf("  6 - Elevate  (game PID bypasses ACE)\n");
        printf("  7 - Unelevate (restore normal)\n");
        printf("  8 - Test elevation (elevate + OpenProcess)\n");
        printf("  9 - Clear all (protections + elevations)\n");
        printf("  0 - Exit\n\nChoice: ");
        int c = getchar(); while (getchar() != '\n');
        switch (c) {
        case '1': printf("\n"); LoadDriver(); break;
        case '2': printf("\n"); UnloadDriver(); break;
        case '3': ShowStatus(); break;
        case '4': ProtectProcess(); break;
        case '5': printf("\n"); LaunchAndProtectCE(); break;
        case '6': ElevateForDebug(); break;
        case '7': UnelevateProcess(); break;
        case '8': TestElevation(); break;
        case '9': ClearAll(); break;
        case '0': return 0;
        default: continue;
        }
        printf("\nPress Enter..."); getchar();
    }
}

// ──────────────────────────────────────────────────────────────────
// ReadDriverLog — 从驱动环形缓冲区读取日志 (R3 端)
// ──────────────────────────────────────────────────────────────────
int ReadDriverLog(char* outBuf, DWORD bufSize)
{
    if (!outBuf || bufSize < 2)
        return -1;

    outBuf[0] = '\0';

    HANDLE hDevice = CreateFileW(SVM_DEVICE_PATH, GENERIC_READ | GENERIC_WRITE,
                                 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hDevice == INVALID_HANDLE_VALUE)
        return -1;

    DWORD bytesReturned = 0;
    BOOL ok = DeviceIoControl(
        hDevice,
        IOCTL_SVM_READ_LOG,
        NULL, 0,                    // 无输入
        outBuf, bufSize,            // 输出缓冲区
        &bytesReturned,
        NULL);

    CloseHandle(hDevice);

    if (!ok)
        return -1;

    // 确保以 '\0' 结尾
    if (bytesReturned < bufSize)
        outBuf[bytesReturned] = '\0';
    else
        outBuf[bufSize - 1] = '\0';

    return (int)bytesReturned;
}