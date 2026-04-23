# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

DBKKernel is the kernel-mode driver component of Cheat Engine 7.5. It provides low-level system access for memory manipulation, process/thread control, hardware debugging, and performance tracing. The driver communicates with user-mode Cheat Engine via 60+ IOCTL codes.

## Build

Requires **Windows Driver Kit (WDK)** and Visual Studio with the `WindowsKernelModeDriver10.0` toolset (KMDF driver).

```bash
# Build from Developer Command Prompt (or MSBuild)
msbuild DBKKernel.sln /p:Configuration=Debug /p:Platform=x64        # -> DBK64.sys
msbuild DBKKernel.sln /p:Configuration=Debug /p:Platform=Win32      # -> DBK32.sys
msbuild DBKKernel.sln /p:Configuration="Release without sig" /p:Platform=x64  # unsigned release
```

Output goes to `..\Cheat Engine\bin\`. Target names: `DBK64.sys` (x64), `DBK32.sys` (Win32). Minimum target: Windows 7. There are no unit tests or linting tools configured.

## Architecture

```
User-mode (Cheat Engine)
    │ DeviceIoControl
    ▼
DBKDrvr.c          ── DriverEntry, device creation, IRP dispatch registration
    │
    ▼
IOPLDispatcher.c   ── Central IOCTL switch (60+ cases, ~81KB, largest file)
    │
    ├──► Memory ops ─────► HvMemBridge.c (CPUID hypercall to VMM)
    │                    ► HvBatchRead_Guest.c (scatter-gather batch reads)
    │                    ► StealthScan.c (direct physical memory reads)
    │                    ► Fallback: KeStackAttachProcess + RtlCopyMemory
    │
    ├──► Process/Thread ► processlist.c, threads.c
    │
    ├──► Debugging ─────► debugger.c (hardware/software BPs, LBR, debug registers)
    │
    ├──► Tracing ───────► ultimap.c (BTS/PEBS gen1), ultimap2.c (gen2 streaming)
    │
    ├──► VMX ───────────► vmxhelper.c (50+ VMCALL wrappers for DBVM hypervisor)
    │                    ► vmxoffload.c (delegating ops to hypervisor host)
    │
    └──► Anti-cheat ────► SvmBridge.c (handle elevation via SvmDebug VMM)
                         ► StealthScan.c (physical reads avoiding ACE detection)
```

### Key subsystems

- **IOPLDispatcher.c** — The dispatch hub. All IOCTL handlers live here. IOCTL codes defined in `IOPLDispatcher.h` (ranges 0x0800–0x0863).
- **HvMemBridge.c / HvBatchRead_Guest.c** — Hypervisor-based memory I/O. Issues `CPUID 0x41414150/0x41414151` to talk to SvmDebug VMM. Falls back to kernel attach when VMM unavailable.
- **SvmBridge.c** — Communicates with SvmDebug kernel driver (device type 0x22) for handle elevation and anti-cheat bypass.
- **StealthScan.c** — Reads physical memory directly via `MmCopyMemory(MM_COPY_MEMORY_PHYSICAL)` with CR3 page table traversal and 8-entry LRU cache.
- **ultimap2/** — Separate UltimapX sub-driver with its own DriverEntry (`UltimapDrvr.c`), IOCTL handler, and APIC configuration.
- **amd64/*.asm, i386/*.asm** — Platform-specific assembly for register access (CR0-CR4, MSR, DR0-DR7), VMCALL wrappers, and exception handling.

### Shared buffer layout (METHOD_BUFFERED IOCTLs)

Read/write memory IOCTLs use `Irp->AssociatedIrp.SystemBuffer` with input structure at offset 0 and data buffer immediately after:

```c
// Offset 0:  input struct (processid, startaddress, bytestoread/write)
// Offset sizeof(*pinp): data buffer (output for reads, input for writes)
PVOID dataBuf = (PVOID)((ULONG_PTR)pinp + sizeof(*pinp));
```

This layout is a common source of bugs — always use `sizeof(*pinp)` (not `sizeof(local_var)`) for the offset calculation.

## Code Conventions

- C with WDK APIs (NTSTATUS, PIRP, PDEVICE_OBJECT, etc.)
- Debug output via `DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, ...)`
- Memory reads have a two-tier strategy: try hypervisor path first, fall back to `KeStackAttachProcess + RtlCopyMemory`
- IOCTL handlers set `Irp->IoStatus.Status` and `Irp->IoStatus.Information`, then call `IoCompleteRequest`
- Kernel handles use `OBJ_KERNEL_HANDLE` flag to bypass user-mode handle filtering
