#include <ntifs.h>
#include <ntimage.h>
#include <windef.h>
#include <intrin.h>
// 在 Disguise.c 的 includes 下面加上：
EXTERN_C NTSTATUS NTAPI SeLocateProcessImageName(PEPROCESS Process, PUNICODE_STRING* pImageFileName);
// ============================================================================
// 核弹级指令：禁用 WDK 的严格类型警告，防止警告升级为错误 (解决 C2220)
// ============================================================================
#pragma warning(disable: 4273 4047 4022 4133 4242 4244 4311 4302 4101 4189)

// ============================================================================
// 补充：只保留系统真正缺失的未公开内核函数声明，删掉所有多余的结构体
// ============================================================================
NTSTATUS NTAPI MmCopyVirtualMemory(
	PEPROCESS SourceProcess,
	PVOID SourceAddress,
	PEPROCESS TargetProcess,
	PVOID TargetAddress,
	SIZE_T BufferSize,
	KPROCESSOR_MODE PreviousMode,
	PSIZE_T ReturnSize
);

PCHAR NTAPI PsGetProcessImageFileName(PEPROCESS Process);
NTSTATUS NTAPI PsReferenceProcessFilePointer(PEPROCESS Process, PFILE_OBJECT* OutFileObject);
PVOID NTAPI PsGetProcessPeb(PEPROCESS Process);
PVOID NTAPI PsGetProcessWow64Process(PEPROCESS Process);

NTSTATUS NTAPI ZwAllocateVirtualMemory(
	HANDLE ProcessHandle,
	PVOID* BaseAddress,
	ULONG_PTR ZeroBits,
	PSIZE_T RegionSize,
	ULONG AllocationType,
	ULONG Protect
);

// ============================================================================
// 补充：32位 PEB 及 LDR 模块结构体 (解决 fakeList32 报错)
// ============================================================================


typedef struct _LDR_DATA_TABLE_ENTRY32 {
	LIST_ENTRY32 InLoadOrderLinks;
	LIST_ENTRY32 InMemoryOrderLinks;
	LIST_ENTRY32 InInitializationOrderLinks;
	ULONG DllBase;
	ULONG EntryPoint;
	ULONG SizeOfImage;
	UNICODE_STRING32 FullDllName;
	UNICODE_STRING32 BaseDllName;
} LDR_DATA_TABLE_ENTRY32, * PLDR_DATA_TABLE_ENTRY32;

typedef struct _PEB_LDR_DATA32
{
	ULONG Length;
	UCHAR Initialized;
	ULONG SsHandle;
	LIST_ENTRY32 InLoadOrderModuleList;
	LIST_ENTRY32 InMemoryOrderModuleList;
	LIST_ENTRY32 InInitializationOrderModuleList;
} PEB_LDR_DATA32, * PPEB_LDR_DATA32;


typedef struct _CURDIR32 {
	UNICODE_STRING32 DosPath;
	ULONG Handle;
} CURDIR32, * PCURDIR32;

typedef struct _PEB_LDR_DATA64
{
	ULONG Length;
	BOOLEAN Initialized;
	ULONG64 SsHandle;
	LIST_ENTRY64 InLoadOrderModuleList;
	LIST_ENTRY64 InMemoryOrderModuleList;
	LIST_ENTRY64 InInitializationOrderModuleList;
	ULONG64 EntryInProgress;
} PEB_LDR_DATA64, * PPEB_LDR_DATA64;

typedef struct _PEB_LDR_DATA
{

	ULONG Length;                                                           //0x0
	UCHAR Initialized;                                                      //0x4
	VOID* SsHandle;                                                         //0x8
	LIST_ENTRY InLoadOrderModuleList;                               //0x10
	LIST_ENTRY InMemoryOrderModuleList;                             //0x20
	LIST_ENTRY InInitializationOrderModuleList;                     //0x30
	VOID* EntryInProgress;                                                  //0x40
	UCHAR ShutdownInProgress;                                               //0x48
	VOID* ShutdownThreadId;                                                 //0x50
}PEB_LDR_DATA, * PPEB_LDR_DATA;

typedef struct _MLDR_DATA_TABLE_ENTRY
{
	LIST_ENTRY InLoadOrderLinks;                                    //0x0
	LIST_ENTRY InMemoryOrderLinks;                                  //0x10
	LIST_ENTRY InInitializationOrderLinks;                          //0x20
	VOID* DllBase;                                                  //0x30
	VOID* EntryPoint;                                               //0x38
	ULONG SizeOfImage;                                              //0x40
	UNICODE_STRING FullDllName;                                     //0x48
	UNICODE_STRING BaseDllName;                                     //0x58
}MLDR_DATA_TABLE_ENTRY, * PMLDR_DATA_TABLE_ENTRY;

typedef struct _CURDIR
{
	UNICODE_STRING DosPath;                                         //0x0
	VOID* Handle;                                                           //0x10
}CURDIR, * PCURDIR;
typedef struct _RTL_DRIVE_LETTER_CURDIR
{
	USHORT Flags;                                                           //0x0
	USHORT Length;                                                          //0x2
	ULONG TimeStamp;                                                        //0x4
	STRING DosPath;                                                 //0x8
}RTL_DRIVE_LETTER_CURDIR;

typedef struct _RTL_USER_PROCESS_PARAMETERS64
{
	ULONG MaximumLength;                                                    //0x0
	ULONG Length;                                                           //0x4
	ULONG Flags;                                                            //0x8
	ULONG DebugFlags;                                                       //0xc
	VOID* ConsoleHandle;                                                    //0x10
	ULONG ConsoleFlags;                                                     //0x18
	VOID* StandardInput;                                                    //0x20
	VOID* StandardOutput;                                                   //0x28
	VOID* StandardError;                                                    //0x30
	CURDIR CurrentDirectory;                                        //0x38
	UNICODE_STRING DllPath;                                         //0x50
	UNICODE_STRING ImagePathName;                                   //0x60
	UNICODE_STRING CommandLine;                                     //0x70
	VOID* Environment;                                                      //0x80
	ULONG StartingX;                                                        //0x88
	ULONG StartingY;                                                        //0x8c
	ULONG CountX;                                                           //0x90
	ULONG CountY;                                                           //0x94
	ULONG CountCharsX;                                                      //0x98
	ULONG CountCharsY;                                                      //0x9c
	ULONG FillAttribute;                                                    //0xa0
	ULONG WindowFlags;                                                      //0xa4
	ULONG ShowWindowFlags;                                                  //0xa8
	UNICODE_STRING WindowTitle;                                     //0xb0
	UNICODE_STRING DesktopInfo;                                     //0xc0
	UNICODE_STRING ShellInfo;                                       //0xd0
	UNICODE_STRING RuntimeData;                                     //0xe0
	RTL_DRIVE_LETTER_CURDIR CurrentDirectores[32];                  //0xf0
	ULONGLONG EnvironmentSize;                                              //0x3f0
	ULONGLONG EnvironmentVersion;                                           //0x3f8
	VOID* PackageDependencyData;                                            //0x400
	ULONG ProcessGroupId;                                                   //0x408
	ULONG LoaderThreads;                                                    //0x40c
	UNICODE_STRING RedirectionDllName;                              //0x410
	UNICODE_STRING HeapPartitionName;                               //0x420
	ULONGLONG* DefaultThreadpoolCpuSetMasks;                                //0x430
	ULONG DefaultThreadpoolCpuSetMaskCount;                                 //0x438
	ULONG DefaultThreadpoolThreadMaximum;                                   //0x43c
}RTL_USER_PROCESS_PARAMETERS64, * PRTL_USER_PROCESS_PARAMETERS64;
typedef struct _MPEB32
{
	UCHAR InheritedAddressSpace;                                            //0x0
	UCHAR ReadImageFileExecOptions;                                         //0x1
	UCHAR BeingDebugged;                                                    //0x2
	UCHAR BitField;
	ULONG Mutant;                                                           //0x4
	ULONG ImageBaseAddress;                                                 //0x8
	ULONG Ldr;                                                              //0xc
	ULONG ProcessParameters;                                                //0x10
}MPEB32, * PMPEB32;
#pragma pack(8)

typedef struct _MPEB64
{
	UCHAR InheritedAddressSpace;                                            //0x0
	UCHAR ReadImageFileExecOptions;                                         //0x1
	UCHAR BeingDebugged;                                                    //0x2
	UCHAR BitField;
	UCHAR Padding0[4];                                                      //0x4
	ULONGLONG Mutant;                                                       //0x8
	ULONGLONG ImageBaseAddress;                                             //0x10
	PPEB_LDR_DATA Ldr;                                                          //0x18
	PRTL_USER_PROCESS_PARAMETERS64 ProcessParameters;                                            //0x20
}MPEB64, * PMPEB64;

typedef struct _RTL_DRIVE_LETTER_CURDIR32
{
	USHORT Flags;                                                           //0x0
	USHORT Length;                                                          //0x2
	ULONG TimeStamp;                                                        //0x4
	STRING32 DosPath;                                                 //0x8
}RTL_DRIVE_LETTER_CURDIR32, * PRTL_DRIVE_LETTER_CURDIR32;



typedef struct _RTL_USER_PROCESS_PARAMETERS32 {
	ULONG MaximumLength;
	ULONG Length;
	ULONG Flags;
	ULONG DebugFlags;
	ULONG ConsoleHandle;
	ULONG ConsoleFlags;
	ULONG StandardInput;
	ULONG StandardOutput;
	ULONG StandardError;
	CURDIR32 CurrentDirectory;
	UNICODE_STRING32 DllPath;
	UNICODE_STRING32 ImagePathName;
	UNICODE_STRING32 CommandLine;
	ULONG Environment;
	ULONG StartingX;
	ULONG StartingY;
	ULONG CountX;
	ULONG CountY;
	ULONG CountCharsX;
	ULONG CountCharsY;
	ULONG FillAttribute;
	ULONG WindowFlags;
	ULONG ShowWindowFlags;
	UNICODE_STRING32 WindowTitle;
	UNICODE_STRING32 DesktopInfo;
	UNICODE_STRING32 ShellInfo;
	UNICODE_STRING32 RuntimeData;
	RTL_DRIVE_LETTER_CURDIR32 CurrentDirectores[32];
	ULONG EnvironmentSize;
	ULONG EnvironmentVersion;
	ULONG PackageDependencyData;
	ULONG ProcessGroupId;
	ULONG LoaderThreads;
	UNICODE_STRING32 RedirectionDllName;
	UNICODE_STRING32 HeapPartitionName;
	ULONG DefaultThreadpoolCpuSetMasks;
	ULONG DefaultThreadpoolCpuSetMaskCount;
	ULONG DefaultThreadpoolThreadMaximum;
} RTL_USER_PROCESS_PARAMETERS32, * PRTL_USER_PROCESS_PARAMETERS32;


ULONG GetLocateProcessImageNameOffset()
{
	RTL_OSVERSIONINFOEXW version = { 0 };

	RtlGetVersion(&version);

	UNICODE_STRING unName;

	RtlInitUnicodeString(&unName, L"PsGetProcessPeb");

	PUCHAR funcAddr = (PUCHAR)MmGetSystemRoutineAddress(&unName);

	ULONG pebOffset = *(PULONG)(funcAddr + 3);

	ULONG seOffset = 0;


	//判断版本号
	if (version.dwBuildNumber == 7600 || version.dwBuildNumber == 7601)
	{
		seOffset = pebOffset + 0x58;
	}
	else if (version.dwBuildNumber > 7601 && version.dwBuildNumber <= 10240)
	{
		seOffset = pebOffset + 0x68;
	}
	else
	{
		seOffset = pebOffset + 0x70;
	}

	return seOffset;
}

ULONG GetProcessFileObjectOffset()
{
	RTL_OSVERSIONINFOEXW version = { 0 };
	RtlGetVersion(&version);
	if (version.dwMajorVersion == 10)
	{
		if (version.dwBuildNumber != 10240)
		{
			UNICODE_STRING uni = { 0 };

			RtlInitUnicodeString(&uni, L"PsGetProcessImageFileName");
			PUCHAR p = (PUCHAR)MmGetSystemRoutineAddress(&uni);
			ULONG offset = *(PULONG)(p + 3);
			if (offset)
			{
				offset -= 8;
			}
			return offset;
		}
	}

	return 0;
}


void resetProcessImageName(PEPROCESS fakeProcess, PEPROCESS srcProcess)
{

#define PROCESS_NAME_BUFFER_SIZE 16

	PCHAR imageName = PsGetProcessImageFileName(fakeProcess);
	PCHAR targetName = PsGetProcessImageFileName(srcProcess);

	// 先清零整个缓冲区，防止残留导致 "explorer.exe.exe"
	RtlZeroMemory(imageName, PROCESS_NAME_BUFFER_SIZE);

	SIZE_T length = 0;
	while (length < PROCESS_NAME_BUFFER_SIZE - 1 && targetName[length] != '\0') {
		length++;
	}

	RtlCopyMemory(imageName, targetName, length);
	imageName[length] = '\0';
}


void resetProcessFullName(PEPROCESS fakeProcess, PEPROCESS srcProcess)
{
	PUNICODE_STRING pTargetFullName = NULL;

	NTSTATUS status = SeLocateProcessImageName(srcProcess, &pTargetFullName);

	if (!NT_SUCCESS(status))
	{
		return;
	}

	ULONG seOffset = GetLocateProcessImageNameOffset();

	POBJECT_NAME_INFORMATION pSeInfo = (POBJECT_NAME_INFORMATION) * ((PULONG64)((PUCHAR)fakeProcess + seOffset));

	if (pSeInfo->Name.Length >= pTargetFullName->Length)
	{
		memset(pSeInfo->Name.Buffer, 0, pSeInfo->Name.MaximumLength);

		memcpy(pSeInfo->Name.Buffer, pTargetFullName->Buffer, pTargetFullName->Length);

	}
	else
	{

		SIZE_T size = pTargetFullName->MaximumLength + sizeof(UNICODE_STRING);

		PUNICODE_STRING uname = (PUNICODE_STRING)ExAllocatePoolWithTag(NonPagedPool, size, 'fIeS');

		uname->MaximumLength = pTargetFullName->MaximumLength;

		uname->Length = pTargetFullName->Length;

		uname->Buffer = (PWCH)((PUCHAR)uname + sizeof(UNICODE_STRING));

		memcpy(uname->Buffer, pTargetFullName->Buffer, pTargetFullName->Length);

		ExFreePool(pSeInfo);

		*((PULONG64)((PUCHAR)fakeProcess + seOffset)) = (ULONG64)uname;
	}

	ExFreePool(pTargetFullName);

}


void resetProcessFileObjectName(PEPROCESS fakeProcess, PEPROCESS srcProcess)
{
	PFILE_OBJECT fakeFileObj = NULL;

	PFILE_OBJECT srcFileObj = NULL;

	OBJECT_NAME_INFORMATION srcFileName;


	NTSTATUS status = PsReferenceProcessFilePointer(srcProcess, &srcFileObj);

	if (!NT_SUCCESS(status))
	{
		return;
	}

	status = PsReferenceProcessFilePointer(fakeProcess, &fakeFileObj);

	if (!NT_SUCCESS(status))
	{
		ObDereferenceObject(srcFileObj);
		return;
	}

	PUNICODE_STRING usrcName = &srcFileObj->FileName;

	PUNICODE_STRING ufakeName = &fakeFileObj->FileName;

	PWCH fakeName = NULL;

	if (ufakeName->Length >= usrcName->Length)
	{
		memset(ufakeName->Buffer, 0, ufakeName->MaximumLength);
		memcpy(ufakeName->Buffer, usrcName->Buffer, usrcName->Length);
		fakeName = ufakeName->Buffer;
	}
	else
	{

		SIZE_T size = usrcName->MaximumLength;

		fakeName = (PWCH)ExAllocatePool(NonPagedPool, size);

		memset(fakeName, 0, size);

		memcpy(fakeName, usrcName->Buffer, usrcName->Length);

		ufakeName->Buffer = fakeName;

	}

	ufakeName->MaximumLength = usrcName->MaximumLength;

	ufakeName->Length = usrcName->Length;

	ULONG64 fsContext2 = *(PULONG64)((PUCHAR)fakeFileObj + 0x20);

	if (MmIsAddressValid((PUCHAR)fsContext2))
	{
		PUNICODE_STRING unfsContextName = (PUNICODE_STRING)(fsContext2 + 0x10);

		if (unfsContextName->Length && unfsContextName->MaximumLength)
		{
			unfsContextName->Buffer = fakeName;
			unfsContextName->Length = ufakeName->Length;
			unfsContextName->MaximumLength = ufakeName->MaximumLength;
		}
	}

	fakeFileObj->DeviceObject = srcFileObj->DeviceObject;
	fakeFileObj->Vpb = srcFileObj->Vpb;

	ObDereferenceObject(srcFileObj);

	ObDereferenceObject(fakeFileObj);
}


void resetProcessFileObjectNameWin10(PEPROCESS fakeProcess, PEPROCESS srcProcess)
{
	RTL_OSVERSIONINFOEXW version = { 0 };

	RtlGetVersion(&version);

	if (version.dwMajorVersion < 10)
	{
		return;
	}

	ULONG fileOffset = GetProcessFileObjectOffset();

	PFILE_OBJECT fakeFileObj = (PFILE_OBJECT) * (PULONG64)(fileOffset + (PUCHAR)fakeProcess);

	PFILE_OBJECT srcFileObj = (PFILE_OBJECT) * (PULONG64)(fileOffset + (PUCHAR)srcProcess);;

	OBJECT_NAME_INFORMATION srcFileName;



	PUNICODE_STRING usrcName = &srcFileObj->FileName;

	PUNICODE_STRING ufakeName = &fakeFileObj->FileName;

	PWCH fakeName = NULL;

	if (ufakeName->Length >= usrcName->Length)
	{
		memset(ufakeName->Buffer, 0, usrcName->MaximumLength);

		memcpy(ufakeName->Buffer, usrcName->Buffer, usrcName->Length);

		fakeName = ufakeName->Buffer;



	}
	else
	{

		SIZE_T size = usrcName->MaximumLength;

		fakeName = (PWCH)ExAllocatePool(NonPagedPool, size);

		memset(fakeName, 0, size);

		memcpy(fakeName, usrcName->Buffer, usrcName->Length);

		ufakeName->Buffer = fakeName;

	}

	ufakeName->MaximumLength = usrcName->MaximumLength;

	ufakeName->Length = usrcName->Length;

	ULONG64 fsContext2 = *(PULONG64)((PUCHAR)fakeFileObj + 0x20);

	if (MmIsAddressValid((PUCHAR)fsContext2))
	{
		PUNICODE_STRING unfsContextName = (PUNICODE_STRING)(fsContext2 + 0x10);

		if (unfsContextName->Length && unfsContextName->MaximumLength)
		{
			unfsContextName->Buffer = fakeName;
			unfsContextName->Length = ufakeName->Length;
			unfsContextName->MaximumLength = ufakeName->MaximumLength;
		}
	}

	fakeFileObj->DeviceObject = srcFileObj->DeviceObject;
	fakeFileObj->Vpb = srcFileObj->Vpb;


}

PVOID GetTokenUserSidPointer(PVOID token)
{
	RTL_OSVERSIONINFOEXW version = { 0 };

	RtlGetVersion(&version);

	int offset = 0;

	PVOID result = NULL;

	if (version.dwBuildNumber == 7600 || version.dwBuildNumber == 7601)
	{
		offset = 0x90;
	}
	else
	{
		offset = 0x98;
	}

	if (offset)
	{
		ULONG64 userGs = *(PULONG64)((ULONG64)token + offset);
		if (userGs)
		{
			result = (PVOID)(*(PULONG64)userGs);
		}
	}

	return result;
}

void resetProcessTokenGroup(PEPROCESS fakeProcess, PEPROCESS srcProcess)
{

	ULONG64 pSystemToken = PsReferencePrimaryToken(srcProcess);
	ULONG64 MyToken = PsReferencePrimaryToken(fakeProcess);

	PVOID mvt = GetTokenUserSidPointer((PVOID)MyToken);
	PVOID svt = GetTokenUserSidPointer((PVOID)pSystemToken);
	if (mvt && svt)
	{
		memcpy(mvt, svt, 0x20);
	}

	ObDereferenceObject(pSystemToken);
	ObDereferenceObject(MyToken);
}

void resetProcessPeb64Param(PEPROCESS fakeProcess, PEPROCESS srcProcess)
{

	PMPEB64 fakePeb = (PMPEB64)PsGetProcessPeb(fakeProcess);

	PMPEB64 srcPeb = (PMPEB64)PsGetProcessPeb(srcProcess);

	if (!srcPeb || !fakePeb) return;

	KAPC_STATE fakeApcState = { 0 };

	KAPC_STATE srcApcState = { 0 };

	UNICODE_STRING ImagePathName = { 0 };
	UNICODE_STRING CommandLine = { 0 };
	UNICODE_STRING WindowTitle = { 0 };

	KeStackAttachProcess(srcProcess, &srcApcState);


	SIZE_T pro = NULL;
	MmCopyVirtualMemory(srcProcess, srcPeb, srcProcess, srcPeb, 1, UserMode, &pro);

	MmCopyVirtualMemory(srcProcess, srcPeb->ProcessParameters, srcProcess, srcPeb->ProcessParameters, 1, UserMode, &pro);

	if (srcPeb->ProcessParameters->ImagePathName.Length)
	{
		ImagePathName.Buffer = ExAllocatePool(NonPagedPool, srcPeb->ProcessParameters->ImagePathName.MaximumLength);
		memcpy(ImagePathName.Buffer, srcPeb->ProcessParameters->ImagePathName.Buffer, srcPeb->ProcessParameters->ImagePathName.Length);
		ImagePathName.Length = srcPeb->ProcessParameters->ImagePathName.Length;
		ImagePathName.MaximumLength = srcPeb->ProcessParameters->ImagePathName.MaximumLength;
	}


	if (srcPeb->ProcessParameters->CommandLine.Length)
	{
		CommandLine.Buffer = ExAllocatePool(NonPagedPool, srcPeb->ProcessParameters->CommandLine.MaximumLength);
		memcpy(CommandLine.Buffer, srcPeb->ProcessParameters->CommandLine.Buffer, srcPeb->ProcessParameters->CommandLine.Length);
		CommandLine.Length = srcPeb->ProcessParameters->CommandLine.Length;
		CommandLine.MaximumLength = srcPeb->ProcessParameters->CommandLine.MaximumLength;
	}


	if (srcPeb->ProcessParameters->WindowTitle.Length)
	{
		WindowTitle.Buffer = ExAllocatePool(NonPagedPool, srcPeb->ProcessParameters->WindowTitle.MaximumLength);
		memcpy(WindowTitle.Buffer, srcPeb->ProcessParameters->WindowTitle.Buffer, srcPeb->ProcessParameters->WindowTitle.Length);
		WindowTitle.Length = srcPeb->ProcessParameters->WindowTitle.Length;
		WindowTitle.MaximumLength = srcPeb->ProcessParameters->WindowTitle.MaximumLength;
	}

	KeUnstackDetachProcess(&srcApcState);


	KeStackAttachProcess(fakeProcess, &fakeApcState);

	MmCopyVirtualMemory(fakeProcess, fakePeb, fakeProcess, fakePeb, 1, UserMode, &pro);

	MmCopyVirtualMemory(fakeProcess, fakePeb->ProcessParameters, fakeProcess, fakePeb->ProcessParameters, 1, UserMode, &pro);

	PVOID BaseAddr = NULL;
	SIZE_T size = PAGE_SIZE;
	NTSTATUS status = ZwAllocateVirtualMemory(NtCurrentProcess(), &BaseAddr, 0, &size, MEM_COMMIT, PAGE_READWRITE);
	PUCHAR tempBase = BaseAddr;


	if (fakePeb->ProcessParameters->ImagePathName.Length && ImagePathName.Length)
	{
		if (fakePeb->ProcessParameters->ImagePathName.Length >= ImagePathName.Length)
		{
			memset(fakePeb->ProcessParameters->ImagePathName.Buffer, 0, fakePeb->ProcessParameters->ImagePathName.MaximumLength);

			memcpy(fakePeb->ProcessParameters->ImagePathName.Buffer, ImagePathName.Buffer, ImagePathName.Length);

			fakePeb->ProcessParameters->ImagePathName.Length = ImagePathName.Length;
		}
		else
		{
			if (!NT_SUCCESS(status))
			{
				memset(fakePeb->ProcessParameters->ImagePathName.Buffer, 0, fakePeb->ProcessParameters->ImagePathName.MaximumLength);
				fakePeb->ProcessParameters->ImagePathName.Length = 0;
				fakePeb->ProcessParameters->ImagePathName.MaximumLength = 0;
			}
			else
			{
				memcpy(tempBase, ImagePathName.Buffer, ImagePathName.Length);
				fakePeb->ProcessParameters->ImagePathName.Length = ImagePathName.Length;
				fakePeb->ProcessParameters->ImagePathName.MaximumLength = ImagePathName.MaximumLength;
				fakePeb->ProcessParameters->ImagePathName.Buffer = tempBase;
				tempBase += ImagePathName.MaximumLength;
			}
		}
	}


	if (fakePeb->ProcessParameters->CommandLine.Length && CommandLine.Length)
	{
		if (fakePeb->ProcessParameters->CommandLine.Length >= CommandLine.Length)
		{
			memset(fakePeb->ProcessParameters->CommandLine.Buffer, 0, fakePeb->ProcessParameters->CommandLine.MaximumLength);

			memcpy(fakePeb->ProcessParameters->CommandLine.Buffer, CommandLine.Buffer, CommandLine.Length);

			fakePeb->ProcessParameters->CommandLine.Length = CommandLine.Length;
		}
		else
		{
			if (!NT_SUCCESS(status))
			{
				memset(fakePeb->ProcessParameters->CommandLine.Buffer, 0, fakePeb->ProcessParameters->CommandLine.MaximumLength);
				fakePeb->ProcessParameters->CommandLine.Length = 0;
				fakePeb->ProcessParameters->CommandLine.MaximumLength = 0;
			}
			else
			{
				memcpy(tempBase, CommandLine.Buffer, CommandLine.Length);
				fakePeb->ProcessParameters->CommandLine.Length = CommandLine.Length;
				fakePeb->ProcessParameters->CommandLine.MaximumLength = CommandLine.MaximumLength;
				fakePeb->ProcessParameters->CommandLine.Buffer = tempBase;
				tempBase += CommandLine.MaximumLength;
			}
		}
	}


	if (fakePeb->ProcessParameters->WindowTitle.Length && WindowTitle.Length)
	{
		if (fakePeb->ProcessParameters->WindowTitle.Length >= WindowTitle.Length)
		{
			memset(fakePeb->ProcessParameters->WindowTitle.Buffer, 0, fakePeb->ProcessParameters->WindowTitle.MaximumLength);

			memcpy(fakePeb->ProcessParameters->WindowTitle.Buffer, WindowTitle.Buffer, WindowTitle.Length);

			fakePeb->ProcessParameters->WindowTitle.Length = WindowTitle.Length;
		}
		else
		{
			if (!NT_SUCCESS(status))
			{
				memset(fakePeb->ProcessParameters->WindowTitle.Buffer, 0, fakePeb->ProcessParameters->WindowTitle.MaximumLength);
				fakePeb->ProcessParameters->WindowTitle.Length = 0;
				fakePeb->ProcessParameters->WindowTitle.MaximumLength = 0;
			}
			else
			{
				memcpy(tempBase, WindowTitle.Buffer, WindowTitle.Length);
				fakePeb->ProcessParameters->WindowTitle.Length = WindowTitle.Length;
				fakePeb->ProcessParameters->WindowTitle.MaximumLength = WindowTitle.MaximumLength;
				fakePeb->ProcessParameters->WindowTitle.Buffer = tempBase;

			}
		}
	}
	else
	{
		memset(fakePeb->ProcessParameters->WindowTitle.Buffer, 0, fakePeb->ProcessParameters->WindowTitle.MaximumLength);
		fakePeb->ProcessParameters->WindowTitle.Length = 0;
		fakePeb->ProcessParameters->WindowTitle.MaximumLength = 0;

	}


	KeUnstackDetachProcess(&fakeApcState);

	if (ImagePathName.Length) ExFreePool(ImagePathName.Buffer);
	if (CommandLine.Length) ExFreePool(CommandLine.Buffer);
	if (WindowTitle.Length) ExFreePool(WindowTitle.Buffer);

}

void resetProcessPeb64Moudle(PEPROCESS fakeProcess, PEPROCESS srcProcess)
{
	PMPEB64 fakePeb = (PMPEB64)PsGetProcessPeb(fakeProcess);

	PMPEB64 srcPeb = (PMPEB64)PsGetProcessPeb(srcProcess);

	if (!srcPeb || !fakePeb) return;

	KAPC_STATE fakeApcState = { 0 };

	KAPC_STATE srcApcState = { 0 };

	UNICODE_STRING FullDllName = { 0 };
	ULONG baseLen = 0;

	KeStackAttachProcess(srcProcess, &srcApcState);


	__try {
		SIZE_T pro = NULL;
		MmCopyVirtualMemory(srcProcess, srcPeb, srcProcess, srcPeb, 1, UserMode, &pro);

		if (!srcPeb->Ldr) {
			KeUnstackDetachProcess(&srcApcState);
			return;
		}

		MmCopyVirtualMemory(srcProcess, srcPeb->Ldr, srcProcess, srcPeb->Ldr, 1, UserMode, &pro);

		PMLDR_DATA_TABLE_ENTRY list = (PMLDR_DATA_TABLE_ENTRY)srcPeb->Ldr->InLoadOrderModuleList.Flink;

		if (!list) {
			KeUnstackDetachProcess(&srcApcState);
			return;
		}

		if (list->FullDllName.Length && list->FullDllName.Buffer)
		{
			FullDllName.Buffer = ExAllocatePool(NonPagedPool, list->FullDllName.MaximumLength);
			if (FullDllName.Buffer) {
				memcpy(FullDllName.Buffer, list->FullDllName.Buffer, list->FullDllName.Length);
				FullDllName.Length = list->FullDllName.Length;
				FullDllName.MaximumLength = list->FullDllName.MaximumLength;
				baseLen = (ULONG)((PUCHAR)list->BaseDllName.Buffer - (PUCHAR)list->FullDllName.Buffer);
			}
		}
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		KeUnstackDetachProcess(&srcApcState);
		return;
	}

	KeUnstackDetachProcess(&srcApcState);


	KeStackAttachProcess(fakeProcess, &fakeApcState);

	__try {
		SIZE_T pro = NULL;
		MmCopyVirtualMemory(fakeProcess, fakePeb, fakeProcess, fakePeb, 1, UserMode, &pro);

		if (!fakePeb->Ldr) {
			KeUnstackDetachProcess(&fakeApcState);
			if (FullDllName.Buffer) ExFreePool(FullDllName.Buffer);
			return;
		}

		MmCopyVirtualMemory(fakeProcess, fakePeb->Ldr, fakeProcess, fakePeb->Ldr, 1, UserMode, &pro);

		PMLDR_DATA_TABLE_ENTRY fakeList = (PMLDR_DATA_TABLE_ENTRY)fakePeb->Ldr->InLoadOrderModuleList.Flink;

		if (!fakeList) {
			KeUnstackDetachProcess(&fakeApcState);
			if (FullDllName.Buffer) ExFreePool(FullDllName.Buffer);
			return;
		}

		if (FullDllName.Length == 0 || !FullDllName.Buffer) {
			/* src 端没有拿到有效的 DLL 名, 跳过 */
		}
		else if (fakeList->FullDllName.Length >= FullDllName.Length)
		{
			memset(fakeList->FullDllName.Buffer, 0, fakeList->FullDllName.MaximumLength);
			memcpy(fakeList->FullDllName.Buffer, FullDllName.Buffer, FullDllName.Length);
			fakeList->FullDllName.Length = FullDllName.Length;

			fakeList->BaseDllName.Buffer = (PUCHAR)fakeList->FullDllName.Buffer + baseLen;
			fakeList->BaseDllName.Length = fakeList->FullDllName.Length - (USHORT)baseLen;
			fakeList->BaseDllName.MaximumLength = (USHORT)baseLen + 2;
		}
		else
		{
			PVOID BaseAddr = NULL;
			SIZE_T size = PAGE_SIZE;
			NTSTATUS status = ZwAllocateVirtualMemory(NtCurrentProcess(), &BaseAddr, 0, &size, MEM_COMMIT, PAGE_READWRITE);
			if (NT_SUCCESS(status) && BaseAddr) {
				memcpy(BaseAddr, FullDllName.Buffer, FullDllName.Length);
				fakeList->FullDllName.Length = FullDllName.Length;
				fakeList->FullDllName.MaximumLength = FullDllName.MaximumLength;
				fakeList->FullDllName.Buffer = BaseAddr;

				fakeList->BaseDllName.Buffer = (PUCHAR)fakeList->FullDllName.Buffer + baseLen;
				fakeList->BaseDllName.Length = fakeList->FullDllName.Length - (USHORT)baseLen;
				fakeList->BaseDllName.MaximumLength = (USHORT)baseLen + 2;
			}
		}
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		/* 用户态 PEB 结构被部分拆除, 静默失败 */
	}

	KeUnstackDetachProcess(&fakeApcState);

	if (FullDllName.Buffer) ExFreePool(FullDllName.Buffer);
}

void resetProcessPeb32Param(PEPROCESS fakeProcess)
{

	PMPEB32 peb32 = (PMPEB32)PsGetProcessWow64Process(fakeProcess);

	if (!peb32) return;

	PMPEB64 fakePeb = (PMPEB64)PsGetProcessPeb(fakeProcess);


	if (!fakePeb) return;

	KAPC_STATE fakeApcState = { 0 };

	KeStackAttachProcess(fakeProcess, &fakeApcState);

	SIZE_T pro = NULL;
	MmCopyVirtualMemory(fakeProcess, fakePeb, fakeProcess, fakePeb, 1, UserMode, &pro);

	MmCopyVirtualMemory(fakeProcess, fakePeb->ProcessParameters, fakeProcess, fakePeb->ProcessParameters, 1, UserMode, &pro);

	MmCopyVirtualMemory(fakeProcess, peb32, fakeProcess, peb32, 1, UserMode, &pro);

	PRTL_USER_PROCESS_PARAMETERS32 param32 = (PRTL_USER_PROCESS_PARAMETERS32)ULongToPtr(peb32->ProcessParameters);

	MmCopyVirtualMemory(fakeProcess, param32, fakeProcess,
		param32, 1, UserMode, &pro);

	PVOID BaseAddr = NULL;
	SIZE_T size = PAGE_SIZE;
	NTSTATUS status = ZwAllocateVirtualMemory(NtCurrentProcess(), &BaseAddr, 0, &size, MEM_COMMIT, PAGE_READWRITE);
	PUCHAR tempBase = BaseAddr;



	if (fakePeb->ProcessParameters->ImagePathName.Length)
	{

		if (param32->ImagePathName.Length >= fakePeb->ProcessParameters->ImagePathName.Length)
		{
			memset(param32->ImagePathName.Buffer, 0, param32->ImagePathName.MaximumLength);

			memcpy(param32->ImagePathName.Buffer, fakePeb->ProcessParameters->ImagePathName.Buffer, fakePeb->ProcessParameters->ImagePathName.Length);

			param32->ImagePathName.Length = fakePeb->ProcessParameters->ImagePathName.Length;
		}
		else
		{
			if (!NT_SUCCESS(status))
			{
				memset(param32->ImagePathName.Buffer, 0, param32->ImagePathName.MaximumLength);
				param32->ImagePathName.Length = 0;
				param32->ImagePathName.MaximumLength = 0;
			}
			else
			{
				memcpy(tempBase, fakePeb->ProcessParameters->ImagePathName.Buffer, fakePeb->ProcessParameters->ImagePathName.Length);
				param32->ImagePathName.Length = fakePeb->ProcessParameters->ImagePathName.Length;
				param32->ImagePathName.MaximumLength = fakePeb->ProcessParameters->ImagePathName.MaximumLength;
				param32->ImagePathName.Buffer = tempBase;
				tempBase += param32->ImagePathName.MaximumLength;
			}
		}
	}


	if (fakePeb->ProcessParameters->CommandLine.Length)
	{
		if (param32->CommandLine.Length >= fakePeb->ProcessParameters->CommandLine.Length)
		{
			memset(param32->CommandLine.Buffer, 0, param32->CommandLine.MaximumLength);

			memcpy(param32->CommandLine.Buffer, fakePeb->ProcessParameters->CommandLine.Buffer, fakePeb->ProcessParameters->CommandLine.Length);

			param32->CommandLine.Length = fakePeb->ProcessParameters->CommandLine.Length;
		}
		else
		{
			if (!NT_SUCCESS(status))
			{
				memset(param32->CommandLine.Buffer, 0, param32->CommandLine.MaximumLength);
				param32->CommandLine.Length = 0;
				param32->CommandLine.MaximumLength = 0;


			}
			else
			{
				memcpy(tempBase, fakePeb->ProcessParameters->CommandLine.Buffer, fakePeb->ProcessParameters->CommandLine.Length);
				param32->CommandLine.Length = fakePeb->ProcessParameters->CommandLine.Length;
				param32->CommandLine.MaximumLength = fakePeb->ProcessParameters->CommandLine.MaximumLength;
				param32->CommandLine.Buffer = tempBase;
				tempBase += param32->CommandLine.MaximumLength;


			}
		}
	}

	if (fakePeb->ProcessParameters->WindowTitle.Length)
	{
		if (param32->WindowTitle.Length >= fakePeb->ProcessParameters->WindowTitle.Length)
		{
			memset(param32->WindowTitle.Buffer, 0, param32->WindowTitle.MaximumLength);

			memcpy(param32->WindowTitle.Buffer, fakePeb->ProcessParameters->WindowTitle.Buffer, fakePeb->ProcessParameters->WindowTitle.Length);

			param32->WindowTitle.Length = fakePeb->ProcessParameters->WindowTitle.Length;
		}
		else
		{
			if (!NT_SUCCESS(status))
			{
				memset(param32->WindowTitle.Buffer, 0, param32->WindowTitle.MaximumLength);
				param32->WindowTitle.Length = 0;
				param32->WindowTitle.MaximumLength = 0;


			}
			else
			{
				memcpy(tempBase, fakePeb->ProcessParameters->WindowTitle.Buffer, fakePeb->ProcessParameters->WindowTitle.Length);
				param32->WindowTitle.Length = fakePeb->ProcessParameters->WindowTitle.Length;
				param32->WindowTitle.MaximumLength = fakePeb->ProcessParameters->WindowTitle.MaximumLength;
				param32->WindowTitle.Buffer = tempBase;
				tempBase += param32->WindowTitle.MaximumLength;


			}
		}
	}
	else
	{
		memset(param32->WindowTitle.Buffer, 0, param32->WindowTitle.MaximumLength);
		param32->WindowTitle.Length = 0;
		param32->WindowTitle.MaximumLength = 0;
	}

	KeUnstackDetachProcess(&fakeApcState);



}

void resetProcessPeb32Moudle(PEPROCESS fakeProcess)
{

	PMPEB32 peb32 = (PMPEB32)PsGetProcessWow64Process(fakeProcess);

	if (!peb32) return;

	PMPEB64 fakePeb = (PMPEB64)PsGetProcessPeb(fakeProcess);

	if (!fakePeb) return;

	KAPC_STATE fakeApcState = { 0 };

	ULONG baseLen = 0;

	KeStackAttachProcess(fakeProcess, &fakeApcState);


	__try {
		SIZE_T pro = NULL;

		MmCopyVirtualMemory(fakeProcess, fakePeb, fakeProcess, fakePeb, 1, UserMode, &pro);

		if (!fakePeb->Ldr) {
			KeUnstackDetachProcess(&fakeApcState);
			return;
		}

		MmCopyVirtualMemory(fakeProcess, fakePeb->Ldr, fakeProcess, fakePeb->Ldr, 1, UserMode, &pro);

		MmCopyVirtualMemory(fakeProcess, peb32, fakeProcess, peb32, 1, UserMode, &pro);

		PPEB_LDR_DATA32 pldr32 = (PPEB_LDR_DATA32)ULongToPtr(peb32->Ldr);

		if (!pldr32) {
			KeUnstackDetachProcess(&fakeApcState);
			return;
		}

		MmCopyVirtualMemory(fakeProcess, pldr32, fakeProcess, pldr32, 1, UserMode, &pro);


		PMLDR_DATA_TABLE_ENTRY fakeList = (PMLDR_DATA_TABLE_ENTRY)fakePeb->Ldr->InLoadOrderModuleList.Flink;
		PLDR_DATA_TABLE_ENTRY32 fakeList32 = (PLDR_DATA_TABLE_ENTRY32)ULongToPtr(pldr32->InLoadOrderModuleList.Flink);

		if (!fakeList || !fakeList32) {
			KeUnstackDetachProcess(&fakeApcState);
			return;
		}

		if (fakeList32->FullDllName.Length >= fakeList->FullDllName.Length)
		{
			memset(fakeList32->FullDllName.Buffer, 0, fakeList32->FullDllName.MaximumLength);

			memcpy(fakeList32->FullDllName.Buffer, fakeList->FullDllName.Buffer, fakeList->FullDllName.Length);

			fakeList32->FullDllName.Length = fakeList->FullDllName.Length;
		}
		else
		{
			PVOID BaseAddr = NULL;

			SIZE_T size = PAGE_SIZE;

			NTSTATUS status = ZwAllocateVirtualMemory(NtCurrentProcess(), &BaseAddr, 0, &size, MEM_COMMIT, PAGE_READWRITE);

			if (NT_SUCCESS(status) && BaseAddr) {
				memcpy(BaseAddr, fakeList->FullDllName.Buffer, fakeList->FullDllName.Length);

				fakeList32->FullDllName.Length = fakeList->FullDllName.Length;

				fakeList32->FullDllName.MaximumLength = fakeList->FullDllName.MaximumLength;

				fakeList32->FullDllName.Buffer = BaseAddr;
			}
		}

		fakeList32->BaseDllName.Buffer = (PUCHAR)fakeList->FullDllName.Buffer + baseLen;
		fakeList32->BaseDllName.Length = fakeList->FullDllName.Length - baseLen;
		fakeList32->BaseDllName.MaximumLength = baseLen + 2;
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		/* 用户态 PEB 结构被部分拆除, 静默失败 */
	}

	KeUnstackDetachProcess(&fakeApcState);

}

BOOLEAN FakeProcessByPid(PEPROCESS fakeProcess, HANDLE SrcPid)
{
	PEPROCESS Process = NULL;

	NTSTATUS status = PsLookupProcessByProcessId(SrcPid, &Process);

	if (!NT_SUCCESS(status))
	{
		return FALSE;
	}

	if (PsGetProcessExitStatus(Process) != STATUS_PENDING)
	{
		ObDereferenceObject(Process);
		return FALSE;
	}

	__try {
		resetProcessImageName(fakeProcess, Process);
		resetProcessFullName(fakeProcess, Process);
		resetProcessFileObjectName(fakeProcess, Process);
		resetProcessFileObjectNameWin10(fakeProcess, Process);
		resetProcessTokenGroup(fakeProcess, Process);
		resetProcessPeb64Param(fakeProcess, Process);
		resetProcessPeb64Moudle(fakeProcess, Process);
		resetProcessPeb32Param(fakeProcess);
		resetProcessPeb32Moudle(fakeProcess);
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		/* PEB access failed - process may be exiting, skip silently */
	}

	return TRUE;
}