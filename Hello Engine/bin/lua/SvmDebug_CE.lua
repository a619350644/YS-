--[[
  SvmDebug CE Integration Script
  ================================
  在CE内部运行此脚本即可完成:
    1. 加载SvmDebug.sys驱动
    2. 注册CE自己为受保护调试器
    3. 保护CE进程(进程隐藏+窗口隐藏)
    4. 保护目标进程 + 建立影子调试附加
    5. 之后CE正常附加目标即可

  使用方法:
    CE菜单 -> Table -> Show Cheat Table Lua Script
    粘贴此脚本 -> Execute Script
    或: CE菜单 -> File -> Load .lua file

  前置条件:
    - SvmDebug.sys 放在CE同目录下 (或指定路径)
    - CE以管理员身份运行
--]]

-- ================================================================
-- Win32 API 常量
-- ================================================================
local GENERIC_READ          = 0x80000000
local GENERIC_WRITE         = 0x40000000
local OPEN_EXISTING         = 3
local FILE_ATTRIBUTE_NORMAL = 0x80
local INVALID_HANDLE_VALUE  = -1

local SC_MANAGER_ALL_ACCESS = 0xF003F
local SERVICE_ALL_ACCESS    = 0xF01FF
local SERVICE_KERNEL_DRIVER = 0x01
local SERVICE_DEMAND_START  = 0x03
local SERVICE_ERROR_NORMAL  = 0x01
local SERVICE_CONTROL_STOP  = 0x01

local FILE_DEVICE_UNKNOWN   = 0x22
local METHOD_BUFFERED       = 0
local FILE_ANY_ACCESS       = 0

-- ================================================================
-- CTL_CODE 宏
-- ================================================================
local function CTL_CODE(DeviceType, Function, Method, Access)
  return (DeviceType << 16) | (Access << 14) | (Function << 2) | Method
end

-- ================================================================
-- IOCTL 定义 (与驱动严格一致)
-- ================================================================
-- 保护IOCTL (0x820起)
local IOCTL_SVM_PROTECT_PID        = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x820, METHOD_BUFFERED, FILE_ANY_ACCESS)
local IOCTL_SVM_PROTECT_HWND       = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x821, METHOD_BUFFERED, FILE_ANY_ACCESS)
local IOCTL_SVM_PROTECT_CHILD_HWND = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x822, METHOD_BUFFERED, FILE_ANY_ACCESS)
local IOCTL_SVM_CLEAR_ALL          = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x823, METHOD_BUFFERED, FILE_ANY_ACCESS)
local IOCTL_SVM_DISABLE_CALLBACKS  = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x824, METHOD_BUFFERED, FILE_ANY_ACCESS)
local IOCTL_SVM_RESTORE_CALLBACKS  = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x825, METHOD_BUFFERED, FILE_ANY_ACCESS)

-- 调试IOCTL (0x830起)
local IOCTL_DBG_REGISTER_DEBUGGER    = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x830, METHOD_BUFFERED, FILE_ANY_ACCESS)
local IOCTL_DBG_ATTACH_PROCESS       = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x831, METHOD_BUFFERED, FILE_ANY_ACCESS)
local IOCTL_DBG_DETACH_PROCESS       = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x832, METHOD_BUFFERED, FILE_ANY_ACCESS)
local IOCTL_DBG_SET_HW_BREAKPOINT    = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x833, METHOD_BUFFERED, FILE_ANY_ACCESS)
local IOCTL_DBG_REMOVE_HW_BREAKPOINT = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x834, METHOD_BUFFERED, FILE_ANY_ACCESS)
local IOCTL_DBG_SET_SW_BREAKPOINT    = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x835, METHOD_BUFFERED, FILE_ANY_ACCESS)
local IOCTL_DBG_REMOVE_SW_BREAKPOINT = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x836, METHOD_BUFFERED, FILE_ANY_ACCESS)
local IOCTL_DBG_READ_SW_BREAKPOINT   = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x837, METHOD_BUFFERED, FILE_ANY_ACCESS)

-- ================================================================
-- 全局状态
-- ================================================================
local g_hDevice = nil    -- 驱动设备句柄
local g_driverPath = nil -- .sys文件路径

-- ================================================================
-- 底层: 打开设备
-- ================================================================
local function openDevice()
  if g_hDevice then return true end

  local hFile = executeCodeEx(0, nil, 'kernel32.dll', 'CreateFileW',
    '\\\\.\\SvmDebug',        -- lpFileName
    GENERIC_READ | GENERIC_WRITE,  -- dwDesiredAccess
    0,                         -- dwShareMode
    0,                         -- lpSecurityAttributes
    OPEN_EXISTING,             -- dwCreationDisposition
    FILE_ATTRIBUTE_NORMAL,     -- dwFlagsAndAttributes
    0)                         -- hTemplateFile

  if hFile == 0 or hFile == INVALID_HANDLE_VALUE or hFile == 0xFFFFFFFF or hFile == 0xFFFFFFFFFFFFFFFF then
    return false
  end

  g_hDevice = hFile
  return true
end

local function closeDevice()
  if g_hDevice then
    closeHandle(g_hDevice)
    g_hDevice = nil
  end
end

-- ================================================================
-- 底层: 发送 IOCTL
-- ================================================================
local function sendIoctl(code, inData, outSize)
  if not openDevice() then
    print('[!] Cannot open device')
    return false, nil
  end

  local inBuf = nil
  local inLen = 0
  if inData then
    inBuf = createMemoryStream()
    inBuf.write(inData)
    inLen = #inData
  end

  local outBuf = nil
  local outLen = 0
  if outSize and outSize > 0 then
    outBuf = allocateMemory(outSize)
    outLen = outSize
  end

  -- 使用CE的DeviceIoControl封装
  local mem_in = nil
  local mem_out = nil

  if inLen > 0 then
    mem_in = allocateMemory(inLen)
    writeBytes(mem_in, byteTableFromString(inData))
  end
  if outLen > 0 then
    mem_out = allocateMemory(outLen)
  end

  local bytesReturned = allocateMemory(4)
  writeInteger(bytesReturned, 0)

  local ok = executeCodeEx(0, nil, 'kernel32.dll', 'DeviceIoControl',
    g_hDevice,
    code,
    mem_in or 0,
    inLen,
    mem_out or 0,
    outLen,
    bytesReturned,
    0)

  local retBytes = readInteger(bytesReturned)
  deAllocateMemory(bytesReturned)

  local outData = nil
  if ok ~= 0 and mem_out and retBytes > 0 then
    outData = readBytes(mem_out, retBytes, true)
  end

  if mem_in then deAllocateMemory(mem_in) end
  if mem_out then deAllocateMemory(mem_out) end
  if inBuf then inBuf.destroy() end

  return (ok ~= 0), outData
end

-- ================================================================
-- 辅助: 打包结构体为字节串
-- ================================================================
local function packULONG64(val)
  -- little-endian 8 bytes
  local s = ''
  for i = 0, 7 do
    s = s .. string.char((val >> (i * 8)) & 0xFF)
  end
  return s
end

local function packULONG(val)
  local s = ''
  for i = 0, 3 do
    s = s .. string.char((val >> (i * 8)) & 0xFF)
  end
  return s
end

-- PROTECT_INFO: ULONG64 Pid + WCHAR[260] ProcessName
local function packProtectInfo(pid)
  local data = packULONG64(pid)
  -- 填充520字节的ProcessName (260 * 2 = 520 bytes WCHAR)
  data = data .. string.rep('\0', 520)
  return data
end

-- DBG_REGISTER_REQUEST: ULONG64 DebuggerPid
local function packRegisterRequest(pid)
  return packULONG64(pid)
end

-- DBG_ATTACH_REQUEST: ULONG64 TargetPid
local function packAttachRequest(pid)
  return packULONG64(pid)
end

-- HW_BREAKPOINT_REQUEST: ULONG64 Pid, ULONG64 Addr, ULONG Dr, ULONG Type, ULONG Len, ULONG64 Cr3
local function packHwBpRequest(pid, addr, drIndex, bpType, bpLen)
  return packULONG64(pid)
      .. packULONG64(addr)
      .. packULONG(drIndex)
      .. packULONG(bpType or 0)
      .. packULONG(bpLen or 0)
      .. packULONG64(0)  -- TargetCr3 (driver fills)
end

-- SW_BREAKPOINT_REQUEST: ULONG64 Pid, ULONG64 Addr, UCHAR Orig, ULONG64 Cr3
local function packSwBpRequest(pid, addr, origByte)
  return packULONG64(pid)
      .. packULONG64(addr)
      .. string.char(origByte or 0)
      .. string.rep('\0', 7)  -- padding + TargetCr3
end

-- ================================================================
-- SCM 驱动管理 (通过 executeCodeEx 调用 advapi32)
-- ================================================================
local function loadDriver(sysPath)
  print('[*] Loading driver: ' .. sysPath)

  local hSCM = executeCodeEx(0, nil, 'advapi32.dll', 'OpenSCManagerW', 0, 0, SC_MANAGER_ALL_ACCESS)
  if hSCM == 0 then
    print('[-] OpenSCManager failed (run as admin)')
    return false
  end

  -- 尝试打开已有服务
  local hService = executeCodeEx(0, nil, 'advapi32.dll', 'OpenServiceW',
    hSCM, 'SvmDebug', SERVICE_ALL_ACCESS)

  if hService == 0 then
    -- 创建新服务
    hService = executeCodeEx(0, nil, 'advapi32.dll', 'CreateServiceW',
      hSCM,                    -- hSCManager
      'SvmDebug',              -- lpServiceName
      'SvmDebug',              -- lpDisplayName
      SERVICE_ALL_ACCESS,      -- dwDesiredAccess
      SERVICE_KERNEL_DRIVER,   -- dwServiceType
      SERVICE_DEMAND_START,    -- dwStartType
      SERVICE_ERROR_NORMAL,    -- dwErrorControl
      sysPath,                 -- lpBinaryPathName
      0, 0, 0, 0, 0)          -- rest NULL

    if hService == 0 then
      print('[-] CreateService failed')
      executeCodeEx(0, nil, 'advapi32.dll', 'CloseServiceHandle', hSCM)
      return false
    end
    print('[+] Service created')
  end

  local ok = executeCodeEx(0, nil, 'advapi32.dll', 'StartServiceW', hService, 0, 0)
  if ok == 0 then
    local err = getLastError()
    if err == 1056 then -- ERROR_SERVICE_ALREADY_RUNNING
      print('[*] Driver already running')
    else
      print('[-] StartService failed: ' .. err)
    end
  else
    print('[+] Driver started')
  end

  executeCodeEx(0, nil, 'advapi32.dll', 'CloseServiceHandle', hService)
  executeCodeEx(0, nil, 'advapi32.dll', 'CloseServiceHandle', hSCM)
  return true
end

-- ================================================================
-- Hypervisor 检测
-- ================================================================
local function isHypervisorPresent()
  -- CPUID leaf 0x40000000 检测
  -- CE的Lua没有直接的CPUID, 我们通过能否打开设备来间接判断
  return openDevice()
end

-- ================================================================
-- 高级命令
-- ================================================================

function SVM_ProtectPid(pid)
  local ok = sendIoctl(IOCTL_SVM_PROTECT_PID, packProtectInfo(pid))
  if ok then print(string.format('[+] PID %d protected', pid))
  else print(string.format('[-] Protect PID %d failed', pid)) end
  return ok
end

function SVM_ProtectHwnd(hwnd)
  local ok = sendIoctl(IOCTL_SVM_PROTECT_HWND, packULONG64(hwnd))
  if ok then print(string.format('[+] HWND 0x%X protected', hwnd)) end
  return ok
end

function SVM_DisableCallbacks()
  return sendIoctl(IOCTL_SVM_DISABLE_CALLBACKS, nil)
end

function SVM_RestoreCallbacks()
  return sendIoctl(IOCTL_SVM_RESTORE_CALLBACKS, nil)
end

function SVM_ClearAll()
  return sendIoctl(IOCTL_SVM_CLEAR_ALL, nil)
end

function DBG_RegisterDebugger(pid)
  local ok = sendIoctl(IOCTL_DBG_REGISTER_DEBUGGER, packRegisterRequest(pid))
  if ok then print(string.format('[+] Debugger registered: PID %d', pid))
  else print('[-] Register debugger failed') end
  return ok
end

function DBG_AttachProcess(pid)
  local ok = sendIoctl(IOCTL_DBG_ATTACH_PROCESS, packAttachRequest(pid))
  if ok then print(string.format('[+] Debug attached: PID %d', pid))
  else print('[-] Attach failed') end
  return ok
end

function DBG_DetachProcess(pid)
  local ok = sendIoctl(IOCTL_DBG_DETACH_PROCESS, packAttachRequest(pid))
  if ok then print(string.format('[+] Debug detached: PID %d', pid)) end
  return ok
end

function DBG_SetHwBreakpoint(pid, addr, drIndex, bpType, bpLen)
  local ok = sendIoctl(IOCTL_DBG_SET_HW_BREAKPOINT,
    packHwBpRequest(pid, addr, drIndex, bpType, bpLen))
  local typeNames = { [0]='Execute', 'Write', 'IO', 'R/W' }
  if ok then
    print(string.format('[+] HW BP: DR%d @ 0x%X [%s]', drIndex, addr, typeNames[bpType] or '?'))
  else
    print('[-] Set HW BP failed')
  end
  return ok
end

function DBG_RemoveHwBreakpoint(pid, drIndex)
  local ok = sendIoctl(IOCTL_DBG_REMOVE_HW_BREAKPOINT,
    packHwBpRequest(pid, 0, drIndex, 0, 0))
  if ok then print(string.format('[+] HW BP removed: DR%d', drIndex)) end
  return ok
end

function DBG_SetSwBreakpoint(pid, addr)
  local reqSize = 8 + 8 + 1 + 7  -- Pid + Addr + Orig + pad/Cr3
  local ok, outData = sendIoctl(IOCTL_DBG_SET_SW_BREAKPOINT,
    packSwBpRequest(pid, addr, 0), reqSize)
  if ok and outData then
    local origByte = outData[17] or 0  -- offset 16 = OriginalByte
    print(string.format('[+] SW BP: 0x%X (orig=0x%02X)', addr, origByte))
    return true, origByte
  else
    print('[-] Set SW BP failed')
    return false, 0
  end
end

function DBG_RemoveSwBreakpoint(pid, addr, origByte)
  local ok = sendIoctl(IOCTL_DBG_REMOVE_SW_BREAKPOINT,
    packSwBpRequest(pid, addr, origByte))
  if ok then print(string.format('[+] SW BP removed: 0x%X', addr)) end
  return ok
end

-- ================================================================
-- 一键初始化: CE自保护 + 调试器注册
--
-- 调用此函数后, CE的所有调试操作(附加进程/设断点/读写内存)
-- 都会被NPT Hook拦截并走影子调试端口, 对ACE完全透明
-- ================================================================
function SVM_Init(driverPath)
  print('========================================')
  print('  SvmDebug CE Integration')
  print('========================================')
  print('')

  -- 1. 尝试加载驱动 (如果尚未加载)
  if not openDevice() then
    local sysPath = driverPath
    if not sysPath then
      -- 默认在CE目录下查找
      sysPath = getCheatEngineDir() .. '\\SvmDebug.sys'
    end
    print('[*] Loading driver...')
    loadDriver(sysPath)
    sleep(3000)

    if not openDevice() then
      print('[-] FAILED: Cannot communicate with driver')
      print('    Make sure SvmDebug.sys is in CE directory')
      print('    and CE is running as Administrator')
      return false
    end
  end
  print('[+] Driver: connected')

  -- 2. 获取CE自身PID
  local cePid = getCheatEngineProcessID()
  print(string.format('[+] CE PID: %d', cePid))

  -- 3. 注册CE为调试器
  print('[*] Registering CE as protected debugger...')
  DBG_RegisterDebugger(cePid)

  -- 4. 保护CE进程 (进程枚举隐藏)
  print('[*] Hiding CE process...')
  SVM_ProtectPid(cePid)

  -- 5. 保护CE主窗口
  local ceHwnd = getCEMainWindowHandle()
  if ceHwnd and ceHwnd ~= 0 then
    SVM_ProtectHwnd(ceHwnd)
    print(string.format('[+] CE window hidden: 0x%X', ceHwnd))
  end

  print('')
  print('=========================================')
  print('  CE is now PROTECTED + DEBUGGER')
  print('  Attach to any process normally.')
  print('  ACE sees: DebugPort=NULL, PEB=0')
  print('=========================================')
  print('')

  return true
end

-- ================================================================
-- 保护目标进程 (附加调试前调用)
-- ================================================================
function SVM_ProtectTarget(targetPid)
  if not targetPid then
    -- 如果已经在CE中打开了进程, 用CE的API获取
    targetPid = getOpenedProcessID()
  end
  if not targetPid or targetPid == 0 then
    print('[-] No target PID. Open a process in CE first.')
    return false
  end

  print(string.format('[*] Protecting target PID %d...', targetPid))
  SVM_ProtectPid(targetPid)
  DBG_AttachProcess(targetPid)

  print(string.format('[+] Target PID %d: protected + debug attached', targetPid))
  print('    Now attach CE debugger to this process normally.')
  return true
end

-- ================================================================
-- 一键完整流程: 初始化 + 保护目标
-- ================================================================
function SVM_Go(targetPid)
  if not SVM_Init() then return false end
  return SVM_ProtectTarget(targetPid)
end

-- ================================================================
-- 清理
-- ================================================================
function SVM_Cleanup()
  local pid = getOpenedProcessID()
  if pid and pid ~= 0 then
    DBG_DetachProcess(pid)
  end
  SVM_ClearAll()
  closeDevice()
  print('[+] Cleanup done')
end

-- ================================================================
-- CE 事件回调: 自动在附加进程时保护目标
-- ================================================================

-- 保存原始的openProcess回调
local originalOnOpenProcess = onOpenProcess

function onOpenProcess(processId)
  -- 调用原始回调
  if originalOnOpenProcess then
    originalOnOpenProcess(processId)
  end

  -- 如果驱动已连接, 自动保护新打开的目标进程
  if g_hDevice then
    print(string.format('[SVM] Auto-protecting opened process: PID %d', processId))
    SVM_ProtectPid(processId)
    DBG_AttachProcess(processId)
  end
end

-- ================================================================
-- 打印帮助
-- ================================================================
function SVM_Help()
  print([[
SvmDebug CE Commands:
=====================
  SVM_Init()              -- Load driver + register CE as debugger + hide CE
  SVM_Init("C:\\path\\SvmDebug.sys")  -- Specify driver path

  SVM_ProtectTarget()     -- Protect currently opened process
  SVM_ProtectTarget(pid)  -- Protect specific PID

  SVM_Go()                -- Init + protect current target (one shot)
  SVM_Go(pid)             -- Init + protect specific PID (one shot)

  SVM_ProtectPid(pid)     -- Just hide a process
  SVM_ProtectHwnd(hwnd)   -- Just hide a window

  DBG_SetHwBreakpoint(pid, addr, dr, type, len)
    -- dr: 0-3 (DR0-DR3)
    -- type: 0=Execute 1=Write 2=IO 3=R/W
    -- len: 0=1B 1=2B 2=8B 3=4B
  DBG_RemoveHwBreakpoint(pid, dr)

  DBG_SetSwBreakpoint(pid, addr)       -- Hidden INT3
  DBG_RemoveSwBreakpoint(pid, addr, origByte)

  SVM_Cleanup()           -- Detach + clear all protections

  SVM_Help()              -- This help

Typical workflow:
  1. Run CE as admin
  2. In CE Lua console: SVM_Init()
  3. Open target process in CE normally
  4. Target is auto-protected (onOpenProcess hook)
  5. Use CE debugger, set breakpoints, etc.
  6. All invisible to ACE
]])
end

-- ================================================================
-- 启动时自动打印帮助
-- ================================================================
print('')
print('[SvmDebug] CE integration script loaded!')
print('[SvmDebug] Type SVM_Help() for commands')
print('[SvmDebug] Quick start: SVM_Init() then open target in CE')
print('')
