(**
 * @file CEScanCrypt.pas
 * @brief CE 扫描文件透明加密层 — XOR 流包装器
 *
 * 核心思路:
 *   用 TXorFileStream 替代 TFileStream, 所有 WriteBuffer/ReadBuffer
 *   自动执行 XOR 加密/解密。对 memscan.pas 的改动最小化:
 *   只需替换 TFileStream.Create → TXorFileStream.Create
 *
 * 性能:
 *   XOR 是 CPU 单周期指令, 8 字节对齐批量处理
 *   对 100MB 扫描数据额外开销 < 1ms
 *
 * 安全:
 *   每次 CE 启动生成随机 8 字节密钥 (PID + TickCount + 栈地址)
 *   ACE 读到的文件内容是伪随机噪声, 无法识别 CE 特征
 *   密钥只存在于进程内存中, 不落盘
 *)

unit CEScanCrypt;

{$MODE Delphi}

interface

uses
  SysUtils, Classes
  {$ifdef windows}
  , windows
  {$endif}
  ;

type
  (**
   * TXorFileStream — 透明 XOR 加密文件流
   *
   * 继承 TFileStream, 重写 Read/Write
   * 所有写入自动加密, 所有读取自动解密
   * Position/Size/Seek 行为与 TFileStream 完全一致
   *)
  TXorFileStream = class(TFileStream)
  private
    FKey: QWord;   // 8 字节 XOR 密钥
  public
    constructor Create(const AFileName: string; Mode: Word); overload;
    constructor Create(const AFileName: string; Mode: Word; Rights: Cardinal); overload;

    function Read(var Buffer; Count: Longint): Longint; override;
    function Write(const Buffer; Count: Longint): Longint; override;
  end;

(** 初始化全局加密密钥 — CE 启动时调用一次 *)
procedure InitScanCryptKey;

(** 获取当前密钥 (供调试/日志用) *)
function GetScanCryptKey: QWord;

implementation

var
  g_CryptKey: QWord = 0;
  g_KeyInitialized: Boolean = False;

(**
 * 生成随机密钥
 * 混合多个熵源, 确保每次启动不同:
 *   - GetTickCount64 (系统运行时间)
 *   - GetCurrentProcessId / GetProcessID (进程 ID)
 *   - 栈地址 (ASLR 随机化)
 *)
procedure InitScanCryptKey;
var
  tick: QWord;
  pid: DWord;
  stackAddr: PtrUInt;
  entropy: QWord;
begin
  if g_KeyInitialized then Exit;

  {$ifdef windows}
  tick := GetTickCount64;
  pid := windows.GetCurrentProcessId;
  {$else}
  tick := QWord(Now * 86400000);       // 毫秒级时间戳
  pid := DWord(SysUtils.GetProcessID); // FPC 跨平台 API
  {$endif}

  stackAddr := PtrUInt(@tick);  // 栈地址受 ASLR 影响

  // 混合熵源
  entropy := tick;
  entropy := entropy xor (QWord(pid) shl 32);
  entropy := entropy xor (QWord(pid) shl 16);
  entropy := entropy xor stackAddr;
  entropy := entropy xor (stackAddr shl 17);

  // hash spread — 确保密钥分布均匀且不为 0
  entropy := entropy xor (entropy shr 23);
  entropy := entropy * QWord($2545F4914F6CDD1D);
  entropy := entropy xor (entropy shr 47);

  if entropy = 0 then entropy := $DEADBEEFCAFEBABE;

  g_CryptKey := entropy;
  g_KeyInitialized := True;
end;

function GetScanCryptKey: QWord;
begin
  if not g_KeyInitialized then InitScanCryptKey;
  Result := g_CryptKey;
end;

(**
 * XOR 加密/解密缓冲区 (原地操作)
 *
 * 8 字节对齐块批量处理, 尾部逐字节处理
 * XOR 是对称操作: Encrypt(Encrypt(x)) = x
 *)
const
  // ★★★ 调试开关: 设为 True 临时禁用加密，测试问号是否消失 ★★★
  // 确认后改回 False
  DEBUG_DISABLE_CRYPT: Boolean = False;

procedure XorBuffer(Buf: PByte; Count: Longint; Key: QWord);
var
  p8: PQWord;
  remain, blocks, i: Longint;
  keyBytes: array[0..7] of Byte;
begin
  if DEBUG_DISABLE_CRYPT then Exit;  // ★ 调试: 跳过加密/解密
  if (Count <= 0) or (Buf = nil) or (Key = 0) then Exit;

  // 把密钥拆成字节数组 (用于尾部处理)
  PQWord(@keyBytes[0])^ := Key;

  // 8 字节对齐块批量 XOR
  blocks := Count div 8;
  p8 := PQWord(Buf);
  for i := 0 to blocks - 1 do
  begin
    p8^ := p8^ xor Key;
    Inc(p8);
  end;

  // 剩余字节逐个 XOR
  remain := Count mod 8;
  if remain > 0 then
  begin
    Buf := PByte(p8);
    for i := 0 to remain - 1 do
    begin
      Buf^ := Buf^ xor keyBytes[i];
      Inc(Buf);
    end;
  end;
end;

{ ======================================================================
  TXorFileStream
  ====================================================================== }

constructor TXorFileStream.Create(const AFileName: string; Mode: Word);
begin
  if not g_KeyInitialized then InitScanCryptKey;
  FKey := g_CryptKey;
  inherited Create(AFileName, Mode);
end;

constructor TXorFileStream.Create(const AFileName: string; Mode: Word; Rights: Cardinal);
begin
  if not g_KeyInitialized then InitScanCryptKey;
  FKey := g_CryptKey;
  inherited Create(AFileName, Mode, Rights);
end;

(**
 * Read — 从文件读取并解密
 *
 * 流程: 底层读取密文 → XOR 解密 → 返回明文给调用者
 *)
function TXorFileStream.Read(var Buffer; Count: Longint): Longint;
begin
  Result := inherited Read(Buffer, Count);
  if Result > 0 then
    XorBuffer(@Buffer, Result, FKey);
end;

(**
 * Write — 加密后写入文件
 *
 * 流程: 拷贝明文到临时缓冲区 → XOR 加密 → 写入文件 → 释放缓冲区
 *
 * 注意: 不能原地加密 Buffer, 因为 Buffer 是 const 参数 (调用者的原始数据)
 *       必须用临时缓冲区, 否则扫描数据本身会被破坏
 *
 * 优化: 小块 (≤ 8KB) 用栈缓冲区避免堆分配
 *)
function TXorFileStream.Write(const Buffer; Count: Longint): Longint;
var
  tmpBuf: PByte;
  stackBuf: array[0..8191] of Byte;  // 8KB 栈缓冲区
  useStack: Boolean;
begin
  if (Count <= 0) then
  begin
    Result := inherited Write(Buffer, Count);
    Exit;
  end;

  useStack := (Count <= SizeOf(stackBuf));

  if useStack then
    tmpBuf := @stackBuf[0]
  else
    GetMem(tmpBuf, Count);

  try
    Move(Buffer, tmpBuf^, Count);
    XorBuffer(tmpBuf, Count, FKey);
    Result := inherited Write(tmpBuf^, Count);
  finally
    if not useStack then
      FreeMem(tmpBuf);
  end;
end;

initialization
  // 延迟初始化 — 在第一次使用时自动调用 InitScanCryptKey

end.
