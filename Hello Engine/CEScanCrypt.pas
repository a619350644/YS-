(**
 * @file CEScanCrypt.pas
 * @brief CE 扫描文件透明加密层 — XOR 流包装器
 *
 * [FIX-v34] 修复浮点数扫描数据损坏
 *
 * 根因:
 *   v33 的 XorBuffer 每次调用都从 key[0] 开始 XOR, 不管文件偏移。
 *   当写入块大小不是 8 的倍数时, 后续读写的 key 字节偏移错位:
 *
 *   写入 12 字节 (found=3, float=4B):
 *     bytes 0-7  XOR key[0-7]
 *     bytes 8-11 XOR key[0-3]
 *   下次写入 12 字节 (文件偏移 12):
 *     bytes 0-7  XOR key[0-7]  ← 应该用 key[4-7,0-3] (偏移12 mod 8 = 4)
 *     bytes 8-11 XOR key[0-3]  ← 完全错位
 *
 *   读回时作为大块读取, key 偏移又不同 → 数据损坏
 *
 * 修复:
 *   XOR key 字节索引 = (文件偏移 + 缓冲区内偏移) mod 8
 *   Read/Write 在调用 XorBuffer 前记录当前 Position
 *   确保无论写入块大小如何, 相同文件偏移总是用相同的 key 字节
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
  TXorFileStream = class(TFileStream)
  private
    FKey: QWord;
  public
    constructor Create(const AFileName: string; Mode: Word); overload;
    constructor Create(const AFileName: string; Mode: Word; Rights: Cardinal); overload;

    function Read(var Buffer; Count: Longint): Longint; override;
    function Write(const Buffer; Count: Longint): Longint; override;
  end;

procedure InitScanCryptKey;
function GetScanCryptKey: QWord;
function GenerateObfuscatedFileName(const basePrefix: string): string;
function GetObfuscatedScanFileName(const originalName: string): string;

implementation

var
  g_CryptKey: QWord = 0;
  g_KeyInitialized: Boolean = False;

  { 每个逻辑文件名对应一个固定的混淆名，进程生命周期内不变 }
  g_nameAddressTmp:   string = '';
  g_nameMemoryTmp:    string = '';
  g_nameAddressUndo:  string = '';
  g_nameMemoryUndo:   string = '';
  g_nameAddressFirst: string = '';
  g_nameMemoryFirst:  string = '';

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
  tick := QWord(Now * 86400000);
  pid := DWord(SysUtils.GetProcessID);
  {$endif}

  stackAddr := PtrUInt(@tick);

  entropy := tick;
  entropy := entropy xor (QWord(pid) shl 32);
  entropy := entropy xor (QWord(pid) shl 16);
  entropy := entropy xor stackAddr;
  entropy := entropy xor (stackAddr shl 17);

  entropy := entropy xor (entropy shr 23);
  entropy := entropy * QWord($2545F4914F6CDD1D);
  entropy := entropy xor (entropy shr 47);

  if entropy = 0 then entropy := $DEADBEEFCAFEBABE;

  g_CryptKey := entropy;
  g_KeyInitialized := True;
end;

(**
 * [OBFUSCATION] 文件名混淆 — 隐藏 First Scan 特征
 *
 * 将明确的文件名转换为随机的隐藏名称:
 *   ADDRESSES.FIRST  → ~a_[8位随机].bin
 *   MEMORY.FIRST     → ~m_[8位随机].bin
 *   ADDRESSES.TMP    → ~at_[8位随机].tmp
 *   MEMORY.TMP       → ~mt_[8位随机].tmp
 *   ADDRESSES.UNDO   → ~au_[8位随机].bak
 *   MEMORY.UNDO      → ~mu_[8位随机].bak
 *)
function GenerateObfuscatedFileName(const basePrefix: string): string;
const
  HexChars = '0123456789ABCDEF';
var
  i: Integer;
  randomValue: QWord;
begin
  randomValue := QWord(GetTickCount64) xor QWord(Random($FFFFFFFF)) xor GetScanCryptKey;
  Result := '~' + basePrefix + '_';

  for i := 0 to 7 do
  begin
    Result += HexChars[((randomValue shr (i * 4)) and $F) + 1];
  end;

  Result += '.bin';
end;

(**
 * 获取混淆后的文件名
 * 根据原始文件名返回对应的混淆名称
 *)
function GetObfuscatedScanFileName(const originalName: string): string;
var
  upper: string;
begin
  upper := UpperCase(originalName);
  { 用缓存的固定名，确保同一逻辑文件在整个进程内始终映射到相同的物理文件名 }
  if Pos('ADDRESSES.FIRST', upper) > 0 then
    Result := g_nameAddressFirst
  else if Pos('MEMORY.FIRST', upper) > 0 then
    Result := g_nameMemoryFirst
  else if Pos('ADDRESSES.UNDO', upper) > 0 then
    Result := g_nameAddressUndo
  else if Pos('MEMORY.UNDO', upper) > 0 then
    Result := g_nameMemoryUndo
  else if Pos('ADDRESSES.TMP', upper) > 0 then
    Result := g_nameAddressTmp
  else if Pos('MEMORY.TMP', upper) > 0 then
    Result := g_nameMemoryTmp
  else
    Result := originalName;
end;

function GetScanCryptKey: QWord;
begin
  if not g_KeyInitialized then InitScanCryptKey;
  Result := g_CryptKey;
end;

(**
 * [FIX-v34] XOR 加密/解密 — 基于文件偏移的 key 旋转
 *
 * @param Buf        数据缓冲区
 * @param Count      字节数
 * @param Key        8 字节密钥
 * @param FileOffset 本次操作在文件中的起始偏移
 *
 * key 字节索引 = (FileOffset + i) mod 8
 * 确保: 文件中同一偏移的字节, 无论在哪次 Read/Write 调用中处理,
 *       始终使用相同的 key 字节 → 加密解密完全对称
 *)
procedure XorBuffer(Buf: PByte; Count: Longint; Key: QWord; FileOffset: Int64);
var
  keyBytes: array[0..7] of Byte;
  keyOff: Integer;
  p8: PQWord;
  i, blocks, remain: Longint;
begin
  if (Count <= 0) or (Buf = nil) or (Key = 0) then Exit;

  PQWord(@keyBytes[0])^ := Key;

  { 计算起始 key 偏移 }
  keyOff := Integer(FileOffset mod 8);

  { 如果起始偏移不是 8 对齐, 先逐字节处理到对齐位置 }
  i := 0;
  while (i < Count) and (keyOff <> 0) do
  begin
    Buf^ := Buf^ xor keyBytes[keyOff];
    Inc(Buf);
    Inc(i);
    keyOff := (keyOff + 1) mod 8;
  end;

  { 现在 keyOff = 0, 可以 8 字节批量处理 }
  remain := Count - i;
  blocks := remain div 8;
  p8 := PQWord(Buf);
  while blocks > 0 do
  begin
    p8^ := p8^ xor Key;
    Inc(p8);
    Dec(blocks);
  end;

  { 尾部字节 }
  remain := remain mod 8;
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
 * Read — 读取并解密
 *
 * [FIX-v34] 在读取前记录文件偏移, 传给 XorBuffer
 *)
function TXorFileStream.Read(var Buffer; Count: Longint): Longint;
var
  fileOff: Int64;
begin
  fileOff := Self.Position;  { 记录读取前的文件偏移 }
  Result := inherited Read(Buffer, Count);
  if Result > 0 then
    XorBuffer(@Buffer, Result, FKey, fileOff);
end;

(**
 * Write — 加密后写入
 *
 * [FIX-v34] 在写入前记录文件偏移, 传给 XorBuffer
 *)
function TXorFileStream.Write(const Buffer; Count: Longint): Longint;
var
  tmpBuf: PByte;
  stackBuf: array[0..8191] of Byte;
  useStack: Boolean;
  fileOff: Int64;
begin
  if (Count <= 0) then
  begin
    Result := inherited Write(Buffer, Count);
    Exit;
  end;

  fileOff := Self.Position;  { 记录写入前的文件偏移 }

  useStack := (Count <= SizeOf(stackBuf));

  if useStack then
    tmpBuf := @stackBuf[0]
  else
    GetMem(tmpBuf, Count);

  try
    Move(Buffer, tmpBuf^, Count);
    XorBuffer(tmpBuf, Count, FKey, fileOff);
    Result := inherited Write(tmpBuf^, Count);
  finally
    if not useStack then
      FreeMem(tmpBuf);
  end;
end;

initialization
  { 进程启动时为每个逻辑文件名生成一次固定的混淆名，之后查表使用 }
  InitScanCryptKey;
  g_nameAddressTmp   := GenerateObfuscatedFileName('at');
  g_nameMemoryTmp    := GenerateObfuscatedFileName('mt');
  g_nameAddressUndo  := GenerateObfuscatedFileName('au');
  g_nameMemoryUndo   := GenerateObfuscatedFileName('mu');
  g_nameAddressFirst := GenerateObfuscatedFileName('a');
  g_nameMemoryFirst  := GenerateObfuscatedFileName('m');

end.
