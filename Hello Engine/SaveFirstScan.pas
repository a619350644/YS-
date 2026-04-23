unit SaveFirstScan;

{$MODE Delphi}


interface

uses
  {$ifdef darwin}
  macport, LCLType,
  {$endif}
  {$ifdef windows}
  windows,
  {$endif}
  sysutils, fileutil, LCLIntf, classes, CEFuncProc, commonTypeDefs, CEScanCrypt;

type TSaveFirstScanThread=class(tthread)
  private

  public
    folder: string;
    newscanmethod: boolean;
    memRegion: PMemoryRegions;
    pmemRegionPos: pinteger;
    buffer: pointer;  
    procedure execute; override;
    constructor create(folder: string; suspended: boolean; memRegion: PMemoryRegions; pmemRegionPos: pinteger; buffer: pointer); overload;
end;

implementation

{ [OBFUSCATION-v2] 隐藏文件属性，防止目录浏览器显示 }
procedure SetFileHidden(const filename: string);
begin
  {$ifdef windows}
  try
    SetFileAttributes(PChar(filename), FILE_ATTRIBUTE_HIDDEN);
  except
    { 忽略设置失败 }
  end;
  {$endif}
end;

procedure TSaveFirstScanThread.execute;
var //addressfile,memoryfile,newaddressfile,newmermoryfile: file;
    datatype: string[6];
    i: integer;

    p: ^byte;
    regioncount: integer;

    oldAddressFile,oldMemoryFile, newAddressFile, newMemoryFile: TXorFileStream;
    obfAddressTmp, obfMemoryTmp, obfAddressFirst, obfMemoryFirst: string;
begin
  if terminated then exit;

  { 生成混淆的文件名 }
  obfAddressTmp := folder + GetObfuscatedScanFileName('ADDRESSES.TMP');
  obfMemoryTmp := folder + GetObfuscatedScanFileName('MEMORY.TMP');
  obfAddressFirst := folder + GetObfuscatedScanFileName('ADDRESSES.FIRST');
  obfMemoryFirst := folder + GetObfuscatedScanFileName('MEMORY.FIRST');

  regioncount:=pmemregionPos^;

  if newscanmethod then
    dec(regioncount);

  //open the files
  oldAddressFile:=nil;
  oldMemoryFile:=nil;
  newAddressFile:=nil;
  newMemoryFile:=nil;


  try
    oldAddressFile:=TXorFileStream.Create(obfAddressTmp, fmopenread or fmShareDenyNone);
    oldMemoryFile:=TXorFileStream.Create(obfMemoryTmp, fmopenread or fmShareDenyNone);

    if terminated then exit;

    oldaddressfile.ReadBuffer(datatype, sizeof(datatype));

    if datatype='REGION' then
    begin
      //the scan was a unknown initial value scan, so the memory is stored in memory and not on the disk
      //save the memoryregions and memory to disk
      NewAddressFile:=TXorFileStream.Create(obfAddressFirst, fmCreate);
      NewMemoryFile:=TXorFileStream.Create(obfMemoryFirst, fmCreate);

      newAddressfile.WriteBuffer(datatype,sizeof(datatype));

      p:=buffer;
      for i:=0 to regioncount do  //no, not a bug
      begin
        newaddressfile.WriteBuffer(memregion^[i], sizeof(memregion^[i]));
        newmemoryfile.WriteBuffer(p^, memregion^[i].MemorySize);
        inc(p,memregion^[i].MemorySize);

        if terminated then exit;
      end;

      { [OBFUSCATION] 设置隐藏属性 }
      SetFileHidden(obfAddressFirst);
      SetFileHidden(obfMemoryFirst);
    end
    else
    begin
      //exact value scan or other scan that gives addresses
      //copy the results to addressesfirst.tmp and memoryfirst.tmp

      copyfile(pchar(obfAddressTmp),pchar(obfAddressFirst),false);
      if terminated then exit;
      copyfile(pchar(obfMemoryTmp),pchar(obfMemoryFirst),false);

      { [OBFUSCATION] 设置隐藏属性 }
      SetFileHidden(obfAddressFirst);
      SetFileHidden(obfMemoryFirst);
    end;

  finally
    if oldAddressFile<>nil then
      oldAddressFile.free;

    if oldmemoryfile<>nil then
      oldmemoryfile.free;

    if newaddressfile<>nil then
      newaddressfile.free;

    if newmemoryfile<>nil then
      newmemoryfile.free;
  end;
end;


constructor TSaveFirstScanThread.create(folder: string; suspended: boolean; memRegion: PMemoryRegions; pmemRegionPos: pinteger; buffer: pointer);
begin
  self.folder:=folder;
  newscanmethod:=true;
  self.memRegion:=memRegion;
  self.pmemRegionPos:=pmemRegionPos;
  self.buffer:=buffer;
  inherited create(suspended);
end;

end.
