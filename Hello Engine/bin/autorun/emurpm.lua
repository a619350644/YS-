emurpm = {}

local function fileExists(filename)
  local f = io.open(filename, "r")
  if (f ~= nil) then
    f:close()
    return true
  else
    return false  -- 修复拼写错误：fale -> false
  end
end

if emurpm.OldOnProcessOpened ~= nil then
  MainForm.OnProcessOpened = emurpm.OldOnProcessOpened
  emurpm.OldOnProcessOpened = nil
end

emurpm.hookedOnProcessOpened = false

function emurpm.OnProcessOpened(processid, processhandle, caption)
  print("emurpm.OnProcessOpened")
  if frmEmuMemory and frmEmuMemory.cbAutoActivate.checked then
    --print("Doing autoactivate stuff")
    emurpm.emuSetAddress()
  end

  if emurpm.OldOnProcessOpened ~= nil then
    return emurpm.OldOnProcessOpened(processid, processhandle, caption)
  end
end

-- 查找 emurpm.frm 文件
local ced = gethelloengineDir()
local possiblepaths = {}
possiblepaths[1] = "emurpm.frm"
possiblepaths[2] = ced .. "emurpm.frm"
possiblepaths[3] = ced .. "autorun\\emurpm.frm"
possiblepaths[4] = ced .. "autorun\\emurpm.lfm"
possiblepaths[5] = "c:\\emurpm.frm"

local frmPath = nil
for i = 1, #possiblepaths do
  print("Checking for emurpm form at: " .. possiblepaths[i])
  if fileExists(possiblepaths[i]) then
    frmPath = possiblepaths[i]
    print("Found emurpm form at: " .. frmPath)
    break
  end
end

-- 如果找不到表单文件，创建一个简单的表单作为后备
local formCreated = false
if frmPath == nil then
  print("Failure finding emurpm.frm")
  frmEmuMemory = createForm(false)
  frmEmuMemory.Caption = "Emulator Memory Settings"
  frmEmuMemory.Width = 400
  frmEmuMemory.Height = 250
  
  -- 创建控件
  local lblAddress = createLabel(frmEmuMemory)
  lblAddress.Caption = "Base Address:"
  lblAddress.Left = 10
  lblAddress.Top = 20
  
  frmEmuMemory.edtAddress = createEdit(frmEmuMemory)
  frmEmuMemory.edtAddress.Text = "00400000"
  frmEmuMemory.edtAddress.Left = 120
  frmEmuMemory.edtAddress.Top = 20
  frmEmuMemory.edtAddress.Width = 100
  
  local lblVirtual0 = createLabel(frmEmuMemory)
  lblVirtual0.Caption = "Virtual Base:"
  lblVirtual0.Left = 10
  lblVirtual0.Top = 50
  
  frmEmuMemory.edtVirtual0 = createEdit(frmEmuMemory)
  frmEmuMemory.edtVirtual0.Text = "80000000"
  frmEmuMemory.edtVirtual0.Left = 120
  frmEmuMemory.edtVirtual0.Top = 50
  frmEmuMemory.edtVirtual0.Width = 100
  
  local lblMemsize = createLabel(frmEmuMemory)
  lblMemsize.Caption = "Memory Size:"
  lblMemsize.Left = 10
  lblMemsize.Top = 80
  
  frmEmuMemory.edtMemsize = createEdit(frmEmuMemory)
  frmEmuMemory.edtMemsize.Text = "100000"
  frmEmuMemory.edtMemsize.Left = 120
  frmEmuMemory.edtMemsize.Top = 80
  frmEmuMemory.edtMemsize.Width = 100
  
  frmEmuMemory.cbAutoActivate = createCheckBox(frmEmuMemory)
  frmEmuMemory.cbAutoActivate.Caption = "Auto activate on process open"
  frmEmuMemory.cbAutoActivate.Left = 10
  frmEmuMemory.cbAutoActivate.Top = 110
  frmEmuMemory.cbAutoActivate.Width = 200
  
  -- 按钮
  local btnOK = createButton(frmEmuMemory)
  btnOK.Caption = "OK"
  btnOK.Left = 100
  btnOK.Top = 150
  btnOK.ModalResult = mrOK
  
  local btnCancel = createButton(frmEmuMemory)
  btnCancel.Caption = "Cancel"
  btnCancel.Left = 200
  btnCancel.Top = 150
  btnCancel.ModalResult = mrCancel
  
  formCreated = true
  print("Created fallback form for emurpm")
else
  -- 加载表单文件
  print("Loading form from: " .. frmPath)
  local success, err = pcall(function()
    createFormFromFile(frmPath)
  end)
  
  if success then
    formCreated = true
  else
    print("Error loading form: " .. tostring(err))
    print("Using fallback form instead")
    -- 这里可以添加创建后备表单的代码
  end
end

-- 如果表单没有创建，显示错误并返回
if not formCreated then
  print("ERROR: Failed to create form. The emurpm script cannot continue.")
  return
end

-- 分配内存来存储模拟内存的基地址
local ar1, di1 = autoAssemble([[
  alloc(EmuBaseAddress, 8)
  alloc(EmuVirtualBaseAddress,8)
  alloc(EmuSize, 8)
  registersymbol(EmuBaseAddress)
  registersymbol(EmuSize)
  registersymbol(EmuVirtualBaseAddress)

  EmuVirtualBaseAddress:
  dq 80000000

  EmuBaseAddress:
  dq 0

  EmuSize:
  dq 100000
]], true)

local ar2, di2 = autoAssemble([[
  alloc(EmuRPM, 512)
  alloc(EmuWPM, 512)
  alloc(EmuVQE, 512)
  label(invalidlength)
  registersymbol(EmuRPM)
  registersymbol(EmuWPM)
  registersymbol(EmuVQE)

  EmuRPM:
  [64-bit]
  //rcx=hProcess
  //rdx=lpBaseAddress
  //r8=lpBuffer
  //r9=nSize
  //[rsp+28]=lpNumberOfBytesread
  
  //e.g: EmuBaseAddress=0x00400000
  //reading of address 0 should end up reading 0x00400000
  mov rax,[EmuVirtualBaseAddress]  
  sub rdx,rax

  mov rax,[EmuBaseAddress]
  add rdx,rax //adjust the address
  [/64-bit]

  [32-bit]
  //[esp+4]=hProcess
  //[esp+8]=lpBaseAddress
  //[esp+c]=lpBuffer
  //[esp+10]=nSize
  //[esp+14]=lpNumberOfBytesRead
  mov eax,[EmuVirtualBaseAddress]
  sub [esp+8],eax

  mov eax,[EmuBaseAddress]
  add [esp+8], eax //adjust address to read
  [/32-bit]
  jmp kernel32.ReadProcessMemory


  EmuWPM:
  [64-bit]
  mov rax,[EmuVirtualBaseAddress]
  sub rdx,rax
  mov rax,[EmuBaseAddress]
  add rdx,rax //adjust the address
  [/64-bit]

  [32-bit]
  mov eax,[EmuVirtualBaseAddress]
  sub [esp+8],eax

  mov eax,[EmuBaseAddress]
  add [esp+8], eax //adjust address to read
  [/32-bit]
  jmp kernel32.WriteProcessMemory

EmuVQE:
  //Take the base address and fill in the MBI
  [64-bit]
  //RCX=hProcess
  //RDX=lpAddress
  //R8=lpBuffer
  //R9=dwLength

  cmp r9,#48
  jb invalidlength

  mov rax,[EmuVirtualBaseAddress]
  add rax,[EmuSize]
  cmp rdx,rax
  jae invalidlength //actually unreadable, but has the same effect for ce
  
  mov rax,[EmuVirtualBaseAddress]
  cmp rdx,rax
  jae insideregion
  
  //not yet there

  
  and rdx,fffffffffffff000
  mov [r8+0],rdx //baseaddress
  mov [r8+8],rax
  mov [r8+10],1
  
  mov rax,[EmuVirtualBaseAddress]
  sub rax,rdx
  mov [r8+18],rax //region size
  mov dword ptr [r8+20],10000 //MEM_FREE
  mov dword ptr [r8+24],1
  mov dword ptr [r8+28],0  
  mov rax,#48 
  ret  
    
  
insideregion:
  and rdx,fffffffffffff000
  mov [r8+0],rdx //baseaddress

  mov rax,[EmuVirtualBaseAddress]
  mov [r8+8],rax //allocationbase
  mov [r8+10],0x40 //allocation protect: page execute read write (actually a dword, but store as qword to zero the unused bytes)


  mov rax,[EmuVirtualBaseAddress]
  sub rdx,rax
  mov rax,[EmuSize]
  sub rax,rdx



  mov [r8+18],rax  //RegionSize seen from base address
  mov dword ptr [r8+20],0x1000 //state : MEM_COMMIT
  mov dword ptr [r8+24],0x40 //protection: Page execute read write
  mov dword ptr [r8+28],0x20000 //type: mem_private

  mov rax,#48 //set the return size to 48 bytes
  ret

  invalidlength:
  xor rax,rax
  ret

  [/64-bit]

  [32-bit]
  push ebp
  mov ebp,esp
  //ebp+4=return address
  //ebp+8=hProcess
  //ebp+c=lpAddress
  //ebp+10=lpBuffer
  //ebp+14=dwLength
  xor eax,eax

  cmp [ebp+14],#28
  jb invalidlength

  mov ecx,[ebp+c]
  cmp ecx,[EmuSize]
  ja invalidlength //actually unreadable, but has the same effect for ce

  mov ecx,[ebp+10]

  mov eax,[ebp+c]
  and eax,fffff000
  mov [ecx+0],eax //baseaddress

  mov [ecx+4],80000000 //allocationbase
  mov [ecx+8],0x40 //allocation protect: page execute read write (actually a dword, but store as qword to zero the unused bytes)


  sub eax,80000000
  mov edx,[EmuSize]
  sub edx,eax


  mov [ecx+c],edx  //RegionSize seen from base address
  mov dword ptr [ecx+10],0x1000 //state : MEM_COMMIT
  mov dword ptr [ecx+14],0x40 //protection: Page execute read write
  mov dword ptr [ecx+18],0x20000 //type: mem_private



  mov eax,#28
  invalidlength:
  pop ebp
  ret 10
  [/32-bit]

]], true)

function emurpm.setEmuPointer()
  print("emurpm.setEmuPointer")
  setAPIPointer(1, getAddress("EmuRPM", true))
  setAPIPointer(2, getAddress("EmuWPM", true))
  setAPIPointer(3, getAddress("EmuVQE", true))
end

function emurpm.emuSetAddress(sender)
  print("emurpm.emuSetAddress")

  if onAPIPointerChange then
    onAPIPointerChange(nil)
  end

  setAPIPointer(1, windows_ReadProcessMemory)
  setAPIPointer(2, windows_WriteProcessMemory)
  setAPIPointer(3, windows_VirtualQueryEx)

  writeQwordLocal("EmuBaseAddress", getAddress(frmEmuMemory.edtAddress.Text))
  writeQwordLocal("EmuVirtualBaseAddress", tonumber(frmEmuMemory.edtVirtual0.Text, 16))
  writeQwordLocal("EmuSize", loadstring('return ' .. frmEmuMemory.edtMemsize.Text)())

  emurpm.setEmuPointer()

  if onAPIPointerChange then
    onAPIPointerChange(emurpm.setEmuPointer)
  end
end

-- 添加菜单选项来配置 EmuBaseAddress
if frmEmuMemory then
  local mf = getMainForm()
  local mi = createMenuItem(mf.Menu)
  mi.Caption = "Emulator Memory"
  mf.Menu.Items.insert(mf.Menu.Items.Count - 1, mi)

  local mi2 = createMenuItem(mf.Menu)
  mi2.Caption = "Set Base Address"
  mi2.OnClick = function(self)
    if frmEmuMemory.showModal() == mrOK then
      emurpm.settings.Value["baseaddress"] = frmEmuMemory.edtAddress.Text
      emurpm.settings.Value["virtual0"] = frmEmuMemory.edtVirtual0.Text    
      emurpm.settings.Value["memorysize"] = frmEmuMemory.edtMemsize.Text
      emurpm.settings.Value["autoactivate"] = frmEmuMemory.cbAutoActivate.Checked

      if frmEmuMemory.cbAutoActivate.Checked then
        if emurpm.hookedOnProcessOpened == false then
          emurpm.OldOnProcessOpened = MainForm.OnProcessOpened
          MainForm.OnProcessOpened = emurpm.OnProcessOpened
          emurpm.hookedOnProcessOpened = true
        end
      end
      
      emurpm.emuSetAddress(self)
    end
  end

  mi.add(mi2)

  emurpm.settings = getSettings("emurpm")
  local baseaddress = emurpm.settings.Value["baseaddress"]
  if baseaddress and baseaddress ~= '' then
    frmEmuMemory.edtAddress.Text = baseaddress
  end

  local memorysize = emurpm.settings.Value["memorysize"]
  if memorysize and memorysize ~= '' then
    frmEmuMemory.edtMemsize.Text = memorysize
  end

  local virtualbase = emurpm.settings.Value["virtual0"]
  if virtualbase and virtualbase ~= '' then
    frmEmuMemory.edtVirtual0.Text = virtualbase 
  end

  local autoactivate = emurpm.settings.Value["autoactivate"]
  frmEmuMemory.cbAutoActivate.Checked = (autoactivate == '1')

  if frmEmuMemory.cbAutoActivate.Checked then
    if emurpm.hookedOnProcessOpened == false then
      emurpm.OldOnProcessOpened = MainForm.OnProcessOpened
      MainForm.OnProcessOpened = emurpm.OnProcessOpened
      emurpm.hookedOnProcessOpened = true
    end
  end
else
  print("ERROR: Cannot create menu item - frmEmuMemory does not exist")
end

print("emurpm script loaded successfully")