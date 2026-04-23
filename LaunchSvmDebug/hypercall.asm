; Asm.asm - HyperCall 汇编实现
; 编译: ml64 /c Asm.asm
; 链接: cl.exe UnifiedController.cpp Asm.obj /Fe:Controller.exe /O2 /EHsc /DUSE_EXTERNAL_ASM

OPTION CASEMAP:NONE

.CODE

;---------------------------------------------------------------------
; unsigned __int64 HyperCall(
;     unsigned __int64 Cmd,     ; RCX (Windows x64 调用约定)
;     unsigned __int64 Arg1,    ; RDX
;     unsigned __int64 Arg2,    ; R8
;     unsigned __int64 Arg3     ; R9
; );
;
; 通过 VMMCALL 指令向 Hypervisor 发送命令
; 驱动端在 VMEXIT_VMMCALL handler 中处理
;
; 驱动端期望的寄存器布局：
;   RAX = Cmd (命令码) - 驱动端通过 vmcb->StateSaveArea.Rax 读取
;   RCX = Arg1 (参数1) - 驱动端通过 vpData->Guest_gpr.Rcx 读取
;   RDX = Arg2 (参数2)
;   R8  = Arg3 (参数3)
;
; 返回值：
;   RAX = Hypervisor 返回的结果 (驱动端设置 vmcb->StateSaveArea.Rax)
;---------------------------------------------------------------------
PUBLIC HyperCall
HyperCall PROC
    ; 保存非易失寄存器 (Windows x64 ABI)
    push rbx
    push rsi
    push rdi

    ; 重新排列参数以匹配驱动端期望
    ; 输入: RCX=Cmd, RDX=Arg1, R8=Arg2, R9=Arg3
    ; 输出: RAX=Cmd, RCX=Arg1, RDX=Arg2, R8=Arg3
    mov rax, rcx        ; RAX = Cmd (0x12345678 等)
    mov rcx, rdx        ; RCX = Arg1 (PID/HWND 等)
    mov rdx, r8         ; RDX = Arg2
    mov r8, r9          ; R8  = Arg3

    ; 执行 VMMCALL (AMD SVM 超级调用)
    ; 操作码: 0F 01 D9
    ; 这会触发 #VMEXIT (VMEXIT_VMMCALL)
    ; 驱动端 SvHandleVmExit 会处理这个命令
    vmmcall             ; 或者使用 db 0Fh, 01h, 0D9h

    ; VMMCALL 返回后，RAX 包含驱动端设置的返回值
    ; (驱动端通过 vmcb->StateSaveArea.Rax = 1 设置)

    ; 恢复非易失寄存器
    pop rdi
    pop rsi
    pop rbx

    ret
HyperCall ENDP

END