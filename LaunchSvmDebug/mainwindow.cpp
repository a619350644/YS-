#include "mainwindow.h"
#include "./ui_mainwindow.h"
#include "UnloadSvmDebug.h"

#include <QDateTime>
#include <QInputDialog>
#include <QMessageBox>
#include <QFileInfo>
#include <QIcon>
#include <QFileIconProvider>
#include <QDir>
#include <QScrollBar>

#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>

// ─── 辅助：获取进程可执行文件完整路径 ───
static QString getProcessExePath(DWORD pid)
{
    QString path;
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hProc) {
        WCHAR buf[MAX_PATH] = {0};
        DWORD size = MAX_PATH;
        if (QueryFullProcessImageNameW(hProc, 0, buf, &size)) {
            path = QString::fromWCharArray(buf);
        }
        CloseHandle(hProc);
    }
    return path;
}

// ═══════════════════════════════════════════════════════════════════
// 构造 / 析构
// ═══════════════════════════════════════════════════════════════════

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
    , m_svmActive(false)
{
    ui->setupUi(this);

    // ── 连接按钮信号 ──
    connect(ui->btnLoadDriver,      &QPushButton::clicked, this, &MainWindow::onLoadDriver);
    connect(ui->btnUnloadDriver,    &QPushButton::clicked, this, &MainWindow::onUnloadDriver);
    connect(ui->btnShowStatus,      &QPushButton::clicked, this, &MainWindow::onShowStatus);

    connect(ui->btnProtectProcess,  &QPushButton::clicked, this, &MainWindow::onProtectProcess);
    connect(ui->btnLaunchCE,        &QPushButton::clicked, this, &MainWindow::onLaunchCE);
    connect(ui->btnClearAll,        &QPushButton::clicked, this, &MainWindow::onClearAll);

    connect(ui->btnElevate,         &QPushButton::clicked, this, &MainWindow::onElevate);
    connect(ui->btnUnelevate,       &QPushButton::clicked, this, &MainWindow::onUnelevate);
    connect(ui->btnTestElevation,   &QPushButton::clicked, this, &MainWindow::onTestElevation);

    connect(ui->btnRefreshProcesses,&QPushButton::clicked, this, &MainWindow::onRefreshProcesses);
    connect(ui->lineEditSearch,     &QLineEdit::textChanged, this, &MainWindow::onSearchProcesses);

    // ── 进程列表列宽 ──
    ui->treeWidgetProcesses->setColumnWidth(0, 190);
    ui->treeWidgetProcesses->setColumnWidth(1, 70);
    ui->treeWidgetProcesses->setIconSize(QSize(16, 16));

    // ── 定时器：每 3 秒检测 SVM 状态 ──
    m_statusTimer = new QTimer(this);
    connect(m_statusTimer, &QTimer::timeout, this, &MainWindow::onStatusTimer);
    m_statusTimer->start(3000);

    // ── 定时器：每 500ms 轮询驱动日志 ──
    m_logPollTimer = new QTimer(this);
    connect(m_logPollTimer, &QTimer::timeout, this, &MainWindow::onLogPollTimer);
    m_logPollTimer->start(500);

    // ── 初始化 ──
    onStatusTimer();          // 立刻检测一次
    populateProcessList();    // 填充进程列表

    log(QStringLiteral("SvmDebug Controller 已启动"));
}

MainWindow::~MainWindow()
{
    delete ui;
}

// ═══════════════════════════════════════════════════════════════════
// 日志输出 (本地 GUI 日志)
// ═══════════════════════════════════════════════════════════════════

void MainWindow::log(const QString &msg)
{
    QString ts = QDateTime::currentDateTime().toString("hh:mm:ss");
    ui->textBrowserLog->append(
        QStringLiteral("<span style='color:gray;'>[%1]</span> %2").arg(ts, msg.toHtmlEscaped()));
}

void MainWindow::logSuccess(const QString &msg)
{
    QString ts = QDateTime::currentDateTime().toString("hh:mm:ss");
    ui->textBrowserLog->append(
        QStringLiteral("<span style='color:gray;'>[%1]</span> <span style='color:#00aa00;'>[OK] %2</span>")
            .arg(ts, msg.toHtmlEscaped()));
}

void MainWindow::logError(const QString &msg)
{
    QString ts = QDateTime::currentDateTime().toString("hh:mm:ss");
    ui->textBrowserLog->append(
        QStringLiteral("<span style='color:gray;'>[%1]</span> <span style='color:#cc0000;'>[ERR] %2</span>")
            .arg(ts, msg.toHtmlEscaped()));
}

void MainWindow::logWarning(const QString &msg)
{
    QString ts = QDateTime::currentDateTime().toString("hh:mm:ss");
    ui->textBrowserLog->append(
        QStringLiteral("<span style='color:gray;'>[%1]</span> <span style='color:#cc8800;'>[WARN] %2</span>")
            .arg(ts, msg.toHtmlEscaped()));
}

// ═══════════════════════════════════════════════════════════════════
// SVM 状态指示灯 & 按钮状态
// ═══════════════════════════════════════════════════════════════════

void MainWindow::updateSvmIndicator(bool active)
{
    if (active) {
        ui->labelSvmIndicator->setStyleSheet("color: #00cc00; font-size: 24px;");
        ui->labelSvmStatus->setText(QStringLiteral("SVM 运行中"));
        ui->labelSvmStatus->setStyleSheet("font-size: 14px; font-weight: bold; color: #00aa00;");
    } else {
        ui->labelSvmIndicator->setStyleSheet("color: #cc0000; font-size: 24px;");
        ui->labelSvmStatus->setText(QStringLiteral("SVM 未启动"));
        ui->labelSvmStatus->setStyleSheet("font-size: 14px; font-weight: bold; color: #cc0000;");
    }
}

void MainWindow::updateButtonStates()
{
    bool ready = m_svmActive;

    // 卸载、状态查询始终可用
    ui->btnUnloadDriver->setEnabled(true);
    ui->btnShowStatus->setEnabled(true);
    ui->btnRefreshProcesses->setEnabled(true);

    // 加载按钮：SVM 已启动时禁用
    ui->btnLoadDriver->setEnabled(!ready);

    // 需要 SVM 就绪的按钮
    ui->btnProtectProcess->setEnabled(ready);
    ui->btnLaunchCE->setEnabled(ready);
    ui->btnClearAll->setEnabled(ready);
    ui->btnElevate->setEnabled(ready);
    ui->btnUnelevate->setEnabled(ready);
    ui->btnTestElevation->setEnabled(ready);
}

// ═══════════════════════════════════════════════════════════════════
// 定时器回调
// ═══════════════════════════════════════════════════════════════════

void MainWindow::onStatusTimer()
{
    bool hv  = IsHypervisorPresent();
    bool dev = IsDeviceAvailable();
    bool active = hv && dev;

    if (active != m_svmActive) {
        m_svmActive = active;
        updateSvmIndicator(active);
        if (active)
            logSuccess(QStringLiteral("检测到 SVM Hypervisor 已激活"));
        else
            logWarning(QStringLiteral("SVM 已离线"));
    }
    updateButtonStates();
}

// ═══════════════════════════════════════════════════════════════════
// 驱动日志轮询 — 每 500ms 从驱动环形缓冲区读取新日志
// ═══════════════════════════════════════════════════════════════════

void MainWindow::onLogPollTimer()
{
    // 设备不可用时不轮询
    if (!IsDeviceAvailable())
        return;

    char buf[SVM_LOG_READ_BUF_SIZE];
    int bytesRead = ReadDriverLog(buf, sizeof(buf));

    if (bytesRead <= 0)
        return;

    // 将驱动日志按行拆分, 逐行追加到 GUI 日志区
    QString text = QString::fromUtf8(buf, bytesRead);
    QStringList lines = text.split('\n', Qt::SkipEmptyParts);

    QString ts = QDateTime::currentDateTime().toString("hh:mm:ss");

    for (const QString &line : lines) {
        QString trimmed = line.trimmed();
        if (trimmed.isEmpty())
            continue;

        // 根据日志内容着色
        QString color = "#5599cc";  // 默认: 蓝色 (驱动日志)
        if (trimmed.contains("[ERROR]") || trimmed.contains("[ERR]") || trimmed.contains("[FAIL]"))
            color = "#cc0000";
        else if (trimmed.contains("[WARN]"))
            color = "#cc8800";
        else if (trimmed.contains("[OK]") || trimmed.contains("SUCCESS") || trimmed.contains("active"))
            color = "#00aa00";

        ui->textBrowserLog->append(
            QStringLiteral("<span style='color:gray;'>[%1]</span> "
                           "<span style='color:%2;'>%3</span>")
                .arg(ts, color, trimmed.toHtmlEscaped()));
    }

    // 自动滚动到底部
    QScrollBar *sb = ui->textBrowserLog->verticalScrollBar();
    sb->setValue(sb->maximum());
}

// ═══════════════════════════════════════════════════════════════════
// 进程列表
// ═══════════════════════════════════════════════════════════════════

void MainWindow::populateProcessList()
{
    ui->treeWidgetProcesses->clear();
    QFileIconProvider iconProvider;

    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) {
        logError(QStringLiteral("无法获取进程快照"));
        return;
    }

    PROCESSENTRY32W pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32W);

    if (Process32FirstW(hSnapshot, &pe32)) {
        do {
            QString name = QString::fromWCharArray(pe32.szExeFile);
            quint64 pid = pe32.th32ProcessID;

            auto *item = new QTreeWidgetItem();
            item->setText(0, name);
            item->setText(1, QString::number(pid));
            item->setData(1, Qt::UserRole, pid);

            // 尝试获取进程图标
            QString exePath = getProcessExePath(pid);
            if (!exePath.isEmpty()) {
                QFileInfo fi(exePath);
                QIcon ico = iconProvider.icon(fi);
                if (!ico.isNull())
                    item->setIcon(0, ico);
            }

            ui->treeWidgetProcesses->addTopLevelItem(item);

        } while (Process32NextW(hSnapshot, &pe32));
    }

    CloseHandle(hSnapshot);
    ui->treeWidgetProcesses->sortByColumn(0, Qt::AscendingOrder);
    log(QStringLiteral("进程列表已刷新 (共 %1 项)").arg(ui->treeWidgetProcesses->topLevelItemCount()));
}

void MainWindow::onRefreshProcesses()
{
    populateProcessList();
    onSearchProcesses(ui->lineEditSearch->text());
}

void MainWindow::onSearchProcesses(const QString &text)
{
    for (int i = 0; i < ui->treeWidgetProcesses->topLevelItemCount(); ++i) {
        QTreeWidgetItem *item = ui->treeWidgetProcesses->topLevelItem(i);
        bool match = text.isEmpty()
                     || item->text(0).contains(text, Qt::CaseInsensitive)
                     || item->text(1).contains(text);
        item->setHidden(!match);
    }
}

// ═══════════════════════════════════════════════════════════════════
// PID 获取（优先从列表选中，否则弹输入框）
// ═══════════════════════════════════════════════════════════════════

quint64 MainWindow::getSelectedPid()
{
    QTreeWidgetItem *cur = ui->treeWidgetProcesses->currentItem();
    if (cur) {
        return cur->data(1, Qt::UserRole).toUInt();
    }
    bool ok = false;
    int pid = QInputDialog::getInt(this,
                                   QStringLiteral("输入 PID"),
                                   QStringLiteral("请先在右侧列表选择进程，或手动输入 PID:"),
                                   0, 0, 999999, 1, &ok);
    return ok ? (quint64)pid : 0;
}

// ═══════════════════════════════════════════════════════════════════
// 驱动操作 Slot
// ═══════════════════════════════════════════════════════════════════

void MainWindow::onLoadDriver()
{
    log(QStringLiteral("正在加载 SvmDebug 驱动..."));
    setCursor(Qt::WaitCursor);
    QApplication::processEvents();

    BOOL ok = LoadDriver();
    DWORD lastError = GetLastError();   // 保存加载失败时的错误码
    setCursor(Qt::ArrowCursor);

    if (ok) {
        logSuccess(QStringLiteral("驱动加载成功，Hypervisor 已激活"));
    } else {
        logError(QStringLiteral("驱动加载失败，错误码: %1。请确认 SvmDebug.sys 在当前目录且以管理员运行").arg(lastError));
    }

    onStatusTimer();
}

void MainWindow::onUnloadDriver()
{
    log(QStringLiteral("正在卸载驱动（含 yeshen 服务）..."));
    setCursor(Qt::WaitCursor);
    QApplication::processEvents();

    BOOL ok = UnloadDriver();
    setCursor(Qt::ArrowCursor);

    if (ok) {
        logSuccess(QStringLiteral("驱动卸载完成"));
    } else {
        logError(QStringLiteral("驱动卸载失败"));
    }

    onStatusTimer();
    onRefreshProcesses();
}

void MainWindow::onShowStatus()
{
    bool hv  = IsHypervisorPresent();
    bool dev = IsDeviceAvailable();

    SYSTEM_INFO si;
    GetSystemInfo(&si);

    log(QStringLiteral("═══ SVM 状态 ═══"));
    log(QStringLiteral("  Hypervisor: %1").arg(hv ? "ACTIVE" : "NOT RUNNING"));
    log(QStringLiteral("  Device:     %1").arg(dev ? "OK" : "NOT AVAILABLE"));
    log(QStringLiteral("  CPU 核心:   %1").arg(si.dwNumberOfProcessors));
    log(QStringLiteral("  IOCTL codes:"));
    log(QStringLiteral("    PROTECT_PID   = 0x%1").arg((DWORD)IOCTL_SVM_PROTECT_PID, 8, 16, QChar('0')));
    log(QStringLiteral("    ELEVATE_PID   = 0x%1").arg((DWORD)IOCTL_SVM_ELEVATE_PID, 8, 16, QChar('0')));
    log(QStringLiteral("    UNELEVATE_PID = 0x%1").arg((DWORD)IOCTL_SVM_UNELEVATE_PID, 8, 16, QChar('0')));
    log(QStringLiteral("    CLEAR_ALL     = 0x%1").arg((DWORD)IOCTL_SVM_CLEAR_ALL, 8, 16, QChar('0')));

    if (hv && dev)
        logSuccess(QStringLiteral("SVM Guest 模式活跃"));
    else if (hv)
        logWarning(QStringLiteral("Hypervisor 活跃但设备不可用"));
    else
        logWarning(QStringLiteral("SVM 未激活"));
}

// ═══════════════════════════════════════════════════════════════════
// 进程保护 Slot
// ═══════════════════════════════════════════════════════════════════

void MainWindow::onProtectProcess()
{
    DWORD pid = getSelectedPid();
    if (!pid) return;

    PROTECT_INFO pi = {0};
    pi.Pid = (ULONG64)pid;

    log(QStringLiteral("正在保护进程 PID=%1 ...").arg(pid));
    if (SendIoctl(IOCTL_SVM_PROTECT_PID, &pi, sizeof(pi))) {
        logSuccess(QStringLiteral("PID %1 已保护").arg(pid));
    } else {
        logError(QStringLiteral("保护 PID %1 失败 (err=%2)").arg(pid).arg(GetLastError()));
    }
}

void MainWindow::onLaunchCE()
{
    log(QStringLiteral("正在以 SYSTEM 权限启动 CE 并保护..."));
    setCursor(Qt::WaitCursor);
    QApplication::processEvents();

    wchar_t cePath[MAX_PATH] = {0};
    GetCurrentDirectoryW(MAX_PATH, cePath);
    wcscat_s(cePath, L"\\yeshen.vmp.exe");

    if (GetFileAttributesW(cePath) == INVALID_FILE_ATTRIBUTES) {
        setCursor(Qt::ArrowCursor);
        logError(QStringLiteral("当前目录未找到 yeshen.vmp.exe"));
        return;
    }

    EnablePrivilege(SE_ASSIGNPRIMARYTOKEN_NAME);
    EnablePrivilege(SE_INCREASE_QUOTA_NAME);

    wchar_t cmdLine[MAX_PATH + 2];
    if (wcschr(cePath, L' '))
        swprintf_s(cmdLine, L"\"%s\"", cePath);
    else
        wcscpy_s(cmdLine, cePath);

    PROCESS_INFORMATION procInfo = {0};
    BOOL ok = CreateProcessAsSystem(cmdLine, &procInfo);

    if (!ok) {
        setCursor(Qt::ArrowCursor);
        logError(QStringLiteral("以 SYSTEM 启动 CE 失败 (err=%1)").arg(GetLastError()));
        return;
    }

    DWORD cePid = procInfo.dwProcessId;
    logSuccess(QStringLiteral("CE 已启动 (PID=%1)，等待初始化...").arg(cePid));

    WaitForInputIdle(procInfo.hProcess, 30000);
    Sleep(2000);

    PROTECT_INFO protInfo = {0};
    protInfo.Pid = (ULONG64)cePid;
    wcscpy_s(protInfo.ProcessName, L"yeshen.vmp.exe");
    if (SendIoctl(IOCTL_SVM_PROTECT_PID, &protInfo, sizeof(protInfo))) {
        logSuccess(QStringLiteral("CE PID=%1 已保护").arg(cePid));
    } else {
        logError(QStringLiteral("保护 CE 失败"));
    }

    // ★ [FIX] 注册 CE 为调试器 — 必须在 CE attach 目标之前完成
    // 没有这步, DebugApi 不认识 CE, NtDebugActiveProcess 被透传 → 错误 642
    ULONG64 regPid = (ULONG64)cePid;
    if (SendIoctl(IOCTL_DBG_REGISTER_DEBUGGER, &regPid, sizeof(regPid))) {
        logSuccess(QStringLiteral("CE PID=%1 已注册为调试器").arg(cePid));
    } else {
        logError(QStringLiteral("注册调试器失败"));
    }

    // 子进程也注册 (cheatengine-x86_64.exe 是实际执行 attach 的进程)
    Sleep(1000);
    DWORD childPid = GetProcessIdByName(L"cheatengine-x86_64.exe");
    if (childPid && childPid != cePid) {
        PROTECT_INFO pi2 = {0};
        pi2.Pid = (ULONG64)childPid;
        if (SendIoctl(IOCTL_SVM_PROTECT_PID, &pi2, sizeof(pi2)))
            logSuccess(QStringLiteral("CE 子进程 PID=%1 已保护").arg(childPid));

        // ★ 子进程也注册为调试器
        ULONG64 childRegPid = (ULONG64)childPid;
        if (SendIoctl(IOCTL_DBG_REGISTER_DEBUGGER, &childRegPid, sizeof(childRegPid)))
            logSuccess(QStringLiteral("CE 子进程 PID=%1 已注册为调试器").arg(childPid));
    }

    CloseHandle(procInfo.hThread);
    CloseHandle(procInfo.hProcess);
    setCursor(Qt::ArrowCursor);

    log(QStringLiteral(">>> 现在可以启动游戏 <<<"));
    onRefreshProcesses();
}

void MainWindow::onClearAll()
{
    log(QStringLiteral("正在清除所有保护和升权..."));
    if (SendIoctl(IOCTL_SVM_CLEAR_ALL, NULL, 0)) {
        logSuccess(QStringLiteral("所有保护和升权已清除"));
    } else {
        logError(QStringLiteral("清除失败 (err=%1)").arg(GetLastError()));
    }
}

// ═══════════════════════════════════════════════════════════════════
// 句柄权限 Slot
// ═══════════════════════════════════════════════════════════════════

void MainWindow::onElevate()
{
    DWORD pid = getSelectedPid();
    if (!pid) return;

    PROTECT_INFO pi = {0};
    pi.Pid = (ULONG64)pid;

    log(QStringLiteral("正在升权 PID=%1 ...").arg(pid));
    if (SendIoctl(IOCTL_SVM_ELEVATE_PID, &pi, sizeof(pi))) {
        logSuccess(QStringLiteral("PID %1 已升权（可绕过 ACE 句柄限制）").arg(pid));
    } else {
        logError(QStringLiteral("升权 PID %1 失败 (err=%2)").arg(pid).arg(GetLastError()));
    }
}

void MainWindow::onUnelevate()
{
    DWORD pid = getSelectedPid();
    if (!pid) return;

    PROTECT_INFO pi = {0};
    pi.Pid = (ULONG64)pid;

    log(QStringLiteral("正在取消升权 PID=%1 ...").arg(pid));
    if (SendIoctl(IOCTL_SVM_UNELEVATE_PID, &pi, sizeof(pi))) {
        logSuccess(QStringLiteral("PID %1 升权已取消").arg(pid));
    } else {
        logError(QStringLiteral("取消升权 PID %1 失败 (err=%2)").arg(pid).arg(GetLastError()));
    }
}

void MainWindow::onTestElevation()
{
    DWORD pid = getSelectedPid();
    if (!pid) return;

    log(QStringLiteral("═══ 测试升权 PID=%1 ═══").arg(pid));

    PROTECT_INFO selfInfo = {0};
    selfInfo.Pid = (ULONG64)GetCurrentProcessId();
    SendIoctl(IOCTL_SVM_PROTECT_PID, &selfInfo, sizeof(selfInfo));
    SendIoctl(IOCTL_SVM_ELEVATE_PID, &selfInfo, sizeof(selfInfo));
    log(QStringLiteral("  已注册并升权自身 (PID=%1)").arg(GetCurrentProcessId()));

    PROTECT_INFO pi = {0};
    pi.Pid = (ULONG64)pid;
    SendIoctl(IOCTL_SVM_ELEVATE_PID, &pi, sizeof(pi));
    log(QStringLiteral("  已升权目标 PID=%1").arg(pid));

    HANDLE hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (hProc) {
        logSuccess(QStringLiteral("  OpenProcess(ALL_ACCESS) 成功, handle=0x%1")
                       .arg((quintptr)hProc, 0, 16));

        BYTE buf[16] = {0};
        SIZE_T bytesRead = 0;
        if (ReadProcessMemory(hProc, (PVOID)0x7FFE0000, buf, sizeof(buf), &bytesRead)) {
            logSuccess(QStringLiteral("  ReadProcessMemory: %1 字节, [%2 %3 %4 %5]")
                           .arg(bytesRead)
                           .arg(buf[0], 2, 16, QChar('0'))
                           .arg(buf[1], 2, 16, QChar('0'))
                           .arg(buf[2], 2, 16, QChar('0'))
                           .arg(buf[3], 2, 16, QChar('0')));
        } else {
            logError(QStringLiteral("  ReadProcessMemory 失败 err=%1").arg(GetLastError()));
        }
        CloseHandle(hProc);
    } else {
        DWORD err = GetLastError();
        logError(QStringLiteral("  OpenProcess(ALL_ACCESS) 失败 err=%1%2")
                     .arg(err)
                     .arg(err == 5 ? " (ACCESS_DENIED)" : ""));

        HANDLE hLimited = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (hLimited) {
            logWarning(QStringLiteral("  QUERY_LIMITED 可以打开 → ACE 正在降权句柄"));
            CloseHandle(hLimited);
        } else {
            logWarning(QStringLiteral("  QUERY_LIMITED 也失败 → 进程可能不存在"));
        }
    }

    log(QStringLiteral("  请在 DbgView 中查看内核日志确认 hook 状态"));
}
