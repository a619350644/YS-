#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QTimer>
#include <QTreeWidgetItem>

QT_BEGIN_NAMESPACE
namespace Ui {
class MainWindow;
}
QT_END_NAMESPACE

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

private slots:
    // 驱动操作
    void onLoadDriver();
    void onUnloadDriver();
    void onShowStatus();

    // 进程保护
    void onProtectProcess();
    void onLaunchCE();
    void onClearAll();

    // 句柄权限
    void onElevate();
    void onUnelevate();
    void onTestElevation();

    // 进程列表
    void onRefreshProcesses();
    void onSearchProcesses(const QString &text);

    // 定时器
    void onStatusTimer();
    void onLogPollTimer();

private:
    Ui::MainWindow *ui;
    QTimer *m_statusTimer;
    QTimer *m_logPollTimer;
    bool m_svmActive;

    // 辅助方法
    void log(const QString &msg);
    void logSuccess(const QString &msg);
    void logError(const QString &msg);
    void logWarning(const QString &msg);

    void updateSvmIndicator(bool active);
    void updateButtonStates();
    void populateProcessList();

    // 从进程列表获取选中的 PID，若无选中则弹对话框输入
    quint64 getSelectedPid();
};

#endif // MAINWINDOW_H
