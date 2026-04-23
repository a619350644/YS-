/********************************************************************************
** Form generated from reading UI file 'mainwindow.ui'
**
** Created by: Qt User Interface Compiler version 6.10.2
**
** WARNING! All changes made in this file will be lost when recompiling UI file!
********************************************************************************/

#ifndef UI_MAINWINDOW_H
#define UI_MAINWINDOW_H

#include <QtCore/QVariant>
#include <QtGui/QIcon>
#include <QtWidgets/QApplication>
#include <QtWidgets/QGroupBox>
#include <QtWidgets/QHBoxLayout>
#include <QtWidgets/QHeaderView>
#include <QtWidgets/QLabel>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QMainWindow>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QSpacerItem>
#include <QtWidgets/QStatusBar>
#include <QtWidgets/QTextBrowser>
#include <QtWidgets/QTreeWidget>
#include <QtWidgets/QVBoxLayout>
#include <QtWidgets/QWidget>

QT_BEGIN_NAMESPACE

class Ui_MainWindow
{
public:
    QWidget *centralwidget;
    QVBoxLayout *verticalLayout_main;
    QHBoxLayout *horizontalLayout_top;
    QVBoxLayout *verticalLayout_buttons;
    QHBoxLayout *horizontalLayout_status;
    QLabel *labelSvmIndicator;
    QLabel *labelSvmStatus;
    QSpacerItem *horizontalSpacer_status;
    QGroupBox *groupBoxDriver;
    QHBoxLayout *hLayout_driver;
    QPushButton *btnLoadDriver;
    QPushButton *btnUnloadDriver;
    QPushButton *btnShowStatus;
    QGroupBox *groupBoxProtect;
    QHBoxLayout *hLayout_protect;
    QPushButton *btnProtectProcess;
    QPushButton *btnLaunchCE;
    QPushButton *btnClearAll;
    QGroupBox *groupBoxElevation;
    QHBoxLayout *hLayout_elevation;
    QPushButton *btnElevate;
    QPushButton *btnUnelevate;
    QPushButton *btnTestElevation;
    QSpacerItem *verticalSpacer_buttons;
    QGroupBox *groupBoxProcesses;
    QVBoxLayout *vLayout_processList;
    QHBoxLayout *hLayout_search;
    QLineEdit *lineEditSearch;
    QPushButton *btnRefreshProcesses;
    QTreeWidget *treeWidgetProcesses;
    QGroupBox *groupBoxLog;
    QVBoxLayout *vLayout_log;
    QTextBrowser *textBrowserLog;
    QStatusBar *statusbar;

    void setupUi(QMainWindow *MainWindow)
    {
        if (MainWindow->objectName().isEmpty())
            MainWindow->setObjectName("MainWindow");
        MainWindow->resize(920, 660);
        MainWindow->setMinimumSize(QSize(920, 660));
        QIcon icon;
        icon.addFile(QString::fromUtf8(":/iconImage/Gemini_Generated_Image_lheh4tlheh4tlheh.png"), QSize(), QIcon::Mode::Normal, QIcon::State::Off);
        MainWindow->setWindowIcon(icon);
        centralwidget = new QWidget(MainWindow);
        centralwidget->setObjectName("centralwidget");
        verticalLayout_main = new QVBoxLayout(centralwidget);
        verticalLayout_main->setObjectName("verticalLayout_main");
        horizontalLayout_top = new QHBoxLayout();
        horizontalLayout_top->setObjectName("horizontalLayout_top");
        verticalLayout_buttons = new QVBoxLayout();
        verticalLayout_buttons->setObjectName("verticalLayout_buttons");
        horizontalLayout_status = new QHBoxLayout();
        horizontalLayout_status->setObjectName("horizontalLayout_status");
        labelSvmIndicator = new QLabel(centralwidget);
        labelSvmIndicator->setObjectName("labelSvmIndicator");
        labelSvmIndicator->setMaximumSize(QSize(30, 30));
        labelSvmIndicator->setAlignment(Qt::AlignmentFlag::AlignCenter);

        horizontalLayout_status->addWidget(labelSvmIndicator);

        labelSvmStatus = new QLabel(centralwidget);
        labelSvmStatus->setObjectName("labelSvmStatus");

        horizontalLayout_status->addWidget(labelSvmStatus);

        horizontalSpacer_status = new QSpacerItem(0, 0, QSizePolicy::Policy::Expanding, QSizePolicy::Policy::Minimum);

        horizontalLayout_status->addItem(horizontalSpacer_status);


        verticalLayout_buttons->addLayout(horizontalLayout_status);

        groupBoxDriver = new QGroupBox(centralwidget);
        groupBoxDriver->setObjectName("groupBoxDriver");
        hLayout_driver = new QHBoxLayout(groupBoxDriver);
        hLayout_driver->setObjectName("hLayout_driver");
        btnLoadDriver = new QPushButton(groupBoxDriver);
        btnLoadDriver->setObjectName("btnLoadDriver");

        hLayout_driver->addWidget(btnLoadDriver);

        btnUnloadDriver = new QPushButton(groupBoxDriver);
        btnUnloadDriver->setObjectName("btnUnloadDriver");

        hLayout_driver->addWidget(btnUnloadDriver);

        btnShowStatus = new QPushButton(groupBoxDriver);
        btnShowStatus->setObjectName("btnShowStatus");

        hLayout_driver->addWidget(btnShowStatus);


        verticalLayout_buttons->addWidget(groupBoxDriver);

        groupBoxProtect = new QGroupBox(centralwidget);
        groupBoxProtect->setObjectName("groupBoxProtect");
        hLayout_protect = new QHBoxLayout(groupBoxProtect);
        hLayout_protect->setObjectName("hLayout_protect");
        btnProtectProcess = new QPushButton(groupBoxProtect);
        btnProtectProcess->setObjectName("btnProtectProcess");

        hLayout_protect->addWidget(btnProtectProcess);

        btnLaunchCE = new QPushButton(groupBoxProtect);
        btnLaunchCE->setObjectName("btnLaunchCE");

        hLayout_protect->addWidget(btnLaunchCE);

        btnClearAll = new QPushButton(groupBoxProtect);
        btnClearAll->setObjectName("btnClearAll");

        hLayout_protect->addWidget(btnClearAll);


        verticalLayout_buttons->addWidget(groupBoxProtect);

        groupBoxElevation = new QGroupBox(centralwidget);
        groupBoxElevation->setObjectName("groupBoxElevation");
        hLayout_elevation = new QHBoxLayout(groupBoxElevation);
        hLayout_elevation->setObjectName("hLayout_elevation");
        btnElevate = new QPushButton(groupBoxElevation);
        btnElevate->setObjectName("btnElevate");

        hLayout_elevation->addWidget(btnElevate);

        btnUnelevate = new QPushButton(groupBoxElevation);
        btnUnelevate->setObjectName("btnUnelevate");

        hLayout_elevation->addWidget(btnUnelevate);

        btnTestElevation = new QPushButton(groupBoxElevation);
        btnTestElevation->setObjectName("btnTestElevation");

        hLayout_elevation->addWidget(btnTestElevation);


        verticalLayout_buttons->addWidget(groupBoxElevation);

        verticalSpacer_buttons = new QSpacerItem(0, 0, QSizePolicy::Policy::Minimum, QSizePolicy::Policy::Expanding);

        verticalLayout_buttons->addItem(verticalSpacer_buttons);


        horizontalLayout_top->addLayout(verticalLayout_buttons);

        groupBoxProcesses = new QGroupBox(centralwidget);
        groupBoxProcesses->setObjectName("groupBoxProcesses");
        groupBoxProcesses->setMinimumSize(QSize(310, 0));
        vLayout_processList = new QVBoxLayout(groupBoxProcesses);
        vLayout_processList->setObjectName("vLayout_processList");
        hLayout_search = new QHBoxLayout();
        hLayout_search->setObjectName("hLayout_search");
        lineEditSearch = new QLineEdit(groupBoxProcesses);
        lineEditSearch->setObjectName("lineEditSearch");

        hLayout_search->addWidget(lineEditSearch);

        btnRefreshProcesses = new QPushButton(groupBoxProcesses);
        btnRefreshProcesses->setObjectName("btnRefreshProcesses");
        btnRefreshProcesses->setMaximumSize(QSize(60, 16777215));

        hLayout_search->addWidget(btnRefreshProcesses);


        vLayout_processList->addLayout(hLayout_search);

        treeWidgetProcesses = new QTreeWidget(groupBoxProcesses);
        treeWidgetProcesses->setObjectName("treeWidgetProcesses");
        treeWidgetProcesses->setRootIsDecorated(false);
        treeWidgetProcesses->setSortingEnabled(true);
        treeWidgetProcesses->setColumnCount(2);

        vLayout_processList->addWidget(treeWidgetProcesses);


        horizontalLayout_top->addWidget(groupBoxProcesses);


        verticalLayout_main->addLayout(horizontalLayout_top);

        groupBoxLog = new QGroupBox(centralwidget);
        groupBoxLog->setObjectName("groupBoxLog");
        groupBoxLog->setMaximumSize(QSize(16777215, 220));
        vLayout_log = new QVBoxLayout(groupBoxLog);
        vLayout_log->setObjectName("vLayout_log");
        textBrowserLog = new QTextBrowser(groupBoxLog);
        textBrowserLog->setObjectName("textBrowserLog");

        vLayout_log->addWidget(textBrowserLog);


        verticalLayout_main->addWidget(groupBoxLog);

        MainWindow->setCentralWidget(centralwidget);
        statusbar = new QStatusBar(MainWindow);
        statusbar->setObjectName("statusbar");
        MainWindow->setStatusBar(statusbar);

        retranslateUi(MainWindow);

        QMetaObject::connectSlotsByName(MainWindow);
    } // setupUi

    void retranslateUi(QMainWindow *MainWindow)
    {
        MainWindow->setWindowTitle(QCoreApplication::translate("MainWindow", "YS\345\220\257\345\212\250\345\231\250", nullptr));
        labelSvmIndicator->setStyleSheet(QCoreApplication::translate("MainWindow", "color: #cc0000; font-size: 24px;", nullptr));
        labelSvmIndicator->setText(QCoreApplication::translate("MainWindow", "\342\227\217", nullptr));
        labelSvmStatus->setStyleSheet(QCoreApplication::translate("MainWindow", "font-size: 14px; font-weight: bold;", nullptr));
        labelSvmStatus->setText(QCoreApplication::translate("MainWindow", "SVM \346\234\252\345\220\257\345\212\250", nullptr));
        groupBoxDriver->setTitle(QCoreApplication::translate("MainWindow", "\351\251\261\345\212\250\346\223\215\344\275\234", nullptr));
        btnLoadDriver->setText(QCoreApplication::translate("MainWindow", "\345\220\257\345\212\250 SVM", nullptr));
        btnUnloadDriver->setText(QCoreApplication::translate("MainWindow", "\345\215\270\350\275\275 SVM", nullptr));
        btnShowStatus->setText(QCoreApplication::translate("MainWindow", "\350\216\267\345\217\226\347\212\266\346\200\201", nullptr));
        groupBoxProtect->setTitle(QCoreApplication::translate("MainWindow", "\350\277\233\347\250\213\344\277\235\346\212\244", nullptr));
        btnProtectProcess->setText(QCoreApplication::translate("MainWindow", "\344\277\235\346\212\244\350\277\233\347\250\213", nullptr));
        btnLaunchCE->setText(QCoreApplication::translate("MainWindow", "\345\220\257\345\212\250\345\271\266\344\277\235\346\212\244 CE", nullptr));
        btnClearAll->setText(QCoreApplication::translate("MainWindow", "\346\270\205\351\231\244\346\211\200\346\234\211\344\277\235\346\212\244", nullptr));
        groupBoxElevation->setTitle(QCoreApplication::translate("MainWindow", "\345\217\245\346\237\204\346\235\203\351\231\220", nullptr));
        btnElevate->setText(QCoreApplication::translate("MainWindow", "\345\217\245\346\237\204\345\215\207\346\235\203", nullptr));
        btnUnelevate->setText(QCoreApplication::translate("MainWindow", "\345\217\226\346\266\210\345\215\207\346\235\203", nullptr));
        btnTestElevation->setText(QCoreApplication::translate("MainWindow", "\346\265\213\350\257\225\346\235\203\351\231\220", nullptr));
        groupBoxProcesses->setTitle(QCoreApplication::translate("MainWindow", "\347\263\273\347\273\237\350\277\233\347\250\213", nullptr));
        lineEditSearch->setPlaceholderText(QCoreApplication::translate("MainWindow", "\346\220\234\347\264\242\350\277\233\347\250\213...", nullptr));
        btnRefreshProcesses->setText(QCoreApplication::translate("MainWindow", "\345\210\267\346\226\260", nullptr));
        QTreeWidgetItem *___qtreewidgetitem = treeWidgetProcesses->headerItem();
        ___qtreewidgetitem->setText(1, QCoreApplication::translate("MainWindow", "PID", nullptr));
        ___qtreewidgetitem->setText(0, QCoreApplication::translate("MainWindow", "\350\277\233\347\250\213\345\220\215", nullptr));
        groupBoxLog->setTitle(QCoreApplication::translate("MainWindow", "\346\227\245\345\277\227", nullptr));
        textBrowserLog->setStyleSheet(QCoreApplication::translate("MainWindow", "font-family: Consolas, 'Courier New', monospace; font-size: 12px;", nullptr));
    } // retranslateUi

};

namespace Ui {
    class MainWindow: public Ui_MainWindow {};
} // namespace Ui

QT_END_NAMESPACE

#endif // UI_MAINWINDOW_H
