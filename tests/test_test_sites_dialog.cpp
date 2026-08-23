#include "ui/TestSitesDialog.h"

#include <QApplication>
#include <QClipboard>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QPushButton>
#include <QTimer>
#include <QtTest>

class TestTestSitesDialog : public QObject {
    Q_OBJECT

private slots:
    void addsNormalizesAndRemovesSites()
    {
        TestSitesDialog dialog({QStringLiteral("example.com"), QStringLiteral("qt.io")}, false);
        auto* input = dialog.findChild<QLineEdit*>(QStringLiteral("testSiteInput"));
        auto* list = dialog.findChild<QListWidget*>(QStringLiteral("testSitesList"));
        auto* remove = dialog.findChild<QPushButton*>(QStringLiteral("removeTestSitesButton"));
        QVERIFY(input);
        QVERIFY(list);
        QVERIFY(remove);

        input->setText(QStringLiteral(" OpenAI.COM. "));
        QTest::keyClick(input, Qt::Key_Return);
        QCOMPARE(dialog.sites(), QStringList({QStringLiteral("example.com"), QStringLiteral("qt.io"), QStringLiteral("openai.com")}));

        list->clearSelection();
        list->item(1)->setSelected(true);
        QTest::mouseClick(remove, Qt::LeftButton);
        QCOMPARE(dialog.sites(), QStringList({QStringLiteral("example.com"), QStringLiteral("openai.com")}));
    }

    void savesPendingInputAndRejectsAnEmptyList()
    {
        TestSitesDialog dialog({QStringLiteral("example.com")}, false);
        auto* input = dialog.findChild<QLineEdit*>(QStringLiteral("testSiteInput"));
        auto* list = dialog.findChild<QListWidget*>(QStringLiteral("testSitesList"));
        auto* remove = dialog.findChild<QPushButton*>(QStringLiteral("removeTestSitesButton"));

        input->setText(QStringLiteral("qt.io"));
        dialog.accept();
        QCOMPARE(dialog.result(), static_cast<int>(QDialog::Accepted));
        QCOMPARE(dialog.sites(), QStringList({QStringLiteral("example.com"), QStringLiteral("qt.io")}));

        TestSitesDialog emptyDialog({QStringLiteral("example.com")}, false);
        list = emptyDialog.findChild<QListWidget*>(QStringLiteral("testSitesList"));
        remove = emptyDialog.findChild<QPushButton*>(QStringLiteral("removeTestSitesButton"));
        list->item(0)->setSelected(true);
        QTest::mouseClick(remove, Qt::LeftButton);
        emptyDialog.accept();
        QVERIFY(emptyDialog.result() != QDialog::Accepted);
    }

    void contextMenuCopiesTheExistingSelection()
    {
        TestSitesDialog dialog({QStringLiteral("example.com"), QStringLiteral("qt.io")}, false);
        auto* list = dialog.findChild<QListWidget*>(QStringLiteral("testSitesList"));
        list->item(0)->setSelected(true);
        list->item(1)->setSelected(true);
        dialog.show();
        QApplication::processEvents();

        bool copyTriggered = false;
        QTimer::singleShot(0, this, [&copyTriggered]() {
            for (QWidget* widget : QApplication::topLevelWidgets()) {
                auto* menu = qobject_cast<QMenu*>(widget);
                if (!menu) {
                    continue;
                }
                for (QAction* action : menu->actions()) {
                    if (action->text() == QLatin1String("Copy Selected")) {
                        copyTriggered = true;
                        action->trigger();
                        menu->close();
                        return;
                    }
                }
            }
        });

        const QPoint position = list->visualItemRect(list->item(0)).center();
        QVERIFY(QMetaObject::invokeMethod(list, "customContextMenuRequested", Qt::DirectConnection, Q_ARG(QPoint, position)));
        QVERIFY(copyTriggered);
        QCOMPARE(QApplication::clipboard()->text(), QStringLiteral("example.com\nqt.io"));
    }
};

QTEST_MAIN(TestTestSitesDialog)
#include "test_test_sites_dialog.moc"
