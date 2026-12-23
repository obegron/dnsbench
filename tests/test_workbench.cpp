#include "benchmark/UdpResolver.h"
#include "model/ResolverModel.h"
#include "session/SessionStore.h"
#include "ui/ChecksWidget.h"
#include "ui/HistoryWidget.h"
#include "ui/InspectorWidget.h"
#include "ui/MainWindow.h"
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDir>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QSignalSpy>
#include <QSortFilterProxyModel>
#include <QSpinBox>
#include <QTabWidget>
#include <QTableView>
#include <QTableWidget>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>
#include <QTreeWidget>
#include <QUdpSocket>
#include <QtEndian>

namespace {
void word(QByteArray& p, quint16 value)
{
    char b[2];
    qToBigEndian(value, reinterpret_cast<uchar*>(b));
    p.append(b, 2);
}
class FixtureDns : public QObject {
public:
    QUdpSocket udp;
    QTcpServer tcp;
    bool drop = false, truncated = false;
    int rcode = 0, tcpQueries = 0, udpQueries = 0;
    quint16 queriedType = 0;
    FixtureDns()
    {
        connect(&udp, &QUdpSocket::readyRead, this, [this] {
            while (udp.hasPendingDatagrams()) {
                QByteArray q(udp.pendingDatagramSize(), '\0');
                QHostAddress sender;
                quint16 port;
                udp.readDatagram(q.data(), q.size(), &sender, &port);
                ++udpQueries;
                if (!drop)
                    udp.writeDatagram(answer(q, truncated), sender, port);
            }
        });
        connect(&tcp, &QTcpServer::newConnection, this, [this] {
            while (auto* socket = tcp.nextPendingConnection()) {
                auto buffer = std::make_shared<QByteArray>();
                connect(socket, &QTcpSocket::readyRead, this, [this, socket, buffer] {
                    *buffer += socket->readAll();
                    if (buffer->size() < 2)
                        return;
                    int size = qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(buffer->constData()));
                    if (buffer->size() < size + 2)
                        return;
                    ++tcpQueries;
                    auto response = answer(buffer->mid(2, size), false);
                    QByteArray frame;
                    word(frame, response.size());
                    frame += response;
                    socket->write(frame.left(1));
                    QTimer::singleShot(10, socket, [socket, frame] { socket->write(frame.mid(1)); });
                    buffer->clear();
                });
            }
        });
    }
    bool bind() { return tcp.listen(QHostAddress::LocalHost, 0) && udp.bind(QHostAddress::LocalHost, tcp.serverPort()); }
    ResolverEntry entry() const
    {
        ResolverEntry e;
        e.address = "127.0.0.1";
        e.port = tcp.serverPort();
        e.displayName = "Local fixture";
        e.id = ResolverModel::makeId(e);
        return e;
    }
    QByteArray answer(const QByteArray& query, bool tc)
    {
        if (query.size() < 17)
            return { };
        int end = 12;
        while (end < query.size() && query[end])
            end += 1 + static_cast<quint8>(query[end]);
        end += 5;
        if (end > query.size())
            return { };
        queriedType = qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(query.constData() + end - 4));
        QByteArray p = query.left(end);
        qToBigEndian<quint16>(0x8180 | rcode | (tc ? 0x0200 : 0), reinterpret_cast<uchar*>(p.data() + 2));
        qToBigEndian<quint16>(rcode || tc ? 0 : 1, reinterpret_cast<uchar*>(p.data() + 6));
        qToBigEndian<quint16>(0, reinterpret_cast<uchar*>(p.data() + 10));
        if (rcode || tc)
            return p;
        word(p, 0xc00c);
        word(p, queriedType);
        word(p, 1);
        p += QByteArray::fromHex("0000003c");
        auto data = queriedType == 28 ? QByteArray::fromHex("20010db8000000000000000000000001") : QByteArray::fromHex("c0000201");
        word(p, data.size());
        p += data;
        return p;
    }
};
QStringList files() { return QDir(SessionStore::directory()).entryList({ "*.json" }, QDir::Files, QDir::Time); }
QJsonObject newest()
{
    auto list = files();
    return list.isEmpty() ? QJsonObject() : SessionStore::load(SessionStore::directory() + '/' + list.first());
}
void selectAll(InspectorWidget& widget)
{
    auto* list = widget.findChild<QListWidget*>("inspectResolvers");
    for (int i = 0; i < list->count(); ++i)
        list->item(i)->setCheckState(Qt::Checked);
}
void screenshot(QWidget& w, const QString& name)
{
    const auto dir = qEnvironmentVariable("DNSBENCH_SCREENSHOT_DIR");
    if (!dir.isEmpty()) {
        QDir().mkpath(dir);
        w.grab().save(dir + '/' + name + ".png");
    }
}
}
class WorkbenchTest : public QObject {
    Q_OBJECT
private slots:
    void udpFallbackAndDnsErrors()
    {
        FixtureDns fixture;
        QVERIFY(fixture.bind());
        fixture.truncated = true;
        UdpResolver resolver(fixture.entry(), 1000);
        resolver.setQueryType(28);
        bool done = false, success = false;
        resolver.query("example.com", [&](double, bool ok) {
            success = ok;
            done = true;
        });
        QTRY_VERIFY_WITH_TIMEOUT(done, 2000);
        QVERIFY(success);
        QCOMPARE(fixture.tcpQueries, 1);
        QCOMPARE(fixture.queriedType, quint16(28));
        QCOMPARE(resolver.lastResponse().records[0].value, "2001:db8::1");
        QCOMPARE(resolver.lastQueryTransport(), "UDP → TCP");
        fixture.truncated = false;
        fixture.rcode = 2;
        done = false;
        resolver.query("example.com", [&](double, bool ok) {
            success = ok;
            done = true;
        });
        QTRY_VERIFY(done);
        QVERIFY(!success);
        QCOMPARE(resolver.lastOutcome(), "dns-response");
        QCOMPARE(resolver.lastResponse().status(), "SERVFAIL");
        fixture.drop = true;
        resolver.setTimeoutMs(30);
        done = false;
        resolver.query("example.com", [&](double, bool ok) {
            success = ok;
            done = true;
        });
        QTRY_VERIFY(done);
        QVERIFY(!success);
        QCOMPARE(resolver.lastOutcome(), "timeout");
        QVERIFY(resolver.lastResponsePacket().isEmpty());
    }
    void inspectSaveReopenRepeatAndCancel()
    {
        FixtureDns fixture;
        QVERIFY(fixture.bind());
        InspectorWidget widget;
        widget.resize(1200, 760);
        widget.show();
        widget.setResolvers({ fixture.entry() });
        selectAll(widget);
        widget.findChild<QLineEdit*>("inspectDomain")->setText("example.com");
        auto* types = widget.findChild<QComboBox*>("inspectType");
        types->setCurrentIndex(types->findData(28));
        QSignalSpy saved(&widget, &InspectorWidget::sessionSaved);
        widget.start();
        QTRY_COMPARE(saved.count(), 1);
        QVERIFY(!widget.isRunning());
        auto* results = widget.findChild<QTableWidget*>("inspectResults");
        QCOMPARE(results->rowCount(), 1);
        QCOMPARE(results->item(0, 2)->text(), "NOERROR");
        auto* records = widget.findChild<QTreeWidget*>("inspectRecords");
        QCOMPARE(records->topLevelItemCount(), 1);
        QCOMPARE(records->topLevelItem(0)->text(4), "2001:db8::1");
        auto session = newest();
        QCOMPARE(session["kind"].toString(), "inspect");
        QVERIFY(session["complete"].toBool());
        QCOMPARE(session["config"].toObject()["resolvers"].toArray().size(), 1);
        const auto originalId = session["id"];
        widget.openSession(session);
        QCOMPARE(results->item(0, 2)->text(), "NOERROR");
        widget.start();
        QTRY_COMPARE(saved.count(), 2);
        QVERIFY(newest()["id"] != originalId);
        fixture.drop = true;
        widget.start();
        widget.stop();
        QTRY_COMPARE(saved.count(), 3);
        QVERIFY(!newest()["complete"].toBool());
        QCOMPARE(results->item(0, 2)->text(), "Cancelled");
        fixture.drop = false;
        fixture.rcode = 2;
        widget.start();
        QTRY_COMPARE(saved.count(), 4);
        QCOMPARE(results->item(0, 2)->text(), "SERVFAIL");
        widget.openSession(session);
        screenshot(widget, "inspect");
    }
    void closingKeepsPartialInspection()
    {
        FixtureDns fixture;
        QVERIFY(fixture.bind());
        fixture.drop = true;
        InspectorWidget widget;
        widget.setResolvers({ fixture.entry() });
        selectAll(widget);
        widget.findChild<QLineEdit*>("inspectDomain")->setText("example.com");
        const auto count = files().size();
        widget.start();
        widget.shutdown();
        QCOMPARE(files().size(), count + 1);
        const auto session = newest();
        QVERIFY(!session["complete"].toBool());
        QCOMPARE(session["results"].toArray()[0].toObject()["outcome"].toString(), "cancelled");
    }
    void checksSaveReplayCancelAndClose()
    {
        FixtureDns fixture;
        QVERIFY(fixture.bind());
        ChecksWidget widget;
        widget.resize(1200, 800);
        widget.show();
        widget.setResolvers({ fixture.entry() });
        widget.findChild<QCheckBox*>("checkDnssec")->setChecked(false);
        widget.findChild<QCheckBox*>("checkRebinding")->setChecked(false);
        QSignalSpy saved(&widget, &ChecksWidget::sessionSaved);
        widget.start();
        QTRY_COMPARE(saved.count(), 1);
        auto* results = widget.findChild<QTableWidget*>("checksResults");
        QCOMPARE(results->item(0, 2)->text(), "Rewritten"); // Fixture synthesizes answers to nonexistent names.
        const auto session = newest();
        QCOMPARE(session["kind"].toString(), "checks");
        QVERIFY(session["complete"].toBool());
        QCOMPARE(session["results"].toArray()[0].toObject()["observations"].toArray().size(), 3);
        widget.openSession(session);
        QCOMPARE(results->item(0, 2)->text(), "Rewritten");
        widget.start();
        QTRY_COMPARE(saved.count(), 2);
        QVERIFY(newest()["config"].toObject()["nonce"] != session["config"].toObject()["nonce"]);
        fixture.drop = true;
        widget.start();
        widget.stop();
        QTRY_COMPARE(saved.count(), 3);
        QVERIFY(!newest()["complete"].toBool());
        QCOMPARE(results->item(0, 2)->text(), "Inconclusive");
        widget.openSession(session);
        screenshot(widget, "checks");
        widget.start();
        widget.shutdown();
        QVERIFY(!newest()["complete"].toBool());
        QCOMPARE(newest()["results"].toArray()[0].toObject()["observations"].toArray()[0].toObject()["outcome"].toString(), "cancelled");
    }
    void benchmarkHistoryAndReplay()
    {
        FixtureDns fixture;
        QVERIFY(fixture.bind());
        MainWindow window;
        window.resize(1200, 800);
        window.show();
        QTest::qWait(100);
        auto* table = window.findChild<QTableView*>("benchmarkResults");
        QVERIFY(table);
        auto* proxy = qobject_cast<QSortFilterProxyModel*>(table->model());
        QVERIFY(proxy);
        auto* model = qobject_cast<ResolverModel*>(proxy->sourceModel());
        QVERIFY(model);
        model->clear();
        model->addResolver(fixture.entry());
        window.findChild<QSpinBox*>("benchmarkSamples")->setValue(2);
        window.findChild<QSpinBox*>("benchmarkDelay")->setValue(0);
        auto* run = window.findChild<QPushButton*>("benchmarkRun");
        QVERIFY(run);
        const auto count = files().size();
        QTest::mouseClick(run, Qt::LeftButton);
        QTRY_COMPARE_WITH_TIMEOUT(files().size(), count + 1, 5000);
        auto session = newest();
        QCOMPARE(session["kind"].toString(), "benchmark");
        QVERIFY(session["complete"].toBool());
        auto e = SessionStore::resolverFromJson(session["results"].toArray()[0].toObject());
        QCOMPARE(e.samples.size(), 2);
        QVERIFY(!e.samples[0].domain.isEmpty());
        QCOMPARE(e.samples[0].rcode, 0);
        auto* history = window.findChild<HistoryWidget*>();
        QVERIFY(history);
        history->openRequested(session, false);
        QCOMPARE(model->entries()[0].samples.size(), 2);
        history->openRequested(session, true);
        QTRY_COMPARE_WITH_TIMEOUT(files().size(), count + 2, 5000);
        auto* tabs = window.findChild<QTabWidget*>("workspaces");
        QCOMPARE(tabs->count(), 4);
        screenshot(window, "benchmark");
        tabs->setCurrentWidget(history);
        QTest::qWait(20);
        screenshot(window, "history");
        auto* inspector = window.findChild<InspectorWidget*>();
        inspector->setResolvers({ fixture.entry() });
        selectAll(*inspector);
        inspector->findChild<QLineEdit*>("inspectDomain")->setText("example.com");
        fixture.drop = true;
        inspector->start();
        QVERIFY(!run->isEnabled());
        inspector->stop();
        QTRY_VERIFY(!inspector->isRunning());
        QVERIFY(run->isEnabled());
        auto* checks = window.findChild<ChecksWidget*>();
        checks->setResolvers({ fixture.entry() });
        checks->findChild<QTableWidget*>("checksResults")->item(0, 0)->setCheckState(Qt::Checked);
        checks->start();
        QVERIFY(!run->isEnabled());
        QVERIFY(!inspector->findChild<QPushButton*>("inspectRun")->isEnabled());
        checks->stop();
        QTRY_VERIFY(!checks->isRunning());
        QVERIFY(run->isEnabled());
        QVERIFY(inspector->findChild<QPushButton*>("inspectRun")->isEnabled());
        history->openRequested(newest(), false);
        QCOMPARE(tabs->currentWidget(), checks);
    }
    void savedSessionLeavesSetupAlone()
    {
        FixtureDns fixture;
        QVERIFY(fixture.bind());
        MainWindow window;
        window.show();
        QTest::qWait(100);
        auto* proxy = qobject_cast<QSortFilterProxyModel*>(window.findChild<QTableView*>("benchmarkResults")->model());
        auto* model = qobject_cast<ResolverModel*>(proxy->sourceModel());
        auto* samples = window.findChild<QSpinBox*>("benchmarkSamples");
        samples->setValue(37);
        const auto before = model->entries();
        QVERIFY(before.size() > 1);

        auto measured = fixture.entry();
        measured.status = ResolverStatus::Finished;
        auto session = SessionStore::create("benchmark", "Other machine",
            { { "samples", 12 }, { "passes", 1 }, { "delayMs", 0 }, { "domains", QJsonArray { "example.org" } }, { "randomNames", false } });
        session["results"] = QJsonArray { SessionStore::resolverToJson(measured) };
        session["complete"] = true;
        window.findChild<HistoryWidget*>()->openRequested(session, false);
        QCOMPARE(model->entries().size(), 1);
        QCOMPARE(samples->value(), 37);
        auto* banner = window.findChild<QWidget*>("sessionBanner");
        QVERIFY(banner->isVisible());

        QTest::mouseClick(window.findChild<QPushButton*>("sessionBack"), Qt::LeftButton);
        QVERIFY(!banner->isVisible());
        const auto after = model->entries();
        QCOMPARE(after.size(), before.size());
        for (int i = 0; i < after.size(); ++i)
            QCOMPARE(after[i].id, before[i].id);
    }
    void unselectedResolversAreSkippedAndRemembered()
    {
        QString id;
        {
            MainWindow window;
            window.show();
            QTest::qWait(100);
            auto* proxy = qobject_cast<QSortFilterProxyModel*>(window.findChild<QTableView*>("benchmarkResults")->model());
            auto* model = qobject_cast<ResolverModel*>(proxy->sourceModel());
            auto* run = window.findChild<QPushButton*>("benchmarkRun");
            const auto all = run->text();
            id = model->entries().last().id;
            QVERIFY(model->setData(model->index(model->rowCount() - 1, ResolverModel::TestColumn), Qt::Unchecked, Qt::CheckStateRole));
            QVERIFY(run->text() != all);
            window.close();
        }
        MainWindow window;
        window.show();
        QTest::qWait(100);
        auto* proxy = qobject_cast<QSortFilterProxyModel*>(window.findChild<QTableView*>("benchmarkResults")->model());
        const auto* entry = qobject_cast<ResolverModel*>(proxy->sourceModel())->find(id);
        QVERIFY(entry);
        QVERIFY(!entry->enabled);
    }
    void stoppingShowsPartialAnswer()
    {
        FixtureDns fixture;
        QVERIFY(fixture.bind());
        MainWindow window;
        window.show();
        QTest::qWait(100);
        auto* proxy = qobject_cast<QSortFilterProxyModel*>(window.findChild<QTableView*>("benchmarkResults")->model());
        auto* model = qobject_cast<ResolverModel*>(proxy->sourceModel());
        model->clear();
        model->addResolver(fixture.entry());
        window.findChild<QSpinBox*>("benchmarkSamples")->setValue(1000);
        window.findChild<QSpinBox*>("benchmarkDelay")->setValue(5);
        const auto count = files().size();
        QTest::mouseClick(window.findChild<QPushButton*>("benchmarkRun"), Qt::LeftButton);
        QTRY_VERIFY_WITH_TIMEOUT(!model->entries()[0].samples.isEmpty() && model->entries()[0].samples.size() >= 20, 10000);
        QTest::keyClick(&window, Qt::Key_Escape);
        QTRY_COMPARE_WITH_TIMEOUT(files().size(), count + 1, 5000);
        const auto headline = window.findChild<QLabel*>("resultHeadline")->text();
        QVERIFY2(headline.startsWith("Stopped early"), qPrintable(headline));
        QVERIFY(headline.contains("Local fixture"));
        QVERIFY(!newest()["complete"].toBool());
    }
};
int main(int argc, char** argv)
{
    QTemporaryDir storage;
    qputenv("XDG_DATA_HOME", storage.path().toUtf8());
    qputenv("XDG_CONFIG_HOME", storage.path().toUtf8());
    QApplication app(argc, argv);
    app.setOrganizationName("dnsbench-tests");
    app.setApplicationName("workbench");
    WorkbenchTest test;
    return QTest::qExec(&test, argc, argv);
}
#include "test_workbench.moc"
