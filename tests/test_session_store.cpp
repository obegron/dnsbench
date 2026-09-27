#include "session/SessionStore.h"
#include <QJsonArray>
#include <QJsonDocument>
#include <QTemporaryDir>
#include <QTest>
class SessionStoreTest : public QObject {
    Q_OBJECT
private slots:
    void roundTripsSamplesPassesAndMetadata()
    {
        QTemporaryDir dir;
        ResolverEntry e;
        e.address = "127.0.0.1";
        e.displayName = "Router";
        e.status = ResolverStatus::Finished;
        e.samples = { { 0, 1.125, true, { }, 0, "example.com", "2026-09-27T12:00:00.000Z", "dns-response", 0 },
            { 1, 0, false, "SERVFAIL", 0, "broken.example", { }, "dns-response", 2 } };
        e.passSamples = { e.samples };
        e.stats = Statistics::fromSamples({ 1.125 }, 2);
        e.uncachedSamples = e.samples;
        e.uncachedStats = e.stats;
        auto s = SessionStore::create("benchmark", "Before VPN",
            { { "samples", 2 }, { "passes", 1 }, { "delayMs", 50 }, { "domains", QJsonArray { "example.com" } }, { "randomNames", true } });
        s["results"] = QJsonArray { SessionStore::resolverToJson(e) };
        s["notes"] = "Office Wi-Fi";
        s["complete"] = true;
        QString error;
        QVERIFY2(SessionStore::save(s, &error, dir.filePath("session.json")), qPrintable(error));
        auto loaded = SessionStore::load(dir.filePath("session.json"), &error);
        QCOMPARE(loaded, s);
        auto restored = SessionStore::resolverFromJson(loaded["results"].toArray()[0].toObject());
        QCOMPARE(restored.stats.medianMs, 1.125);
        QCOMPARE(restored.samples[1].rcode, 2);
        QCOMPARE(restored.passSamples[0][0].domain, "example.com");
        QCOMPARE(restored.uncachedSamples.size(), 2);
        QVERIFY(SessionStore::describe(loaded).contains("Office Wi-Fi"));
    }
    void rejectsInvalidSessions()
    {
        QString error;
        QVERIFY(!SessionStore::validate({ }, &error));
        QVERIFY(!error.isEmpty());
        auto s = SessionStore::create("inspect", "Test", { { "domain", "example.com" }, { "queryType", 1 } });
        QVERIFY(SessionStore::validate(s));
        s["version"] = 2;
        QVERIFY(!SessionStore::validate(s));
        s["version"] = 1;
        s["id"] = "../../other-file";
        QVERIFY(!SessionStore::validate(s));
        s = SessionStore::create("inspect", "Test", { { "domain", "bad..name" }, { "queryType", 1 } });
        QVERIFY(!SessionStore::validate(s));
    }
    void comparesOnlyMatchingEndpointsAndWarnsAboutSettings()
    {
        ResolverEntry a;
        a.address = "127.0.0.1";
        a.stats = Statistics::fromSamples({ 10.0, 20.0 }, 2);
        auto before = SessionStore::create("benchmark", "Before", { { "samples", 2 } });
        before["results"] = QJsonArray { SessionStore::resolverToJson(a) };
        auto after = before;
        after["config"] = QJsonObject { { "samples", 3 } };
        a.stats = Statistics::fromSamples({ 5.0, 15.0 }, 2);
        after["results"] = QJsonArray { SessionStore::resolverToJson(a) };
        auto comparison = SessionStore::compare(before, after);
        QVERIFY(comparison.contains("Settings differ"));
        QVERIFY(comparison.contains("-5.000"));
        a.port = 5353;
        after["results"] = QJsonArray { SessionStore::resolverToJson(a) };
        comparison = SessionStore::compare(before, after);
        QVERIFY(comparison.contains("New resolver"));
        QVERIFY(comparison.contains("absent"));
    }
};
QTEST_GUILESS_MAIN(SessionStoreTest)
#include "test_session_store.moc"
