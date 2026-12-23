#include "checks/ResolverChecks.h"
#include "session/SessionStore.h"
#include <QHostAddress>
#include <QTemporaryDir>
#include <QTest>
#include <QtEndian>

namespace {
QJsonObject config()
{
    return { { "suiteVersion", 1 }, { "dnssec", true }, { "nxdomain", true }, { "rebinding", true }, { "filtering", true },
        { "filterDomain", "malware.testcategory.com" }, { "filterExpectation", "block" }, { "timeoutMs", 1000 }, { "nonce", "1234abcd" } };
}
void word(QByteArray& packet, quint16 value)
{
    char b[2];
    qToBigEndian(value, reinterpret_cast<uchar*>(b));
    packet.append(b, 2);
}
QJsonObject observation(const QJsonObject& probe, int rcode, QString address = { }, bool ad = false)
{
    auto packet = DnsPacket::buildQuery(probe["domain"].toString(), 123, probe["queryType"].toInt());
    packet.chop(11); // Remove the query OPT record.
    qToBigEndian<quint16>(0x8180 | rcode | (ad ? 0x20 : 0), reinterpret_cast<uchar*>(packet.data() + 2));
    qToBigEndian<quint16>(address.isEmpty() ? 0 : 1, reinterpret_cast<uchar*>(packet.data() + 6));
    qToBigEndian<quint16>(0, reinterpret_cast<uchar*>(packet.data() + 10));
    if (!address.isEmpty()) {
        word(packet, 0xc00c);
        word(packet, probe["queryType"].toInt());
        word(packet, 1);
        packet += QByteArray::fromHex("0000003c");
        QByteArray data;
        QHostAddress ip(address);
        if (probe["queryType"].toInt() == 28) {
            auto v6 = ip.toIPv6Address();
            data = QByteArray(reinterpret_cast<const char*>(v6.c), 16);
        } else {
            char bytes[4];
            qToBigEndian(ip.toIPv4Address(), reinterpret_cast<uchar*>(bytes));
            data = QByteArray(bytes, 4);
        }
        word(packet, data.size());
        packet += data;
    }
    return { { "probe", probe }, { "packet", QString::fromLatin1(packet.toBase64()) }, { "outcome", "dns-response" } };
}
QJsonArray passing(const QJsonObject& c)
{
    QJsonArray result;
    for (const auto& v : ResolverChecks::probes(c, c["nonce"].toString())) {
        const auto p = v.toObject();
        const auto id = p["id"].toString();
        int rcode = 3;
        QString address;
        bool ad = false;
        if (id == "control" || id == "dnssec-valid" || id == "dnssec-cd") {
            rcode = 0;
            address = "192.0.2.1";
            ad = id == "dnssec-valid";
        }
        if (id == "dnssec-bogus")
            rcode = 2;
        if (id.startsWith("rebind-control")) {
            rcode = 0;
            address = p["expectedAddress"].toString();
        }
        result.append(observation(p, rcode, address, ad));
    }
    return result;
}
void change(QJsonArray& observations, const QString& id, int rcode, const QString& address = { }, bool ad = false)
{
    for (int i = 0; i < observations.size(); ++i) {
        const auto p = observations[i].toObject()["probe"].toObject();
        if (p["id"] != id)
            continue;
        auto o = observation(p, qMax(0, rcode), address, ad);
        if (rcode < 0) {
            o["outcome"] = "timeout";
            o["packet"] = "";
        }
        observations[i] = o;
        return;
    }
    QFAIL("Unknown probe ID");
}
QString verdict(const QJsonObject& c, const QJsonArray& observations, const QString& id)
{
    for (const auto& f : ResolverChecks::evaluate(c, observations))
        if (f.id == id)
            return f.verdict;
    return "missing";
}
}
class ResolverChecksTest : public QObject {
    Q_OBJECT
private slots:
    void passingAndWireFlags()
    {
        const auto c = config();
        const auto o = passing(c);
        QCOMPARE(o.size(), 17);
        for (const auto& f : ResolverChecks::evaluate(c, o))
            QCOMPARE(f.verdict, "Pass");
        QVERIFY(ResolverChecks::validateConfig(c));
        auto query = DnsPacket::buildQuery("example.com", 1, 1, true);
        QCOMPARE(qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(query.constData() + 2)), quint16(0x0110));
        query = DnsPacket::buildQuery("example.com", 1);
        QCOMPARE(qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(query.constData() + 2)), quint16(0x0100));
    }
    void dnssec_data()
    {
        QTest::addColumn<QString>("probe");
        QTest::addColumn<int>("rcode");
        QTest::addColumn<QString>("address");
        QTest::addColumn<QString>("expected");
        QTest::newRow("bogus-accepted") << "dnssec-bogus" << 0 << "192.0.2.1" << "Fail";
        QTest::newRow("bogus-timeout") << "dnssec-bogus" << -1 << "" << "Inconclusive";
        QTest::newRow("bogus-sinkhole") << "dnssec-bogus" << 0 << "0.0.0.0" << "Inconclusive";
        QTest::newRow("cd-servfail") << "dnssec-cd" << 2 << "" << "Inconclusive";
        QTest::newRow("cd-timeout") << "dnssec-cd" << -1 << "" << "Inconclusive";
        QTest::newRow("no-ad") << "dnssec-valid" << 0 << "192.0.2.1" << "Inconclusive";
    }
    void dnssec()
    {
        QFETCH(QString, probe);
        QFETCH(int, rcode);
        QFETCH(QString, address);
        QFETCH(QString, expected);
        auto c = config();
        auto o = passing(c);
        change(o, probe, rcode, address);
        QCOMPARE(verdict(c, o, "dnssec"), expected);
    }
    void negativeAndPrivateAnswers()
    {
        auto c = config();
        auto o = passing(c);
        change(o, "nx-live", 0, "192.0.2.2");
        QCOMPARE(verdict(c, o, "nxdomain"), "Fail");
        change(o, "nx-live", 0);
        QCOMPARE(verdict(c, o, "nxdomain"), "Inconclusive");
        change(o, "nx-live", -1);
        QCOMPARE(verdict(c, o, "nxdomain"), "Inconclusive");
        change(o, "rebind-control6", 3);
        QCOMPARE(verdict(c, o, "rebinding"), "Inconclusive");
        change(o, "rebind-127-0-0-1", 0, "127.0.0.1");
        QCOMPARE(verdict(c, o, "rebinding"), "Fail");
        o = passing(c);
        change(o, "rebind-fc00--1", 0, "fc00::1");
        QCOMPARE(verdict(c, o, "rebinding"), "Fail");
        o = passing(c);
        change(o, "rebind-10-0-0-1", -1);
        QCOMPARE(verdict(c, o, "rebinding"), "Inconclusive");
        change(o, "control", -1);
        for (const auto& f : ResolverChecks::evaluate(c, o))
            QCOMPARE(f.verdict, "Inconclusive");
    }
    void filtering()
    {
        auto c = config();
        auto o = passing(c);
        change(o, "filter-a", 0, "0.0.0.0");
        change(o, "filter-aaaa", 0, "::");
        QCOMPARE(verdict(c, o, "filtering"), "Pass");
        change(o, "filter-aaaa", -1);
        QCOMPARE(verdict(c, o, "filtering"), "Inconclusive");
        change(o, "filter-aaaa", 0, "2001:db8::1");
        QCOMPARE(verdict(c, o, "filtering"), "Fail");
        c["filterExpectation"] = "allow";
        QCOMPARE(verdict(c, o, "filtering"), "Pass");
        o = passing(c);
        QCOMPARE(verdict(c, o, "filtering"), "Fail");
    }
    void persistenceAndUntrustedEvidence()
    {
        auto c = config();
        auto o = passing(c);
        ResolverEntry e;
        e.address = "127.0.0.1";
        e.port = 53;
        auto resolver = SessionStore::resolverToJson(e, false);
        c["resolvers"] = QJsonArray { resolver };
        auto session = SessionStore::create("checks", "Fixture checks", c);
        session["results"] = QJsonArray { QJsonObject { { "resolver", resolver }, { "observations", o } } };
        QTemporaryDir dir;
        const auto path = dir.filePath("checks.json");
        QString error;
        QVERIFY2(SessionStore::save(session, &error, path), qPrintable(error));
        QCOMPARE(SessionStore::load(path), session);
        QVERIFY(SessionStore::describe(session).contains("DNSSEC validation — Validates"));
        auto nextConfig = c;
        nextConfig["nonce"] = "5678abcd";
        auto nextObservations = passing(nextConfig);
        change(nextObservations, "dnssec-bogus", 0, "192.0.2.1");
        auto next = SessionStore::create("checks", "Repeat", nextConfig);
        next["results"] = QJsonArray { QJsonObject { { "resolver", resolver }, { "observations", nextObservations } } };
        const auto comparison = SessionStore::compare(session, next);
        QVERIFY(!comparison.contains("Settings differ"));
        QVERIFY(comparison.contains("DNSSEC validation: Validates → Does not validate"));
        auto duplicate = o;
        duplicate.append(o[0]);
        for (const auto& f : ResolverChecks::evaluate(c, duplicate))
            QCOMPARE(f.verdict, "Inconclusive");
        auto changed = o[1].toObject();
        auto p = changed["probe"].toObject();
        p["domain"] = "example.org";
        changed["probe"] = p;
        o[1] = changed;
        QCOMPARE(verdict(c, o, "dnssec"), "Inconclusive");
        session["results"] = QJsonArray { QJsonObject { { "resolver", resolver }, { "observations", o } } };
        QVERIFY(!SessionStore::validate(session, &error));
        c["suiteVersion"] = 2;
        QVERIFY(!ResolverChecks::validateConfig(c));
    }
};
QTEST_GUILESS_MAIN(ResolverChecksTest)
#include "test_resolver_checks.moc"
