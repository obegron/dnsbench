#include "model/ResolverImport.h"

#include <QTest>

class ResolverImportTest : public QObject {
    Q_OBJECT

private slots:
    void parsesEveryReadmeExample()
    {
        const auto quick = ResolverImport::parse(
            "1.1.1.1\n2606:4700:4700::1111\nhttps://cloudflare-dns.com/dns-query\ndns.quad9.net\n");
        QCOMPARE(quick.skipped, 0);
        QCOMPARE(quick.entries.size(), 4);
        QCOMPARE(quick.entries.at(0).protocol, ResolverProtocol::IPv4);
        QCOMPARE(quick.entries.at(1).protocol, ResolverProtocol::IPv6);
        QCOMPARE(quick.entries.at(2).protocol, ResolverProtocol::DoH);
        QCOMPARE(quick.entries.at(2).address, QStringLiteral("https://cloudflare-dns.com/dns-query"));
        QCOMPARE(quick.entries.at(3).protocol, ResolverProtocol::DoT);

        const auto loose = ResolverImport::parse(
            "Cloudflare IPv4,1.1.1.1,IPv4\n"
            "Cloudflare DoH,https://cloudflare-dns.com/dns-query,DoH\n"
            "Quad9 DoT,9.9.9.9,DoT,853\n");
        QCOMPARE(loose.skipped, 0);
        QCOMPARE(loose.entries.size(), 3);
        QCOMPARE(loose.entries.at(0).displayName, QStringLiteral("Cloudflare IPv4"));
        QCOMPARE(loose.entries.at(1).displayName, QStringLiteral("Cloudflare DoH"));
        QCOMPARE(loose.entries.at(1).protocol, ResolverProtocol::DoH);
        QCOMPARE(loose.entries.at(2).protocol, ResolverProtocol::DoT);
        QCOMPARE(loose.entries.at(2).port, 853);

        const auto header = ResolverImport::parse(
            "name,address,protocol,port,pinned,enabled\n"
            "Cloudflare,1.1.1.1,IPv4,53,false,true\n"
            "Google DoH,https://dns.google/dns-query,DoH,443,false,true\n");
        QCOMPARE(header.entries.size(), 2);
        QCOMPARE(header.entries.at(1).displayName, QStringLiteral("Google DoH"));

        const auto json = ResolverImport::parse(
            R"({"resolvers":[{"name":"Quad9 DoT","address":"9.9.9.9","protocol":"DoT","port":853}]})");
        QCOMPARE(json.entries.size(), 1);
        QCOMPARE(json.entries.first().protocol, ResolverProtocol::DoT);
    }

    void acceptsHostWithPortAndEmptyFirstTsvCell()
    {
        const auto host = ResolverImport::parse("dns.quad9.net:8853\n");
        QCOMPARE(host.entries.size(), 1);
        QCOMPARE(host.entries.first().address, QStringLiteral("dns.quad9.net"));
        QCOMPARE(host.entries.first().port, 8853);

        const auto tsv = ResolverImport::parse("name\taddress\tprotocol\n\t9.9.9.9\tIPv4\n");
        QCOMPARE(tsv.entries.size(), 1);
        QCOMPARE(tsv.entries.first().address, QStringLiteral("9.9.9.9"));
    }

    void explainsSkippedLines()
    {
        const auto result = ResolverImport::parse("1.1.1.1\n???\n");
        QCOMPARE(result.entries.size(), 1);
        QCOMPARE(result.skipped, 1);
        QCOMPARE(result.warnings.size(), 1);
        QVERIFY(result.warnings.first().contains(QStringLiteral("2")));
    }

    void buildsDohEndpoints_data()
    {
        QTest::addColumn<QString>("address");
        QTest::addColumn<int>("port");
        QTest::addColumn<QString>("expected");
        QTest::newRow("host") << "dns.google" << 443 << "https://dns.google:443/dns-query";
        QTest::newRow("path without scheme") << "dns.google/dns-query" << 443 << "https://dns.google:443/dns-query";
        QTest::newRow("url") << "https://dns.google/custom" << 443 << "https://dns.google:443/custom";
        QTest::newRow("host and port") << "dns.google:8443" << 443 << "https://dns.google:8443/dns-query";
        QTest::newRow("ipv6") << "2606:4700::1111" << 443 << "https://[2606:4700::1111]:443/dns-query";
        QTest::newRow("plain http") << "http://dns.google/dns-query" << 443 << "";
    }

    void buildsDohEndpoints()
    {
        QFETCH(QString, address);
        QFETCH(int, port);
        QFETCH(QString, expected);
        QCOMPARE(ResolverImport::dohEndpoint(address, port).toString(), expected);
    }

    void displaysOnlyUnusualPorts()
    {
        ResolverEntry entry;
        entry.address = QStringLiteral("2606:4700::1111");
        entry.protocol = ResolverProtocol::IPv6;
        QCOMPARE(ResolverImport::displayEndpoint(entry), entry.address);
        entry.port = 5353;
        QCOMPARE(ResolverImport::displayEndpoint(entry), QStringLiteral("[2606:4700::1111]:5353"));
    }

    void normalizesAddressFamilyAndRejectsHostNamesForUdp()
    {
        ResolverEntry entry;
        entry.address = QStringLiteral("1.1.1.1");
        entry.protocol = ResolverProtocol::IPv6;
        QString reason;
        QVERIFY(ResolverImport::normalize(&entry, &reason));
        QCOMPARE(entry.protocol, ResolverProtocol::IPv4);
        entry.address = QStringLiteral("dns.example");
        QVERIFY(!ResolverImport::normalize(&entry, &reason));
        QVERIFY(!reason.isEmpty());
    }
};

QTEST_GUILESS_MAIN(ResolverImportTest)
#include "test_resolver_import.moc"
