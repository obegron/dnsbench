#include "model/TestSites.h"

#include <QtTest>

class TestTestSites : public QObject {
    Q_OBJECT

private slots:
    void normalizesDomainsAndUrls()
    {
        QCOMPARE(TestSites::normalize(QStringLiteral(" Example.COM. ")), QStringLiteral("example.com"));
        QCOMPARE(TestSites::normalize(QStringLiteral("https://www.example.com/path")), QStringLiteral("www.example.com"));
        QCOMPARE(TestSites::normalize(QStringLiteral("b\u00fccher.example")), QStringLiteral("xn--bcher-kva.example"));
    }

    void rejectsInvalidSites()
    {
        QVERIFY(TestSites::normalize(QStringLiteral("localhost")).isEmpty());
        QVERIFY(TestSites::normalize(QStringLiteral("1.1.1.1")).isEmpty());
        QVERIFY(TestSites::normalize(QStringLiteral("bad label.example")).isEmpty());
        QVERIFY(TestSites::normalize(QStringLiteral("example.com:443")).isEmpty());
    }

    void parsesLegacyListsAndRemovesDuplicates()
    {
        const QStringList sites = TestSites::parse(QStringLiteral(
            "Example.com\n"
            "# comment\n"
            "example.com.\n"
            "qt.io # preferred\n"
            "not-a-domain\n"));
        QCOMPARE(sites, QStringList({QStringLiteral("example.com"), QStringLiteral("qt.io")}));
        QCOMPARE(TestSites::serialize(sites), QStringLiteral("example.com\nqt.io"));
    }
};

QTEST_APPLESS_MAIN(TestTestSites)
#include "test_test_sites.moc"
