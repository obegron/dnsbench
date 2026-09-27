#include "benchmark/DnsPacket.h"
#include <QTest>
#include <QtEndian>

namespace {
void word(QByteArray& p, quint16 n)
{
    char b[2];
    qToBigEndian(n, reinterpret_cast<uchar*>(b));
    p.append(b, 2);
}
QByteArray response(quint16 type = 1, quint16 flags = 0x8180)
{
    auto p = DnsPacket::buildQuery("example.com", 0x1234, type);
    p.chop(11);
    qToBigEndian(flags, reinterpret_cast<uchar*>(p.data() + 2));
    qToBigEndian<quint16>(0, reinterpret_cast<uchar*>(p.data() + 10));
    return p;
}
void record(QByteArray& p, quint16 type, const QByteArray& data, quint32 ttl = 300, quint16 klass = 1)
{
    word(p, 0xc00c);
    word(p, type);
    word(p, klass);
    char b[4];
    qToBigEndian(ttl, reinterpret_cast<uchar*>(b));
    p.append(b, 4);
    word(p, data.size());
    p += data;
}
}
class DnsMessageTest : public QObject {
    Q_OBJECT
private slots:
    void decodesCompressedCnameAndAddresses()
    {
        auto p = response();
        qToBigEndian<quint16>(2, reinterpret_cast<uchar*>(p.data() + 6));
        record(p, 5, QByteArray::fromHex("03777777c00c"));
        record(p, 1, QByteArray::fromHex("c0000201"));
        auto r = DnsPacket::parseResponse(p, 0x1234, "example.com", 1);
        QVERIFY2(r.valid, qPrintable(r.error));
        QCOMPARE(r.records.size(), 2);
        QCOMPARE(r.records[0].value, "www.example.com.");
        QCOMPARE(r.records[1].value, "192.0.2.1");
        QCOMPARE(r.records[1].ttl, 300u);
        QCOMPARE(r.status(), "NOERROR");
    }
    void decodesRecordTypes_data()
    {
        QTest::addColumn<int>("type");
        QTest::addColumn<QByteArray>("data");
        QTest::addColumn<QString>("expected");
        QTest::newRow("AAAA") << 28 << QByteArray::fromHex("20010db8000000000000000000000001") << QString("2001:db8::1");
        QTest::newRow("MX") << 15 << QByteArray::fromHex("000ac00c") << QString("10 example.com.");
        QTest::newRow("TXT") << 16 << QByteArray::fromHex("03666f6f03626172") << QString("\"foo\" \"bar\"");
        QTest::newRow("SOA") << 6 << QByteArray::fromHex("c00cc00c0000000100000002000000030000000400000005")
                             << QString("example.com. example.com. 1 2 3 4 5");
        QTest::newRow("PTR") << 12 << QByteArray::fromHex("c00c") << QString("example.com.");
        QTest::newRow("SRV") << 33 << QByteArray::fromHex("0001000201bbc00c") << QString("1 2 443 example.com.");
        QTest::newRow("CAA") << 257 << QByteArray::fromHex("00056973737565") + "ca.example" << QString("0 issue \"ca.example\"");
        QTest::newRow("HTTPS") << 65 << QByteArray::fromHex("0001000003000201bb") << QString("1 . key3=0x01bb");
        QTest::newRow("unknown") << 65400 << QByteArray::fromHex("abcd") << QString("\\# 2 abcd");
    }
    void decodesRecordTypes()
    {
        QFETCH(int, type);
        QFETCH(QByteArray, data);
        QFETCH(QString, expected);
        auto p = response(type);
        qToBigEndian<quint16>(1, reinterpret_cast<uchar*>(p.data() + 6));
        record(p, type, data);
        auto r = DnsPacket::parseResponse(p, 0x1234, "example.com", type);
        QVERIFY2(r.valid, qPrintable(r.error));
        QCOMPARE(r.records[0].value, expected);
    }
    void preservesDnsErrorsAndEde()
    {
        auto p = response(1, 0x81a2);
        qToBigEndian<quint16>(1, reinterpret_cast<uchar*>(p.data() + 10));
        p.append('\0');
        word(p, 41);
        word(p, 1232);
        p += QByteArray::fromHex("00008000");
        QByteArray option;
        word(option, 15);
        word(option, 8);
        word(option, 6);
        option += "Bogus!";
        word(p, option.size());
        p += option;
        auto r = DnsPacket::parseResponse(p, 0x1234, "example.com", 1);
        QVERIFY(r.valid);
        QCOMPARE(r.status(), "SERVFAIL");
        QVERIFY(r.flagText().contains("AD"));
        QCOMPARE(r.extendedErrors.size(), 1);
        QVERIFY(r.extendedErrors[0].contains("Bogus!"));
    }
    void rejectsMalformedAndMismatchedPackets()
    {
        auto p = response();
        qToBigEndian<quint16>(1, reinterpret_cast<uchar*>(p.data() + 6));
        record(p, 1, QByteArray::fromHex("010203"));
        QVERIFY(!DnsPacket::parseResponse(p, 0x1234, "example.com", 1).valid);
        p = response();
        p[12] = char(0xc0);
        p[13] = char(12); // self-referencing compression pointer
        QVERIFY(!DnsPacket::parseResponse(p, 0x1234, "example.com", 1).valid);
        QVERIFY(!DnsPacket::parseResponse(response(), 0x9999, "example.com", 1).valid);
        QVERIFY(!DnsPacket::parseResponse(response(), 0x1234, "other.example", 1).valid);
        QVERIFY(!DnsPacket::parseResponse(response(), 0x1234, "example.com", 28).valid);
        p = response();
        p.append('x');
        QVERIFY(!DnsPacket::parseResponse(p, 0x1234, "example.com", 1).valid);
    }
    void truncatedAnswerCanTriggerFallback()
    {
        auto p = response(1, 0x8380);
        qToBigEndian<quint16>(1, reinterpret_cast<uchar*>(p.data() + 6));
        p.append(char(0xc0));
        auto r = DnsPacket::parseResponse(p, 0x1234, "example.com", 1);
        QVERIFY(r.valid);
        QVERIFY(r.flags & 0x0200);
        QVERIFY(!DnsPacket::parseResponse(p, 0x1234, "wrong.example", 1).valid);
    }
    void answerComparisonIgnoresTtlAndOrder()
    {
        auto a = response();
        qToBigEndian<quint16>(2, reinterpret_cast<uchar*>(a.data() + 6));
        auto b = a;
        record(a, 1, QByteArray::fromHex("c0000201"), 300);
        record(a, 1, QByteArray::fromHex("c0000202"), 60);
        record(b, 1, QByteArray::fromHex("c0000202"), 40);
        record(b, 1, QByteArray::fromHex("c0000201"), 20);
        QCOMPARE(DnsPacket::parseResponse(a, 0x1234, "example.com", 1).answerKey(),
            DnsPacket::parseResponse(b, 0x1234, "example.com", 1).answerKey());
    }
};
QTEST_GUILESS_MAIN(DnsMessageTest)
#include "test_dns_message.moc"
