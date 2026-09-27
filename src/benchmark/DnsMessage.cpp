#include "benchmark/DnsPacket.h"

#include <QHostAddress>
#include <QStringList>
#include <QtEndian>
#include <algorithm>

namespace {
quint16 u16(const QByteArray& p, int n) { return qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(p.constData() + n)); }
quint32 u32(const QByteArray& p, int n) { return qFromBigEndian<quint32>(reinterpret_cast<const uchar*>(p.constData() + n)); }

bool name(const QByteArray& p, int& pos, QString& out)
{
    int cursor = pos, jumps = 0, length = 1;
    bool jumped = false;
    QStringList labels;
    while (cursor < p.size()) {
        const auto n = static_cast<quint8>(p[cursor++]);
        if ((n & 0xc0) == 0xc0) {
            if (cursor >= p.size() || ++jumps > 32)
                return false;
            const int target = ((n & 63) << 8) | static_cast<quint8>(p[cursor++]);
            if (target >= cursor - 2)
                return false;
            if (!jumped)
                pos = cursor;
            jumped = true;
            cursor = target;
        } else if (n & 0xc0 || cursor + n > p.size() || (length += n + 1) > 256) {
            return false;
        } else if (!n) {
            if (!jumped)
                pos = cursor;
            out = labels.isEmpty() ? QStringLiteral(".") : labels.join('.') + '.';
            return true;
        } else {
            QString label;
            for (int i = 0; i < n; ++i) {
                const auto c = static_cast<quint8>(p[cursor++]);
                if (c <= 32 || c >= 127 || c == '.' || c == '\\')
                    label += QStringLiteral("\\%1").arg(c, 3, 10, QLatin1Char('0'));
                else
                    label += QChar(c);
            }
            labels << label;
        }
    }
    return false;
}
QString edeMeaning(quint16 code)
{
    // Diagnostic hints reported by the resolver (RFC 8914), not independent validation.
    switch (code) {
    case 3:
        return QStringLiteral("The resolver served a stale cached answer");
    case 6:
        return QStringLiteral("The resolver reported a DNSSEC validation failure");
    case 7:
        return QStringLiteral("DNSSEC signatures have expired");
    case 8:
        return QStringLiteral("DNSSEC signatures are not valid yet");
    case 15:
        return QStringLiteral("Blocked by resolver policy");
    case 16:
        return QStringLiteral("Resolver reports externally required filtering");
    case 17:
        return QStringLiteral("Filtered at the client's request");
    case 18:
        return QStringLiteral("The resolver refused this operation");
    case 22:
        return QStringLiteral("The resolver could not reach authoritative servers");
    case 23:
        return QStringLiteral("The resolver encountered a network failure");
    default:
        return QStringLiteral("Resolver diagnostic");
    }
}
QString normalized(QString s)
{
    while (s.endsWith('.'))
        s.chop(1);
    return s.toLower();
}
QString quoted(const QByteArray& bytes)
{
    QString value = QString::fromUtf8(bytes);
    value.replace('\\', QStringLiteral("\\\\"));
    value.replace('"', QStringLiteral("\\\""));
    value.replace('\n', QStringLiteral("\\n"));
    value.replace('\r', QStringLiteral("\\r"));
    return '"' + value + '"';
}
bool recordValue(const QByteArray& p, int start, int end, DnsPacket::Record& r, DnsPacket::Response& response)
{
    int pos = start;
    auto readName = [&](QString& s) { return name(p, pos, s) && pos <= end; };
    QString a, b;
    switch (r.type) {
    case 1:
        if (end - pos != 4)
            return false;
        r.value = QHostAddress(u32(p, pos)).toString();
        return true;
    case 28: {
        if (end - pos != 16)
            return false;
        Q_IPV6ADDR address;
        std::copy_n(reinterpret_cast<const quint8*>(p.constData() + pos), 16, address.c);
        r.value = QHostAddress(address).toString();
        return true;
    }
    case 2:
    case 5:
    case 12:
    case 39:
        if (!readName(a) || pos != end)
            return false;
        r.value = a;
        return true;
    case 15:
        if (pos + 2 > end)
            return false;
        r.value = QString::number(u16(p, pos)) + ' ';
        pos += 2;
        if (!readName(a) || pos != end)
            return false;
        r.value += a;
        return true;
    case 6:
        if (!readName(a) || !readName(b) || pos + 20 != end)
            return false;
        r.value = a + ' ' + b;
        for (int i = 0; i < 5; ++i)
            r.value += ' ' + QString::number(u32(p, pos + i * 4));
        return true;
    case 16: {
        QStringList strings;
        while (pos < end) {
            int size = static_cast<quint8>(p[pos++]);
            if (pos + size > end)
                return false;
            strings << quoted(p.mid(pos, size));
            pos += size;
        }
        r.value = strings.join(' ');
        return true;
    }
    case 33:
        if (pos + 6 > end)
            return false;
        r.value = QStringLiteral("%1 %2 %3 ").arg(u16(p, pos)).arg(u16(p, pos + 2)).arg(u16(p, pos + 4));
        pos += 6;
        if (!readName(a) || pos != end)
            return false;
        r.value += a;
        return true;
    case 257: {
        if (pos + 2 > end)
            return false;
        int flags = static_cast<quint8>(p[pos++]), length = static_cast<quint8>(p[pos++]);
        if (pos + length > end)
            return false;
        r.value = QStringLiteral("%1 %2 %3")
                      .arg(flags)
                      .arg(QString::fromLatin1(p.mid(pos, length)), quoted(p.mid(pos + length, end - pos - length)));
        return true;
    }
    case 64:
    case 65: {
        if (pos + 2 > end)
            return false;
        int priority = u16(p, pos);
        pos += 2;
        if (!readName(a))
            return false;
        r.value = QStringLiteral("%1 %2").arg(priority).arg(a);
        int previous = -1;
        while (pos < end) {
            if (pos + 4 > end)
                return false;
            int key = u16(p, pos), size = u16(p, pos + 2);
            pos += 4;
            if (key <= previous || pos + size > end)
                return false;
            previous = key;
            // Preserve unknown SvcParams losslessly; their wire value is explicitly hex.
            r.value += QStringLiteral(" key%1=0x%2").arg(key).arg(QString::fromLatin1(p.mid(pos, size).toHex()));
            pos += size;
        }
        return true;
    }
    case 41:
        response.rcode |= static_cast<int>(r.ttl >> 24) << 4;
        while (pos < end) {
            if (pos + 4 > end)
                return false;
            int code = u16(p, pos), size = u16(p, pos + 2);
            pos += 4;
            if (pos + size > end)
                return false;
            if (code == 15) {
                if (size < 2)
                    return false;
                response.extendedErrors << QStringLiteral("EDE %1 — %2. %3")
                                               .arg(u16(p, pos))
                                               .arg(edeMeaning(u16(p, pos)), QString::fromUtf8(p.mid(pos + 2, size - 2)));
            }
            pos += size;
        }
        r.value = QStringLiteral("UDP payload %1; %2").arg(r.recordClass).arg(r.ttl & 0x8000 ? "DO" : "DO not set");
        return true;
    default:
        r.value = QStringLiteral("\\# %1 %2").arg(end - start).arg(QString::fromLatin1(p.mid(start, end - start).toHex()));
        return true;
    }
}
}

QString DnsPacket::typeName(quint16 type)
{
    switch (type) {
    case 1:
        return "A";
    case 2:
        return "NS";
    case 5:
        return "CNAME";
    case 6:
        return "SOA";
    case 12:
        return "PTR";
    case 15:
        return "MX";
    case 16:
        return "TXT";
    case 28:
        return "AAAA";
    case 33:
        return "SRV";
    case 39:
        return "DNAME";
    case 41:
        return "OPT";
    case 43:
        return "DS";
    case 46:
        return "RRSIG";
    case 47:
        return "NSEC";
    case 48:
        return "DNSKEY";
    case 50:
        return "NSEC3";
    case 64:
        return "SVCB";
    case 65:
        return "HTTPS";
    case 257:
        return "CAA";
    default:
        return QStringLiteral("TYPE%1").arg(type);
    }
}
QString DnsPacket::Response::status() const
{
    if (!valid)
        return QStringLiteral("Malformed response");
    switch (rcode) {
    case 0:
        return QStringLiteral("NOERROR");
    case 1:
        return QStringLiteral("FORMERR");
    case 2:
        return QStringLiteral("SERVFAIL");
    case 3:
        return QStringLiteral("NXDOMAIN");
    case 4:
        return QStringLiteral("NOTIMP");
    case 5:
        return QStringLiteral("REFUSED");
    case 16:
        return QStringLiteral("BADVERS");
    default:
        return QStringLiteral("RCODE %1").arg(rcode);
    }
}
QString DnsPacket::Response::flagText() const
{
    QStringList result;
    for (auto f : { std::pair { 0x0400, "AA" }, { 0x0200, "TC" }, { 0x0100, "RD" }, { 0x0080, "RA" }, { 0x0020, "AD" }, { 0x0010, "CD" } })
        if (flags & f.first)
            result << QString::fromLatin1(f.second);
    return result.join(' ');
}
QString DnsPacket::Response::answerKey() const
{
    if (!valid)
        return { };
    QStringList values;
    for (const auto& r : records) {
        if (r.section != QLatin1String("Answer"))
            continue;
        QString value = r.value;
        if (r.type == 2 || r.type == 5 || r.type == 6 || r.type == 12 || r.type == 15 || r.type == 33 || r.type == 39)
            value = value.toLower();
        values << QStringLiteral("%1 %2 %3 %4").arg(r.name.toLower()).arg(r.type).arg(r.recordClass).arg(value);
    }
    values.removeDuplicates();
    values.sort();
    return QString::number(rcode) + '\n' + values.join('\n');
}
DnsPacket::Response DnsPacket::parseResponse(const QByteArray& p, quint16 id, const QString& domain, quint16 type)
{
    Response result;
    result.error = QStringLiteral("Malformed DNS message or mismatched question");
    if (p.size() < 12 || p.size() > 65535 || u16(p, 0) != id || !(u16(p, 2) & 0x8000) || (u16(p, 2) & 0x7800) || u16(p, 4) != 1)
        return result;
    result.flags = u16(p, 2);
    result.rcode = result.flags & 15;
    int pos = 12;
    QString question;
    if (!name(p, pos, question) || normalized(question) != normalized(domain) || pos + 4 > p.size() || u16(p, pos) != type
        || u16(p, pos + 2) != 1)
        return result;
    pos += 4;
    // Truncated datagrams may end within an RR; the validated question is enough to retry over TCP.
    if (result.flags & 0x0200) {
        result.valid = true;
        result.error.clear();
        return result;
    }
    const QStringList sections { QStringLiteral("Answer"), QStringLiteral("Authority"), QStringLiteral("Additional") };
    bool optSeen = false;
    for (int section = 0; section < 3; ++section) {
        const int count = u16(p, 6 + section * 2);
        for (int i = 0; i < count; ++i) {
            Record r;
            r.section = sections[section];
            if (!name(p, pos, r.name) || pos + 10 > p.size())
                return result;
            r.type = u16(p, pos);
            r.recordClass = u16(p, pos + 2);
            r.ttl = u32(p, pos + 4);
            const int size = u16(p, pos + 8);
            pos += 10;
            if (r.type == 41) {
                if (optSeen || section != 2 || r.name != QLatin1String("."))
                    return result;
                optSeen = true;
            }
            if (pos + size > p.size() || !recordValue(p, pos, pos + size, r, result))
                return result;
            pos += size;
            result.records << r;
        }
    }
    if (pos != p.size())
        return result;
    result.valid = true;
    result.error.clear();
    return result;
}
