#include "model/ResolverImport.h"

#include "model/ResolverModel.h"

#include <QHash>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>

namespace ResolverImport {

namespace {

constexpr int maxWarnings = 8;

QString normalizedColumnName(QString value)
{
    value = value.trimmed().toLower();
    value.remove(QRegularExpression(QStringLiteral("[^a-z0-9]")));
    return value;
}

bool parseLooseProtocol(const QString& value, ResolverProtocol* protocol)
{
    QString normalized = value.trimmed().toLower();
    normalized.remove(QString::fromUtf8("\xf0\x9f\x8c\x90"));
    normalized.remove(QString::fromUtf8("\xf0\x9f\x94\x92"));
    normalized = normalized.trimmed();
    // Exact tokens only: names ("Cloudflare IPv4") and URLs ("https://...") must
    // not be mistaken for the protocol column.
    static const QSet<QString> ipv4Tokens {QStringLiteral("ipv4"), QStringLiteral("udp"), QStringLiteral("udp4"),
        QStringLiteral("udp/ipv4"), QStringLiteral("udp / ipv4")};
    static const QSet<QString> ipv6Tokens {QStringLiteral("ipv6"), QStringLiteral("udp6"),
        QStringLiteral("udp/ipv6"), QStringLiteral("udp / ipv6")};
    static const QSet<QString> dohTokens {QStringLiteral("doh"), QStringLiteral("https"),
        QStringLiteral("dns-over-https"), QStringLiteral("dns over https")};
    static const QSet<QString> dotTokens {QStringLiteral("dot"), QStringLiteral("tls"),
        QStringLiteral("dns-over-tls"), QStringLiteral("dns over tls")};
    if (ipv4Tokens.contains(normalized)) {
        if (protocol) {
            *protocol = ResolverProtocol::IPv4;
        }
        return true;
    }
    if (ipv6Tokens.contains(normalized)) {
        if (protocol) {
            *protocol = ResolverProtocol::IPv6;
        }
        return true;
    }
    if (dohTokens.contains(normalized)) {
        if (protocol) {
            *protocol = ResolverProtocol::DoH;
        }
        return true;
    }
    if (dotTokens.contains(normalized)) {
        if (protocol) {
            *protocol = ResolverProtocol::DoT;
        }
        return true;
    }
    return false;
}

bool parseBoolToken(const QString& value, bool fallback)
{
    const QString normalized = value.trimmed().toLower();
    if (normalized == QLatin1String("1") || normalized == QLatin1String("true")
        || normalized == QLatin1String("yes") || normalized == QLatin1String("on")
        || normalized == QLatin1String("checked")) {
        return true;
    }
    if (normalized == QLatin1String("0") || normalized == QLatin1String("false")
        || normalized == QLatin1String("no") || normalized == QLatin1String("off")
        || normalized == QLatin1String("unchecked")) {
        return false;
    }
    return fallback;
}

bool isLikelyHostname(const QString& value)
{
    static const QRegularExpression pattern(QStringLiteral("^[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]$"));
    return value.contains(QLatin1Char('.')) && pattern.match(value).hasMatch();
}

bool splitAddressPort(QString* address, int* port)
{
    QString value = address->trimmed();
    const QRegularExpression bracketedIpv6(QStringLiteral("^\\[([^\\]]+)\\]:(\\d{1,5})$"));
    const QRegularExpressionMatch bracketMatch = bracketedIpv6.match(value);
    if (bracketMatch.hasMatch()) {
        const int parsedPort = bracketMatch.captured(2).toInt();
        if (parsedPort >= 1 && parsedPort <= 65535) {
            *address = bracketMatch.captured(1);
            *port = parsedPort;
            return true;
        }
    }

    if (value.count(QLatin1Char(':')) == 1) {
        const int separator = value.lastIndexOf(QLatin1Char(':'));
        bool ok = false;
        const int parsedPort = value.mid(separator + 1).toInt(&ok);
        if (ok && parsedPort >= 1 && parsedPort <= 65535) {
            *address = value.left(separator);
            *port = parsedPort;
            return true;
        }
    }
    return false;
}

QStringList splitDelimitedLine(const QString& line, QChar delimiter)
{
    QStringList values;
    QString current;
    bool quoted = false;
    for (int i = 0; i < line.size(); ++i) {
        const QChar ch = line.at(i);
        if (ch == QLatin1Char('"')) {
            if (quoted && i + 1 < line.size() && line.at(i + 1) == QLatin1Char('"')) {
                current.append(ch);
                ++i;
            } else {
                quoted = !quoted;
            }
            continue;
        }
        if (ch == delimiter && !quoted) {
            values.push_back(current.trimmed());
            current.clear();
            continue;
        }
        current.append(ch);
    }
    values.push_back(current.trimmed());
    return values;
}

QStringList splitMarkdownRow(QString line)
{
    line = line.trimmed();
    if (line.startsWith(QLatin1Char('|'))) {
        line.remove(0, 1);
    }
    if (line.endsWith(QLatin1Char('|'))) {
        line.chop(1);
    }

    QStringList values;
    QString current;
    bool escaped = false;
    for (const QChar ch : line) {
        if (escaped) {
            current.append(ch);
            escaped = false;
            continue;
        }
        if (ch == QLatin1Char('\\')) {
            escaped = true;
            continue;
        }
        if (ch == QLatin1Char('|')) {
            values.push_back(current.trimmed());
            current.clear();
            continue;
        }
        current.append(ch);
    }
    values.push_back(current.trimmed());
    return values;
}

QChar delimiterForLine(const QString& line)
{
    if (line.contains(QLatin1Char('\t'))) {
        return QLatin1Char('\t');
    }
    if (line.contains(QLatin1Char(';')) && !line.contains(QLatin1Char(','))) {
        return QLatin1Char(';');
    }
    return QLatin1Char(',');
}

bool looksLikeHeader(const QStringList& values)
{
    bool hasAddress = false;
    bool hasProtocol = false;
    for (const QString& value : values) {
        const QString normalized = normalizedColumnName(value);
        hasAddress = hasAddress || normalized == QLatin1String("address")
            || normalized == QLatin1String("url") || normalized == QLatin1String("host")
            || normalized == QLatin1String("resolver") || normalized == QLatin1String("addressurl");
        hasProtocol = hasProtocol || normalized == QLatin1String("protocol")
            || normalized == QLatin1String("proto") || normalized == QLatin1String("type");
    }
    return hasAddress || hasProtocol;
}

int columnIndex(const QHash<QString, int>& columns, std::initializer_list<const char*> names)
{
    for (const char* name : names) {
        const auto it = columns.constFind(QString::fromLatin1(name));
        if (it != columns.cend()) {
            return it.value();
        }
    }
    return -1;
}

QString valueAt(const QStringList& values, int index)
{
    return index >= 0 && index < values.size() ? values.at(index).trimmed() : QString();
}

bool resolverFromHeaderRow(const QStringList& values, const QHash<QString, int>& columns, ResolverEntry* entry)
{
    const int addressIndex = columnIndex(columns, {"address", "url", "host", "resolver", "addressurl"});
    const QString address = valueAt(values, addressIndex);
    if (address.isEmpty()) {
        return false;
    }

    bool hasProtocol = false;
    ResolverProtocol protocol = ResolverProtocol::IPv4;
    const QString protocolText = valueAt(values, columnIndex(columns, {"protocol", "proto", "type"}));
    if (!protocolText.isEmpty()) {
        hasProtocol = parseLooseProtocol(protocolText, &protocol);
    }
    if (!hasProtocol && !inferProtocol(address, &protocol)) {
        return false;
    }

    bool portOk = false;
    const int port = valueAt(values, columnIndex(columns, {"port"})).toInt(&portOk);
    entry->address = address;
    entry->protocol = protocol;
    entry->port = portOk ? port : defaultPortForProtocol(protocol);
    entry->displayName = valueAt(values, columnIndex(columns, {"displayname", "name", "label"}));
    entry->pinned = parseBoolToken(valueAt(values, columnIndex(columns, {"pin", "pinned"})), false);
    entry->enabled = parseBoolToken(valueAt(values, columnIndex(columns, {"enabled"})), true);
    return true;
}

bool resolverFromLooseRow(const QStringList& rawValues, ResolverEntry* entry)
{
    QStringList values;
    for (const QString& value : rawValues) {
        const QString trimmed = value.trimmed();
        if (!trimmed.isEmpty()) {
            values.push_back(trimmed);
        }
    }
    if (values.isEmpty()) {
        return false;
    }

    if (values.size() == 1) {
        QString address = values.first();
        int port = defaultPortForProtocol(ResolverProtocol::IPv4);
        splitAddressPort(&address, &port);
        QHostAddress host;
        if (host.setAddress(address)) {
            entry->address = address;
            entry->protocol = host.protocol() == QAbstractSocket::IPv6Protocol ? ResolverProtocol::IPv6 : ResolverProtocol::IPv4;
            entry->port = port;
            entry->enabled = true;
            entry->pinned = false;
            return true;
        }
    }

    int protocolIndex = -1;
    ResolverProtocol protocol = ResolverProtocol::IPv4;
    for (int i = 0; i < values.size(); ++i) {
        if (parseLooseProtocol(values.at(i), &protocol)) {
            protocolIndex = i;
            break;
        }
    }

    int portIndex = -1;
    int port = 0;
    for (int i = 0; i < values.size(); ++i) {
        if (i == protocolIndex) {
            continue;
        }
        bool ok = false;
        const int parsed = values.at(i).toInt(&ok);
        if (ok && parsed >= 1 && parsed <= 65535) {
            portIndex = i;
            port = parsed;
            break;
        }
    }

    int addressIndex = -1;
    ResolverProtocol inferredProtocol = ResolverProtocol::IPv4;
    for (int i = 0; i < values.size(); ++i) {
        if (i == protocolIndex || i == portIndex) {
            continue;
        }
        ResolverProtocol candidateProtocol = ResolverProtocol::IPv4;
        if (inferProtocol(values.at(i), &candidateProtocol)) {
            addressIndex = i;
            inferredProtocol = candidateProtocol;
            break;
        }
    }
    if (addressIndex < 0) {
        return false;
    }

    if (protocolIndex < 0) {
        protocol = inferredProtocol;
    }

    QStringList nameParts;
    for (int i = 0; i < values.size(); ++i) {
        if (i != addressIndex && i != protocolIndex && i != portIndex) {
            nameParts.push_back(values.at(i));
        }
    }

    entry->address = values.at(addressIndex);
    entry->protocol = protocol;
    entry->port = portIndex >= 0 ? port : defaultPortForProtocol(protocol);
    entry->displayName = nameParts.join(QStringLiteral(" ")).trimmed();
    entry->enabled = true;
    entry->pinned = false;
    return true;
}

}

QString displayEndpoint(const ResolverEntry& entry)
{
    if (entry.port == defaultPortForProtocol(entry.protocol)) {
        return entry.address;
    }
    if (entry.protocol == ResolverProtocol::DoH) {
        const QUrl url = dohEndpoint(entry.address, entry.port);
        return url.isEmpty() ? entry.address : url.toString();
    }
    return (entry.address.contains(QLatin1Char(':')) ? QStringLiteral("[%1]:%2") : QStringLiteral("%1:%2"))
        .arg(entry.address)
        .arg(entry.port);
}

QUrl dohEndpoint(const QString& address, int port)
{
    // QUrl reads "dns.example:8443" as scheme "dns.example", so test for "://".
    const QString trimmed = address.trimmed();
    QUrl url;
    if (trimmed.contains(QStringLiteral("://"))) {
        url = QUrl(trimmed);
    } else if (trimmed.contains(QLatin1Char('/'))) {
        url = QUrl(QStringLiteral("https://%1").arg(trimmed));
    } else {
        QHostAddress host;
        const bool bareIpv6 = host.setAddress(trimmed) && host.protocol() == QAbstractSocket::IPv6Protocol;
        url = QUrl((bareIpv6 ? QStringLiteral("https://[%1]/dns-query") : QStringLiteral("https://%1/dns-query")).arg(trimmed));
    }
    if (!url.isValid() || url.scheme() != QLatin1String("https") || url.host().isEmpty()) {
        return {};
    }
    if (url.port() < 0 && port >= 1 && port <= 65535) {
        url.setPort(port);
    }
    return url;
}

bool inferProtocol(const QString& address, ResolverProtocol* protocol)
{
    const QString trimmed = address.trimmed();
    QString candidateAddress = trimmed;
    int ignoredPort = 0;
    splitAddressPort(&candidateAddress, &ignoredPort);

    QHostAddress host;
    if (host.setAddress(candidateAddress)) {
        if (protocol) {
            *protocol = host.protocol() == QAbstractSocket::IPv6Protocol ? ResolverProtocol::IPv6 : ResolverProtocol::IPv4;
        }
        return true;
    }

    const QUrl url(trimmed);
    if (url.isValid() && (url.scheme() == QLatin1String("https") || url.scheme() == QLatin1String("http")) && !url.host().isEmpty()) {
        if (protocol) {
            *protocol = ResolverProtocol::DoH;
        }
        return true;
    }

    if (trimmed.contains(QLatin1Char('/')) || trimmed.contains(QStringLiteral("dns-query"))) {
        if (protocol) {
            *protocol = ResolverProtocol::DoH;
        }
        return true;
    }

    if (isLikelyHostname(candidateAddress)) {
        if (protocol) {
            *protocol = ResolverProtocol::DoT;
        }
        return true;
    }

    return false;
}

bool normalize(ResolverEntry* entry, QString* reason)
{
    entry->displayName = entry->displayName.trimmed();
    entry->address = entry->address.trimmed();
    if (entry->address.isEmpty()) {
        if (reason) {
            *reason = QStringLiteral("missing address");
        }
        return false;
    }

    if (entry->protocol != ResolverProtocol::DoH) {
        splitAddressPort(&entry->address, &entry->port);
    }
    QHostAddress importedHost;
    if (importedHost.setAddress(entry->address)) {
        const ResolverProtocol inferredProtocol = importedHost.protocol() == QAbstractSocket::IPv6Protocol
            ? ResolverProtocol::IPv6
            : ResolverProtocol::IPv4;
        if (entry->protocol == ResolverProtocol::IPv4 || entry->protocol == ResolverProtocol::IPv6) {
            entry->protocol = inferredProtocol;
        }
    }
    if (entry->port <= 0 || entry->port > 65535) {
        entry->port = defaultPortForProtocol(entry->protocol);
    }

    if (entry->protocol == ResolverProtocol::IPv4 || entry->protocol == ResolverProtocol::IPv6) {
        QHostAddress host;
        if (!host.setAddress(entry->address)) {
            if (reason) {
                *reason = QStringLiteral("UDP resolvers must be IP addresses");
            }
            return false;
        }
    } else if (entry->protocol == ResolverProtocol::DoH) {
        if (dohEndpoint(entry->address, entry->port).isEmpty()) {
            if (reason) {
                *reason = QStringLiteral("invalid DoH URL or host (HTTPS is required)");
            }
            return false;
        }
    } else if (entry->protocol == ResolverProtocol::DoT) {
        QHostAddress host;
        if (!host.setAddress(entry->address) && !isLikelyHostname(entry->address)) {
            if (reason) {
                *reason = QStringLiteral("invalid DoT IP address or hostname");
            }
            return false;
        }
    }

    entry->systemResolver = false;
    entry->builtInResolver = false;
    entry->status = ResolverStatus::Idle;
    entry->stats = {};
    entry->samples.clear();
    entry->dnssecAuthenticatedDataSeen = false;
    entry->id = ResolverModel::makeId(*entry);
    return true;
}

Result parse(const QByteArray& input)
{
    Result result;
    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(input, &parseError);
    QJsonArray array;
    bool hasJsonResolverArray = false;
    if (parseError.error == QJsonParseError::NoError && document.isArray()) {
        array = document.array();
        hasJsonResolverArray = true;
    } else if (parseError.error == QJsonParseError::NoError && document.isObject()
        && document.object().value(QStringLiteral("resolvers")).isArray()) {
        array = document.object().value(QStringLiteral("resolvers")).toArray();
        hasJsonResolverArray = true;
    }
    if (hasJsonResolverArray) {
        for (int i = 0; i < array.size(); ++i) {
            if (!array.at(i).isObject()) {
                ++result.skipped;
                continue;
            }
            const QJsonObject object = array.at(i).toObject();
            ResolverEntry entry;
            entry.displayName = object.value(QStringLiteral("displayName")).toString(object.value(QStringLiteral("name")).toString());
            entry.address = object.value(QStringLiteral("address")).toString(object.value(QStringLiteral("url")).toString());
            ResolverProtocol protocol = ResolverProtocol::IPv4;
            if (!parseLooseProtocol(object.value(QStringLiteral("protocol")).toString(), &protocol)
                && !inferProtocol(entry.address, &protocol)) {
                ++result.skipped;
                result.warnings.push_back(QStringLiteral("JSON row %1 skipped: missing or unknown protocol.").arg(i + 1));
                continue;
            }
            entry.protocol = protocol;
            entry.port = object.value(QStringLiteral("port")).toInt(defaultPortForProtocol(protocol));
            entry.pinned = object.value(QStringLiteral("pinned")).toBool(false);
            entry.enabled = object.value(QStringLiteral("enabled")).toBool(true);

            QString reason;
            if (normalize(&entry, &reason)) {
                result.entries.push_back(entry);
            } else {
                ++result.skipped;
                result.warnings.push_back(QStringLiteral("JSON row %1 skipped: %2.").arg(i + 1).arg(reason));
            }
        }
        return result;
    }
    const QString text = QString::fromUtf8(input);
    QStringList header;
    QHash<QString, int> columns;
    int lineNumber = 0;

    for (QString line : text.split(QLatin1Char('\n'))) {
        ++lineNumber;
        if (line.endsWith(QLatin1Char('\r'))) {
            line.chop(1);
        }
        // Keep leading separators: an empty first TSV cell is still a column.
        const QString content = line.trimmed();
        if (content.isEmpty() || content.startsWith(QLatin1Char('#'))) {
            continue;
        }

        QStringList values;
        if (content.startsWith(QLatin1Char('|'))) {
            values = splitMarkdownRow(line);
            bool separator = true;
            for (const QString& value : values) {
                separator = separator && value.contains(QLatin1String("---"));
            }
            if (separator) {
                continue;
            }
        } else {
            values = splitDelimitedLine(line, delimiterForLine(line));
        }

        if (header.isEmpty() && looksLikeHeader(values)) {
            header = values;
            for (int i = 0; i < header.size(); ++i) {
                columns.insert(normalizedColumnName(header.at(i)), i);
            }
            continue;
        }

        ResolverEntry entry;
        const bool parsed = !header.isEmpty()
            ? resolverFromHeaderRow(values, columns, &entry)
            : resolverFromLooseRow(values, &entry);
        if (!parsed) {
            ++result.skipped;
            if (result.warnings.size() < maxWarnings) {
                result.warnings.push_back(QStringLiteral("Line %1 skipped: no resolver address found.").arg(lineNumber));
            }
            continue;
        }

        QString reason;
        if (normalize(&entry, &reason)) {
            result.entries.push_back(entry);
        } else {
            ++result.skipped;
            if (result.warnings.size() < maxWarnings) {
                result.warnings.push_back(QStringLiteral("Line %1 skipped: %2.").arg(lineNumber).arg(reason));
            }
        }
    }

    return result;
}

}
