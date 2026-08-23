#include "model/TestSites.h"

#include <QHostAddress>
#include <QRegularExpression>
#include <QSet>
#include <QUrl>

namespace {

QString fail(const QString& message, QString* error)
{
    if (error) {
        *error = message;
    }
    return {};
}

}

QString TestSites::normalize(const QString& input, QString* error)
{
    if (error) {
        error->clear();
    }

    QString domain = input.trimmed();
    if (domain.isEmpty()) {
        return fail(QStringLiteral("Enter a domain name."), error);
    }

    if (domain.contains(QStringLiteral("://"))) {
        const QUrl url(domain);
        if (!url.isValid() || url.host().isEmpty()) {
            return fail(QStringLiteral("Enter a valid domain name or URL."), error);
        }
        domain = url.host(QUrl::FullyDecoded);
    } else if (domain.contains(QLatin1Char('/'))
        || domain.contains(QLatin1Char('?'))
        || domain.contains(QLatin1Char('#'))
        || domain.contains(QLatin1Char(':'))) {
        return fail(QStringLiteral("Enter only a domain name, without a path or port."), error);
    }

    domain = domain.trimmed().toLower();
    while (domain.endsWith(QLatin1Char('.'))) {
        domain.chop(1);
    }

    const QByteArray ace = QUrl::toAce(domain);
    if (ace.isEmpty()) {
        return fail(QStringLiteral("The domain name is not valid."), error);
    }
    domain = QString::fromLatin1(ace).toLower();

    QHostAddress address;
    if (address.setAddress(domain)) {
        return fail(QStringLiteral("Use a domain name, not an IP address."), error);
    }

    if (!domain.contains(QLatin1Char('.'))) {
        return fail(QStringLiteral("Enter a complete domain name such as example.com."), error);
    }
    if (domain.size() > 253) {
        return fail(QStringLiteral("The domain name is too long."), error);
    }

    static const QRegularExpression labelPattern(QStringLiteral("^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$"));
    const QStringList labels = domain.split(QLatin1Char('.'), Qt::KeepEmptyParts);
    for (const QString& label : labels) {
        if (label.size() > 63) {
            return fail(QStringLiteral("A domain label cannot exceed 63 characters."), error);
        }
        if (!labelPattern.match(label).hasMatch()) {
            return fail(QStringLiteral("The domain contains an invalid label."), error);
        }
    }

    return domain;
}

QStringList TestSites::parse(const QString& text)
{
    QStringList result;
    QSet<QString> seen;
    const QStringList lines = text.split(QLatin1Char('\n'));
    for (QString line : lines) {
        const int comment = line.indexOf(QLatin1Char('#'));
        if (comment >= 0) {
            line = line.left(comment);
        }
        const QString domain = normalize(line);
        if (!domain.isEmpty() && !seen.contains(domain)) {
            result.push_back(domain);
            seen.insert(domain);
        }
    }
    return result;
}

QString TestSites::serialize(const QStringList& sites)
{
    return sites.join(QLatin1Char('\n'));
}
