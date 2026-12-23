#pragma once

#include "model/ResolverEntry.h"

#include <QByteArray>
#include <QList>
#include <QStringList>
#include <QUrl>

// Parsing and validation of resolver endpoints, shared by the Add dialog,
// bulk import, the command line and the DoH transport.
namespace ResolverImport {

struct Result {
    QList<ResolverEntry> entries;
    int skipped = 0;
    QStringList warnings;
};

Result parse(const QByteArray& content);

// Guess the protocol from an address, host name or URL. Host names map to DoT.
bool inferProtocol(const QString& address, ResolverProtocol* protocol);

// Trim, split "host:port", validate for the entry's protocol and assign the id.
bool normalize(ResolverEntry* entry, QString* reason);

// Address for display, with the port only when it is not the protocol's default.
QString displayEndpoint(const ResolverEntry& entry);

// The HTTPS URL queried for a DoH address, or an empty URL when it is invalid.
// "dns.example" becomes https://dns.example/dns-query; a path is preserved.
QUrl dohEndpoint(const QString& address, int port);

}
