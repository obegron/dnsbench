#pragma once

#include <QByteArray>
#include <QString>
#include <QList>
#include <QStringList>

namespace DnsPacket {

struct Record {
    QString section;
    QString name;
    quint16 type = 0;
    quint16 recordClass = 1;
    quint32 ttl = 0;
    QString value;
};

struct Response {
    bool valid = false;
    QString error;
    quint16 flags = 0;
    int rcode = -1;
    QList<Record> records;
    QStringList extendedErrors;
    QString status() const;
    QString flagText() const;
    QString answerKey() const;
};

QString typeName(quint16 type);
Response parseResponse(const QByteArray& packet, quint16 transactionId, const QString& expectedDomain, quint16 qtype);

QByteArray buildQuery(const QString& domain, quint16 transactionId, quint16 qtype = 1, bool checkingDisabled = false);
bool isValidResponse(const QByteArray& packet, quint16 transactionId);
bool isValidResponse(const QByteArray& packet, quint16 transactionId, const QString& expectedDomain, quint16 qtype = 1);
bool hasExpectedResponseId(const QByteArray& packet, quint16 transactionId);
bool isTruncatedResponse(const QByteArray& packet, quint16 transactionId);
bool authenticatedDataBit(const QByteArray& packet);

}
