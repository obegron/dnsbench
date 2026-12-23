#pragma once
#include "benchmark/DnsPacket.h"
#include <QJsonArray>
#include <QJsonObject>

// All verdicts are observations of a resolver path against a versioned set of probes.
namespace ResolverChecks {
struct Finding {
    QString id;
    QString name;
    QString verdict; // Pass, Fail, Inconclusive
    QString summary;
    QStringList evidenceIds;
};
QJsonArray probes(const QJsonObject& config, const QString& nonce);
bool validateConfig(const QJsonObject& config, QString* error = nullptr);
DnsPacket::Response response(const QJsonObject& observation);
QList<Finding> evaluate(const QJsonObject& config, const QJsonArray& observations);
// What a verdict means for one check. Pass/Fail alone reads as a fault, but for
// example most public resolvers do not filter private addresses by design.
QString verdictLabel(const QString& checkId, const QString& verdict);
QString evidence(const QJsonArray& observations);
QString sources();
}
