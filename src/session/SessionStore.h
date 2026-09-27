#pragma once
#include "model/ResolverEntry.h"
#include <QJsonObject>

namespace SessionStore {
QJsonObject create(const QString& kind, const QString& label, const QJsonObject& config);
QJsonObject resolverToJson(const ResolverEntry& entry, bool includeMeasurements = true);
ResolverEntry resolverFromJson(const QJsonObject& object);
QString directory();
bool save(const QJsonObject& session, QString* error = nullptr, const QString& path = { });
QJsonObject load(const QString& path, QString* error = nullptr);
bool validate(const QJsonObject& session, QString* error = nullptr);
QString describe(const QJsonObject& session);
QString compare(const QJsonObject& baseline, const QJsonObject& current);
}
