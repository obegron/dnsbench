#pragma once

#include "benchmark/Statistics.h"

#include <QMetaType>
#include <QVector>
#include <QString>

enum class ResolverProtocol {
    IPv4,
    IPv6,
    DoH,
    DoT
};

enum class ResolverStatus {
    Idle,
    Running,
    Finished,
    Failed,
    Sidelined,
    Stopped,
    Disabled
};

struct ResolverSamplePoint {
    int sampleIndex = 0;
    double rttMs = 0.0;
    bool success = false;
    QString errorString;
    int passIndex = 0;
    QString domain;
    QString timestamp;
    QString outcome;
    int rcode = -1;
};

struct ResolverEntry {
    QString id;
    QString address;
    int port = 53;
    ResolverProtocol protocol = ResolverProtocol::IPv4;
    QString displayName;
    bool pinned = false;
    bool enabled = true;
    bool systemResolver = false;
    bool builtInResolver = false;
    QString providerFamily;
    QString resolverNotes;
    ResolverStatus status = ResolverStatus::Idle;
    bool dnssecAuthenticatedDataSeen = false;
    QVector<ResolverSamplePoint> samples;
    QVector<QVector<ResolverSamplePoint>> passSamples;
    Statistics stats;
    Statistics uncachedStats;
    QVector<ResolverSamplePoint> uncachedSamples;
    QVector<QVector<ResolverSamplePoint>> uncachedPassSamples;

    QString effectiveName() const;
};

Q_DECLARE_METATYPE(ResolverProtocol)
Q_DECLARE_METATYPE(ResolverStatus)
Q_DECLARE_METATYPE(ResolverSamplePoint)
Q_DECLARE_METATYPE(QVector<ResolverSamplePoint>)
Q_DECLARE_METATYPE(ResolverEntry)

QString protocolToString(ResolverProtocol protocol);
ResolverProtocol protocolFromString(const QString& value, bool* ok = nullptr);
QString statusToString(ResolverStatus status);
QString resolverVerdict(const ResolverEntry& entry);
bool resolverHasLoss(const ResolverEntry& entry);
bool resolverHasLatencyOutliers(const ResolverEntry& entry);
bool resolverIsReliable(const ResolverEntry& entry);
int defaultPortForProtocol(ResolverProtocol protocol);
