#include "session/SessionStore.h"
#include "benchmark/DnsPacket.h"
#include "model/ResolverModel.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSaveFile>
#include <QStandardPaths>
#include <QSysInfo>
#include <QUuid>
#include <QtEndian>

namespace {
QJsonObject statsToJson(const Statistics& s)
{
    return { { "median", s.medianMs }, { "p90", s.p90Ms }, { "mean", s.meanMs }, { "stddev", s.stddevMs }, { "min", s.minMs },
        { "max", s.maxMs }, { "failurePercent", s.lossPercent }, { "successCount", s.successCount }, { "failureCount", s.lossCount },
        { "totalCount", s.totalCount } };
}
Statistics statsFromJson(const QJsonObject& o)
{
    Statistics s;
    s.medianMs = o["median"].toDouble();
    s.p90Ms = o["p90"].toDouble();
    s.meanMs = o["mean"].toDouble();
    s.stddevMs = o["stddev"].toDouble();
    s.minMs = o["min"].toDouble();
    s.maxMs = o["max"].toDouble();
    s.lossPercent = o["failurePercent"].toDouble();
    s.successCount = o["successCount"].toInt();
    s.lossCount = o["failureCount"].toInt();
    s.totalCount = o["totalCount"].toInt();
    return s;
}
QJsonArray samplesToJson(const QVector<ResolverSamplePoint>& samples)
{
    QJsonArray a;
    for (const auto& s : samples)
        a.append(QJsonObject { { "index", s.sampleIndex }, { "rttMs", s.rttMs }, { "success", s.success }, { "error", s.errorString },
            { "pass", s.passIndex }, { "domain", s.domain }, { "timestamp", s.timestamp }, { "outcome", s.outcome },
            { "rcode", s.rcode } });
    return a;
}
QVector<ResolverSamplePoint> samplesFromJson(const QJsonArray& a)
{
    QVector<ResolverSamplePoint> samples;
    for (const auto& v : a) {
        auto o = v.toObject();
        ResolverSamplePoint s;
        s.sampleIndex = o["index"].toInt();
        s.rttMs = o["rttMs"].toDouble();
        s.success = o["success"].toBool();
        s.errorString = o["error"].toString();
        s.passIndex = o["pass"].toInt();
        s.domain = o["domain"].toString();
        s.timestamp = o["timestamp"].toString();
        s.outcome = o["outcome"].toString();
        s.rcode = o["rcode"].toInt(-1);
        samples << s;
    }
    return samples;
}
QJsonArray passesToJson(const QVector<QVector<ResolverSamplePoint>>& passes)
{
    QJsonArray a;
    for (const auto& p : passes)
        a.append(samplesToJson(p));
    return a;
}
QVector<QVector<ResolverSamplePoint>> passesFromJson(const QJsonArray& a)
{
    QVector<QVector<ResolverSamplePoint>> p;
    for (const auto& v : a)
        p << samplesFromJson(v.toArray());
    return p;
}
DnsPacket::Response response(const QJsonObject& row, const QJsonObject& config)
{
    auto bytes = QByteArray::fromBase64(row["packet"].toString().toLatin1());
    return DnsPacket::parseResponse(bytes,
        bytes.size() >= 2 ? qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(bytes.constData())) : 0, config["domain"].toString(),
        config["queryType"].toInt(1));
}
QString rowKey(const QJsonObject& row) { return ResolverModel::makeId(SessionStore::resolverFromJson(row["resolver"].toObject())); }
}
QJsonObject SessionStore::create(const QString& kind, const QString& label, const QJsonObject& config)
{
    return { { "format", "dnsbench-session" }, { "version", 1 }, { "id", QUuid::createUuid().toString(QUuid::WithoutBraces) },
        { "kind", kind }, { "label", label }, { "notes", "" }, { "startedAt", QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs) },
        { "appVersion", QCoreApplication::applicationVersion() }, { "platform", QSysInfo::prettyProductName() }, { "config", config },
        { "results", QJsonArray() }, { "complete", false } };
}
QJsonObject SessionStore::resolverToJson(const ResolverEntry& e, bool measurements)
{
    QJsonObject o { { "name", e.displayName }, { "address", e.address }, { "port", e.port }, { "protocol", protocolToString(e.protocol) },
        { "pinned", e.pinned }, { "enabled", e.enabled }, { "system", e.systemResolver }, { "provider", e.providerFamily },
        { "notes", e.resolverNotes } };
    if (measurements) {
        o["status"] = static_cast<int>(e.status);
        o["adSeen"] = e.dnssecAuthenticatedDataSeen;
        o["stats"] = statsToJson(e.stats);
        o["uncachedStats"] = statsToJson(e.uncachedStats);
        o["samples"] = samplesToJson(e.samples);
        o["uncachedSamples"] = samplesToJson(e.uncachedSamples);
        o["passes"] = passesToJson(e.passSamples);
        o["uncachedPasses"] = passesToJson(e.uncachedPassSamples);
    }
    return o;
}
ResolverEntry SessionStore::resolverFromJson(const QJsonObject& o)
{
    ResolverEntry e;
    e.displayName = o["name"].toString();
    e.address = o["address"].toString();
    e.port = o["port"].toInt();
    e.protocol = protocolFromString(o["protocol"].toString());
    e.id = ResolverModel::makeId(e);
    e.pinned = o["pinned"].toBool();
    e.enabled = o["enabled"].toBool(true);
    e.systemResolver = o["system"].toBool();
    e.providerFamily = o["provider"].toString();
    e.resolverNotes = o["notes"].toString();
    e.status = static_cast<ResolverStatus>(o["status"].toInt());
    e.dnssecAuthenticatedDataSeen = o["adSeen"].toBool();
    e.stats = statsFromJson(o["stats"].toObject());
    e.uncachedStats = statsFromJson(o["uncachedStats"].toObject());
    e.samples = samplesFromJson(o["samples"].toArray());
    e.uncachedSamples = samplesFromJson(o["uncachedSamples"].toArray());
    e.passSamples = passesFromJson(o["passes"].toArray());
    e.uncachedPassSamples = passesFromJson(o["uncachedPasses"].toArray());
    return e;
}
QString SessionStore::directory()
{
    return QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation) + QStringLiteral("/sessions");
}
bool SessionStore::validate(const QJsonObject& s, QString* error)
{
    auto fail = [&](const QString& e) {
        if (error)
            *error = e;
        return false;
    };
    if (s["format"] != "dnsbench-session" || s["version"].toInt() != 1)
        return fail("Not a supported DNS Benchmark session (version 1 required).");
    if (QUuid(s["id"].toString()).isNull() || !s["config"].isObject() || !s["results"].isArray()
        || (s["kind"] != "inspect" && s["kind"] != "benchmark"))
        return fail("The session metadata is incomplete.");
    if (s["results"].toArray().size() > 10000)
        return fail("The session contains too many resolvers.");
    const auto config = s["config"].toObject();
    if (!QDateTime::fromString(s["startedAt"].toString(), Qt::ISODateWithMs).isValid())
        return fail("Invalid session timestamp.");
    if (s["kind"] == "benchmark") {
        if (config["samples"].toInt() < 1 || config["samples"].toInt() > 25000 || config["passes"].toInt() < 1
            || config["passes"].toInt() > 5 || config["delayMs"].toInt(-1) < 0 || config["delayMs"].toInt() > 5000
            || config["domains"].toArray().isEmpty() || config["domains"].toArray().size() > 10000)
            return fail("Invalid benchmark settings.");
        for (const auto& domain : config["domains"].toArray())
            if (DnsPacket::buildQuery(domain.toString(), 1).isEmpty())
                return fail("Invalid domain in benchmark workload.");
    }
    if (s["kind"] == "inspect" && (config["timeoutMs"].toInt(5000) < 100 || config["timeoutMs"].toInt(5000) > 30000))
        return fail("Invalid query timeout.");
    auto validResolver = [](const QJsonObject& r) {
        bool ok = false;
        protocolFromString(r["protocol"].toString(), &ok);
        return ok && !r["address"].toString().isEmpty() && r["port"].toInt() >= 1 && r["port"].toInt() <= 65535;
    };
    if (config["resolvers"].toArray().size() > 10000)
        return fail("Too many selected resolvers.");
    for (const auto& resolver : config["resolvers"].toArray())
        if (!validResolver(resolver.toObject()))
            return fail("Invalid selected resolver.");
    if (s["kind"] == "inspect"
        && (config["queryType"].toInt() < 1 || config["queryType"].toInt() > 65535
            || DnsPacket::buildQuery(config["domain"].toString(), 1, config["queryType"].toInt()).isEmpty()))
        return fail("Invalid inspection query.");
    for (const auto& v : s["results"].toArray()) {
        const auto row = v.toObject(), r = s["kind"] == "inspect" ? row["resolver"].toObject() : row;
        if (!validResolver(r))
            return fail("Invalid resolver in session.");
        if (row["packet"].toString().size() > 90000)
            return fail("DNS response exceeds the wire size limit.");
    }
    return true;
}
bool SessionStore::save(const QJsonObject& s, QString* error, const QString& explicitPath)
{
    if (!validate(s, error))
        return false;
    QString path = explicitPath;
    if (path.isEmpty()) {
        if (!QDir().mkpath(directory())) {
            if (error)
                *error = "Could not create the session directory.";
            return false;
        }
        path = directory() + '/' + QUuid(s["id"].toString()).toString(QUuid::WithoutBraces) + ".json";
    }
    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly)) {
        if (error)
            *error = f.errorString();
        return false;
    }
    const auto bytes = QJsonDocument(s).toJson();
    if (bytes.size() > 64 * 1024 * 1024) {
        if (error)
            *error = "Session exceeds the 64 MiB storage limit.";
        return false;
    }
    if (f.write(bytes) != bytes.size() || !f.commit()) {
        if (error)
            *error = f.errorString();
        return false;
    }
    return true;
}
QJsonObject SessionStore::load(const QString& path, QString* error)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (error)
            *error = f.errorString();
        return { };
    }
    if (f.size() > 64 * 1024 * 1024) {
        if (error)
            *error = "Session exceeds the 64 MiB import limit.";
        return { };
    }
    QJsonParseError parseError;
    const auto s = QJsonDocument::fromJson(f.readAll(), &parseError).object();
    if (parseError.error != QJsonParseError::NoError) {
        if (error)
            *error = parseError.errorString();
        return { };
    }
    return validate(s, error) ? s : QJsonObject();
}
QString SessionStore::describe(const QJsonObject& s)
{
    QString out = QStringLiteral("%1\n%2 · %3\n%4\n\n%5\n\n")
                      .arg(s["label"].toString(), s["startedAt"].toString(), s["platform"].toString(),
                          s["complete"].toBool() ? "Completed" : "Partial session", s["notes"].toString());
    const auto config = s["config"].toObject();
    out += "Settings\n" + QString::fromUtf8(QJsonDocument(config).toJson()) + '\n';
    for (const auto& v : s["results"].toArray()) {
        auto row = v.toObject();
        if (s["kind"] == "inspect") {
            auto e = resolverFromJson(row["resolver"].toObject());
            auto r = response(row, config);
            out += QStringLiteral("%1 — %2:%3 (%4)\n%5 · %6 ms · %7\n")
                       .arg(e.effectiveName(), e.address)
                       .arg(e.port)
                       .arg(protocolToString(e.protocol), r.valid ? r.status() : row["outcome"].toString())
                       .arg(row["elapsedMs"].toDouble(), 0, 'f', 3)
                       .arg(r.flagText());
            if (!row["error"].toString().isEmpty())
                out += row["error"].toString() + '\n';
            for (const auto& rr : r.records)
                out += QStringLiteral("  %1 | %2 | %3 | TTL %4 | %5\n")
                           .arg(rr.section, rr.name, DnsPacket::typeName(rr.type))
                           .arg(rr.ttl)
                           .arg(rr.value);
            for (const auto& ede : r.extendedErrors)
                out += ede + '\n';
        } else {
            auto e = resolverFromJson(row);
            out += QStringLiteral("%1 (%2)\n  Cached: median %3 ms, p90 %4 ms, failures %5%\n  Random-name: median %6 ms, failures %7%\n")
                       .arg(e.effectiveName(), e.address)
                       .arg(e.stats.medianMs, 0, 'f', 3)
                       .arg(e.stats.p90Ms, 0, 'f', 3)
                       .arg(e.stats.lossPercent, 0, 'f', 2)
                       .arg(e.uncachedStats.medianMs, 0, 'f', 3)
                       .arg(e.uncachedStats.lossPercent, 0, 'f', 2);
        }
        out += '\n';
    }
    return out;
}
QString SessionStore::compare(const QJsonObject& baseline, const QJsonObject& current)
{
    if (baseline["kind"] != current["kind"])
        return "Choose two sessions of the same kind to compare.";
    QString out = QStringLiteral("Baseline: %1 (%2)\nCurrent: %3 (%4)\nChanges are current minus baseline.\n\n")
                      .arg(baseline["label"].toString(), baseline["startedAt"].toString(), current["label"].toString(),
                          current["startedAt"].toString());
    if (baseline["config"] != current["config"])
        out += "Settings differ. These runs are not a controlled before/after comparison.\n\n";
    if (!baseline["complete"].toBool() || !current["complete"].toBool())
        out += "At least one session is partial.\n\n";
    bool inspect = current["kind"] == "inspect";
    QHash<QString, QJsonObject> old;
    for (const auto& v : baseline["results"].toArray()) {
        auto o = v.toObject();
        old.insert(inspect ? rowKey(o) : ResolverModel::makeId(resolverFromJson(o)), o);
    }
    for (const auto& v : current["results"].toArray()) {
        auto o = v.toObject();
        auto e = resolverFromJson(inspect ? o["resolver"].toObject() : o);
        auto key = inspect ? rowKey(o) : e.id;
        out += e.effectiveName() + " (" + e.address + ")\n";
        if (!old.contains(key)) {
            out += "  New resolver in this session.\n\n";
            continue;
        }
        auto b = old.take(key);
        if (inspect) {
            auto before = response(b, baseline["config"].toObject()), after = response(o, current["config"].toObject());
            if (before.valid && after.valid && !(before.flags & 0x0200) && !(after.flags & 0x0200))
                out += before.answerKey() == after.answerKey()
                    ? "  Same answer records and response code (TTL/order ignored).\n"
                    : "  Answer records or response code differ. Inspect both responses; differences can be expected.\n";
            out += QStringLiteral("  %1 → %2; elapsed change %3 ms\n")
                       .arg(
                           before.valid ? before.status() : b["outcome"].toString(), after.valid ? after.status() : o["outcome"].toString())
                       .arg(o["elapsedMs"].toDouble() - b["elapsedMs"].toDouble(), 0, 'f', 3);
        } else {
            auto before = resolverFromJson(b);
            if (e.stats.hasSamples() && before.stats.hasSamples())
                out += QStringLiteral("  Cached median: %1 → %2 ms (Δ %3 ms)\n  P90 change: %4 ms; failure change: %5 percentage points\n")
                           .arg(before.stats.medianMs, 0, 'f', 3)
                           .arg(e.stats.medianMs, 0, 'f', 3)
                           .arg(e.stats.medianMs - before.stats.medianMs, 0, 'f', 3)
                           .arg(e.stats.p90Ms - before.stats.p90Ms, 0, 'f', 3)
                           .arg(e.stats.lossPercent - before.stats.lossPercent, 0, 'f', 2);
            else
                out += "  Cached measurements missing in one or both sessions.\n";
            if (e.uncachedStats.hasSamples() && before.uncachedStats.hasSamples())
                out += QStringLiteral("  Random-name median change: %1 ms; failure change: %2 percentage points\n")
                           .arg(e.uncachedStats.medianMs - before.uncachedStats.medianMs, 0, 'f', 3)
                           .arg(e.uncachedStats.lossPercent - before.uncachedStats.lossPercent, 0, 'f', 2);
        }
        out += '\n';
    }
    if (!old.isEmpty())
        out += QStringLiteral("%1 baseline resolver(s) absent from the current session.\n").arg(old.size());
    return out;
}
