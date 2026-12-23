#include "session/SessionStore.h"
#include "benchmark/DnsPacket.h"
#include "benchmark/ResultRanking.h"
#include "benchmark/ResultSummary.h"
#include "model/ResolverImport.h"
#include "checks/ResolverChecks.h"
#include "model/ResolverModel.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSaveFile>
#include <QSet>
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
        // A single pass is the sample list again; storing it twice doubles the file.
        if (e.passSamples.size() > 1)
            o["passes"] = passesToJson(e.passSamples);
        if (e.uncachedPassSamples.size() > 1)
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
    if (e.passSamples.isEmpty() && !e.samples.isEmpty())
        e.passSamples = { e.samples };
    if (e.uncachedPassSamples.isEmpty() && !e.uncachedSamples.isEmpty())
        e.uncachedPassSamples = { e.uncachedSamples };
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
        || (s["kind"] != "inspect" && s["kind"] != "benchmark" && s["kind"] != "checks"))
        return fail("The session metadata is incomplete.");
    if (s["results"].toArray().size() > 10000)
        return fail("The session contains too many resolvers.");
    const auto config = s["config"].toObject();
    if (s["kind"] == "checks" && !ResolverChecks::validateConfig(config, error))
        return false;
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
    if (s["kind"] == "checks" && config["resolvers"].toArray().isEmpty())
        return fail("Check session has no selected resolvers.");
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
        const auto row = v.toObject(), r = s["kind"] != "benchmark" ? row["resolver"].toObject() : row;
        if (!validResolver(r))
            return fail("Invalid resolver in session.");
        if (s["kind"] == "checks") {
            const auto plan = ResolverChecks::probes(config, config["nonce"].toString());
            if (!row["observations"].isArray() || row["observations"].toArray().size() > plan.size())
                return fail("Invalid check observations.");
            QSet<QString> seen;
            for (const auto& v : row["observations"].toArray()) {
                const auto observation = v.toObject();
                const auto probe = observation["probe"].toObject();
                const auto id = probe["id"].toString();
                if (!plan.contains(probe) || seen.contains(id) || observation["packet"].toString().size() > 90000)
                    return fail("Check evidence does not match its saved test plan.");
                seen.insert(id);
            }
        }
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
    const auto bytes = QJsonDocument(s).toJson(QJsonDocument::Compact);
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
QString SessionStore::displayTime(const QJsonObject& session)
{
    const auto time = QDateTime::fromString(session["startedAt"].toString(), Qt::ISODateWithMs).toLocalTime();
    return time.isValid() ? time.toString("yyyy-MM-dd HH:mm:ss") : session["startedAt"].toString();
}
QJsonObject SessionStore::withoutSamples(QJsonObject session)
{
    QJsonArray results;
    for (const auto& v : session["results"].toArray()) {
        auto row = v.toObject();
        for (const auto* key : { "samples", "uncachedSamples", "passes", "uncachedPasses" })
            row.remove(QLatin1String(key));
        results.append(row);
    }
    session["results"] = results;
    return session;
}
namespace {
QList<ResolverEntry> benchmarkEntries(const QJsonObject& s)
{
    QList<ResolverEntry> entries;
    for (const auto& v : s["results"].toArray())
        entries << SessionStore::resolverFromJson(v.toObject());
    return entries;
}
ResultSummary benchmarkSummary(const QJsonObject& s, const QList<ResolverEntry>& entries)
{
    const auto config = s["config"].toObject();
    return summarizeResults(entries, { !s["complete"].toBool(), config["samples"].toInt(), config["passes"].toInt(1) });
}
QString settingsLine(const QJsonObject& s)
{
    const auto config = s["config"].toObject();
    if (s["kind"] == "benchmark")
        return QStringLiteral("%1 samples per resolver, %2 pass(es), %3 ms delay, %4 test sites, random names %5")
            .arg(config["samples"].toInt())
            .arg(config["passes"].toInt(1))
            .arg(config["delayMs"].toInt())
            .arg(config["domains"].toArray().size())
            .arg(config["randomNames"].toBool() ? "on" : "off");
    if (s["kind"] == "inspect")
        return QStringLiteral("%1 %2, %3 ms timeout")
            .arg(config["domain"].toString(), DnsPacket::typeName(config["queryType"].toInt()))
            .arg(config["timeoutMs"].toInt(5000));
    QStringList checks;
    for (const auto& check : { std::pair { "dnssec", "DNSSEC validation" }, { "nxdomain", "NXDOMAIN handling" },
             { "rebinding", "private-address filtering" } })
        if (config[QLatin1String(check.first)].toBool())
            checks << check.second;
    if (config["filtering"].toBool())
        checks << QStringLiteral("%1 expected %2").arg(config["filterDomain"].toString(), config["filterExpectation"] == "block" ? "blocked" : "allowed");
    return QStringLiteral("%1; %2 ms timeout").arg(checks.join(", ")).arg(config["timeoutMs"].toInt());
}
QString heading(const QJsonObject& s)
{
    QString out = QStringLiteral("%1\n%2 · %3 · %4\nSettings: %5\n")
                      .arg(s["label"].toString(), SessionStore::displayTime(s), s["platform"].toString(),
                          s["complete"].toBool() ? "Complete" : "Partial: stopped before the end", settingsLine(s));
    if (!s["notes"].toString().trimmed().isEmpty())
        out += "Notes: " + s["notes"].toString().trimmed() + '\n';
    return out + '\n';
}
QString latency(const Statistics& stats, double value)
{
    return stats.hasSamples() ? QStringLiteral("%1 ms").arg(value, 0, 'f', 1) : QStringLiteral("no answer");
}
}
QString SessionStore::describe(const QJsonObject& s)
{
    QString out = heading(s);
    const auto config = s["config"].toObject();
    if (s["kind"] == "benchmark") {
        const auto entries = benchmarkEntries(s);
        const auto summary = benchmarkSummary(s, entries);
        out += summary.headline + '\n';
        if (!summary.advice.isEmpty())
            out += summary.advice + '\n';
        out += '\n';
        const auto ranking = rankResolverResults(entries);
        auto ordered = ranking.ordered;
        for (const auto& e : entries)
            if (!ranking.ranks.contains(e.id))
                ordered << e;
        for (const auto& e : ordered) {
            out += QStringLiteral("%1 — %2 %3: %4\n")
                       .arg(e.effectiveName(), protocolToString(e.protocol), ResolverImport::displayEndpoint(e), resolverVerdict(e));
            if (e.stats.totalCount > 0)
                out += QStringLiteral("  Cached: median %1, p90 %2, failures %3%\n")
                           .arg(latency(e.stats, e.stats.medianMs), latency(e.stats, e.stats.p90Ms))
                           .arg(e.stats.lossPercent, 0, 'f', 1);
            if (e.uncachedStats.totalCount > 0)
                out += QStringLiteral("  Random names: median %1, p90 %2, failures %3%\n")
                           .arg(latency(e.uncachedStats, e.uncachedStats.medianMs), latency(e.uncachedStats, e.uncachedStats.p90Ms))
                           .arg(e.uncachedStats.lossPercent, 0, 'f', 1);
        }
        if (!summary.details.isEmpty())
            out += '\n' + summary.details.join('\n') + '\n';
        return out;
    }
    for (const auto& v : s["results"].toArray()) {
        auto row = v.toObject();
        const auto e = resolverFromJson(row["resolver"].toObject());
        if (s["kind"] == "checks") {
            out += e.effectiveName() + " (" + e.address + ")\n";
            for (const auto& f : ResolverChecks::evaluate(config, row["observations"].toArray()))
                out += f.name + " — " + ResolverChecks::verdictLabel(f.id, f.verdict) + "\n" + f.summary + "\nEvidence: "
                    + f.evidenceIds.join(", ") + "\n\n";
            out += ResolverChecks::evidence(row["observations"].toArray());
        } else {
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
        }
        out += '\n';
    }
    if (s["kind"] == "checks")
        out += ResolverChecks::sources();
    return out;
}
QString SessionStore::toHtml(const QJsonObject& s)
{
    const auto esc = [](const QString& text) { return text.toHtmlEscaped(); };
    QString body = "<h1>" + esc(s["label"].toString()) + "</h1>";
    if (s["kind"] != "benchmark") {
        body += "<pre>" + esc(describe(s)) + "</pre>";
    } else {
        const auto entries = benchmarkEntries(s);
        const auto summary = benchmarkSummary(s, entries);
        const auto ranking = rankResolverResults(entries);
        body += "<p class=\"meta\">" + esc(displayTime(s)) + " · " + esc(s["platform"].toString()) + " · DNS Benchmark "
            + esc(s["appVersion"].toString()) + "</p><p class=\"headline\">" + esc(summary.headline) + "</p><p>" + esc(summary.advice) + "</p>";
        if (!s["notes"].toString().trimmed().isEmpty())
            body += "<p><b>Notes:</b> " + esc(s["notes"].toString()).replace('\n', "<br>") + "</p>";
        const bool random = ranking.mode == ResultRankingMode::CachedAndUncached;
        body += "<table><thead><tr><th class=n>Rank</th><th>Resolver</th><th>Address</th><th>Protocol</th><th class=n>Median</th><th class=n>P90</th>"
                "<th class=n>Failed</th>";
        if (random)
            body += "<th class=n>Random-name median</th><th class=n>Random-name failed</th>";
        body += "<th>Result</th></tr></thead><tbody>";
        auto ordered = ranking.ordered;
        for (const auto& e : entries)
            if (!ranking.ranks.contains(e.id))
                ordered << e;
        for (const auto& e : ordered) {
            const auto cell = [](const QString& text) { return "<td class=n>" + text.toHtmlEscaped() + "</td>"; };
            const auto percent = [](const Statistics& stats) {
                return stats.totalCount > 0 ? QStringLiteral("%1%").arg(stats.lossPercent, 0, 'f', 1) : QStringLiteral("–");
            };
            const auto time = [](const Statistics& stats, double value) {
                return stats.hasSamples() ? QStringLiteral("%1 ms").arg(value, 0, 'f', 1) : QStringLiteral("–");
            };
            body += "<tr>" + cell(ranking.ranks.contains(e.id) ? QString::number(ranking.ranks.value(e.id)) : QStringLiteral("–")) + "<td>"
                + esc(e.effectiveName()) + "</td><td>" + esc(ResolverImport::displayEndpoint(e)) + "</td><td>" + esc(protocolToString(e.protocol)) + "</td>"
                + cell(time(e.stats, e.stats.medianMs)) + cell(time(e.stats, e.stats.p90Ms)) + cell(percent(e.stats));
            if (random)
                body += cell(time(e.uncachedStats, e.uncachedStats.medianMs)) + cell(percent(e.uncachedStats));
            body += "<td>" + esc(resolverVerdict(e)) + "</td></tr>";
        }
        body += "</tbody></table><h2>Details</h2>";
        for (const auto& detail : summary.details)
            body += "<p>" + esc(detail).replace('\n', "<br>") + "</p>";
        body += "<p class=\"meta\">Settings: " + esc(settingsLine(s)) + "</p>";
    }
    return QStringLiteral("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" "
                          "content=\"width=device-width\"><title>DNS Benchmark report</title><style>"
                          ":root{color-scheme:light dark}body{font:16px/1.5 system-ui;max-width:1100px;margin:40px auto;padding:0 24px}"
                          ".headline{font-size:1.25em;font-weight:600}.meta{opacity:.75}table{border-collapse:collapse;width:100%}"
                          "th,td{padding:6px 10px;text-align:left;border-bottom:1px solid #8886}.n{text-align:right;"
                          "font-variant-numeric:tabular-nums}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.6 monospace}"
                          "</style></head><body>")
        + body + QStringLiteral("</body></html>");
}
QString SessionStore::compare(const QJsonObject& baseline, const QJsonObject& current)
{
    if (baseline["kind"] != current["kind"])
        return "Choose two sessions of the same kind to compare.";
    QString out = QStringLiteral("Baseline: %1 (%2)\nCurrent: %3 (%4)\nChanges are current minus baseline.\n\n")
                      .arg(baseline["label"].toString(), displayTime(baseline), current["label"].toString(), displayTime(current));
    auto baselineConfig = baseline["config"].toObject(), currentConfig = current["config"].toObject();
    if (current["kind"] == "checks") {
        baselineConfig.remove("nonce");
        currentConfig.remove("nonce");
    }
    if (baselineConfig != currentConfig)
        out += "Settings differ. These runs are not a controlled before/after comparison.\n\n";
    if (!baseline["complete"].toBool() || !current["complete"].toBool())
        out += "At least one session is partial.\n\n";
    bool inspect = current["kind"] != "benchmark";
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
        if (current["kind"] == "checks") {
            const auto previous = ResolverChecks::evaluate(baseline["config"].toObject(), b["observations"].toArray());
            const auto next = ResolverChecks::evaluate(current["config"].toObject(), o["observations"].toArray());
            for (const auto& f : next) {
                QString oldVerdict = "Not checked";
                for (const auto& p : previous)
                    if (p.id == f.id)
                        oldVerdict = ResolverChecks::verdictLabel(p.id, p.verdict);
                out += "  " + f.name + ": " + oldVerdict + " → " + ResolverChecks::verdictLabel(f.id, f.verdict) + "\n  " + f.summary + '\n';
            }
        } else if (inspect) {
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
