#include "export/ResultExporter.h"

#include "model/ResolverImport.h"

#include "benchmark/ResultRanking.h"

#include <QSaveFile>
#include <QTextStream>

#include <algorithm>

namespace {

QString csvEscape(QString value)
{
    if (value.contains(QLatin1Char('"')) || value.contains(QLatin1Char(',')) || value.contains(QLatin1Char('\n')) || value.contains(QLatin1Char('\r'))) {
        value.replace(QLatin1Char('"'), QStringLiteral("\"\""));
        return QStringLiteral("\"%1\"").arg(value);
    }
    return value;
}

QString markdownEscape(QString value)
{
    value.replace(QLatin1Char('\\'), QStringLiteral("\\\\"));
    value.replace(QLatin1Char('|'), QStringLiteral("\\|"));
    value.replace(QLatin1Char('\n'), QStringLiteral("<br>"));
    return value;
}

QString formatStat(const Statistics& stats, double value, bool requiresSuccessfulSample = true)
{
    if (stats.totalCount == 0 || (requiresSuccessfulSample && stats.successCount == 0)) {
        return QStringLiteral("-");
    }
    return QString::number(value, 'f', 1);
}

QString verdictFor(const ResolverEntry& entry, const ResultRanking& ranking)
{
    if (ranking.leaderIds.contains(entry.id)) {
        return ranking.hasIndistinguishableLeaders()
            ? QStringLiteral("Indistinguishable leader")
            : QStringLiteral("Fastest");
    }
    return resolverVerdict(entry);
}

QString dnssecFor(const ResolverEntry& entry)
{
    if (entry.status == ResolverStatus::Finished && entry.stats.hasSamples()) {
        return entry.dnssecAuthenticatedDataSeen ? QStringLiteral("AD seen") : QStringLiteral("No AD");
    }
    return QStringLiteral("-");
}

bool includeInMarkdownTable(const ResolverEntry& entry)
{
    // A result stays exportable after its resolver is unticked for the next run.
    return entry.status != ResolverStatus::Disabled && (entry.enabled || entry.status != ResolverStatus::Idle);
}

QList<ResolverEntry> markdownEntriesFor(const QList<ResolverEntry>& entries, const ResultRanking& ranking)
{
    QList<ResolverEntry> result;
    for (const ResolverEntry& entry : entries) {
        if (includeInMarkdownTable(entry)) {
            result.push_back(entry);
        }
    }

    QHash<QString, int> order;
    for (int i = 0; i < ranking.ordered.size(); ++i) {
        order.insert(ranking.ordered.at(i).id, i);
    }
    std::sort(result.begin(), result.end(), [&order](const ResolverEntry& left, const ResolverEntry& right) {
        const bool leftMeasured = order.contains(left.id);
        const bool rightMeasured = order.contains(right.id);
        if (leftMeasured != rightMeasured) {
            return leftMeasured;
        }
        if (leftMeasured && rightMeasured) {
            return order.value(left.id) < order.value(right.id);
        }
        if (left.status != right.status) {
            return statusToString(left.status) < statusToString(right.status);
        }
        return QString::localeAwareCompare(left.effectiveName(), right.effectiveName()) < 0;
    });
    return result;
}

bool saveText(const QString& path, const QString& content, QString* error)
{
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        if (error) {
            *error = file.errorString();
        }
        return false;
    }

    const QByteArray bytes = content.toUtf8();
    if (file.write(bytes) != bytes.size() || !file.commit()) {
        if (error) {
            *error = file.errorString();
        }
        return false;
    }
    return true;
}

}

QString ResultExporter::toCsv(const QList<ResolverEntry>& entries)
{
    const ResultRanking ranking = rankResolverResults(entries);
    QString out;
    QTextStream stream(&out);
    stream << "Rank,Ranking Score (ms),Ranking P90 (ms),Ranking Basis,Display Name,Address,Protocol,Cached Median (ms),Cached P90 (ms),Cached Mean (ms),Cached Stddev,Cached Min,Cached Max,Cached Loss (%),Uncached Median (ms),Uncached P90 (ms),Uncached Mean (ms),Uncached Stddev,Uncached Min,Uncached Max,Uncached Loss (%),DNSSEC,Status,Verdict,Port\n";
    for (const ResolverEntry& entry : entries) {
        const int rank = ranking.ranks.value(entry.id, 0);
        const ResultRankingMetrics metrics = resultRankingMetrics(entry, ranking.mode);
        stream << (rank > 0 ? QString::number(rank) : QString()) << ','
               << (metrics.hasScore ? QString::number(metrics.scoreMs, 'f', 1) : QStringLiteral("-")) << ','
               << (metrics.hasScore ? QString::number(metrics.p90ScoreMs, 'f', 1) : QStringLiteral("-")) << ','
               << csvEscape(resultRankingBasis(ranking.mode)) << ','
               << csvEscape(entry.effectiveName()) << ','
               << csvEscape(entry.address) << ','
               << protocolToString(entry.protocol) << ','
               << formatStat(entry.stats, entry.stats.medianMs) << ','
               << formatStat(entry.stats, entry.stats.p90Ms) << ','
               << formatStat(entry.stats, entry.stats.meanMs) << ','
               << formatStat(entry.stats, entry.stats.stddevMs) << ','
               << formatStat(entry.stats, entry.stats.minMs) << ','
               << formatStat(entry.stats, entry.stats.maxMs) << ','
               << formatStat(entry.stats, entry.stats.lossPercent, false) << ','
               << formatStat(entry.uncachedStats, entry.uncachedStats.medianMs) << ','
               << formatStat(entry.uncachedStats, entry.uncachedStats.p90Ms) << ','
               << formatStat(entry.uncachedStats, entry.uncachedStats.meanMs) << ','
               << formatStat(entry.uncachedStats, entry.uncachedStats.stddevMs) << ','
               << formatStat(entry.uncachedStats, entry.uncachedStats.minMs) << ','
               << formatStat(entry.uncachedStats, entry.uncachedStats.maxMs) << ','
               << formatStat(entry.uncachedStats, entry.uncachedStats.lossPercent, false) << ','
               << csvEscape(dnssecFor(entry)) << ','
               << statusToString(entry.status) << ','
               << csvEscape(verdictFor(entry, ranking)) << ','
               << entry.port << '\n';
    }
    return out;
}

QString ResultExporter::toTextTable(const QList<ResolverEntry>& entries)
{
    const ResultRanking ranking = rankResolverResults(entries);
    const QList<ResolverEntry> sortedEntries = markdownEntriesFor(entries, ranking);
    QString out;
    QTextStream stream(&out);
    stream << "| Rank | Score | Score P90 | Basis | Name | Address | Proto | Cached Median | Cached P90 | Cached Loss | Uncached Median | Uncached P90 | Uncached Loss | DNSSEC | Status | Verdict |\n";
    stream << "|---:|---:|---:|---|---|---|---|---:|---:|---:|---:|---:|---:|---|---|---|\n";
    for (const ResolverEntry& entry : sortedEntries) {
        const int rank = ranking.ranks.value(entry.id, 0);
        const ResultRankingMetrics metrics = resultRankingMetrics(entry, ranking.mode);
        stream << "| "
               << (rank > 0 ? QString::number(rank) : QStringLiteral("-")) << " | "
               << (metrics.hasScore ? QString::number(metrics.scoreMs, 'f', 1) : QStringLiteral("-")) << " | "
               << (metrics.hasScore ? QString::number(metrics.p90ScoreMs, 'f', 1) : QStringLiteral("-")) << " | "
               << markdownEscape(resultRankingBasis(ranking.mode)) << " | "
               << markdownEscape(entry.effectiveName()) << " | "
               << markdownEscape(ResolverImport::displayEndpoint(entry)) << " | "
               << protocolToString(entry.protocol) << " | "
               << formatStat(entry.stats, entry.stats.medianMs) << " | "
               << formatStat(entry.stats, entry.stats.p90Ms) << " | "
               << formatStat(entry.stats, entry.stats.lossPercent, false) << (entry.stats.totalCount > 0 ? "% | " : " | ")
               << formatStat(entry.uncachedStats, entry.uncachedStats.medianMs) << " | "
               << formatStat(entry.uncachedStats, entry.uncachedStats.p90Ms) << " | "
               << formatStat(entry.uncachedStats, entry.uncachedStats.lossPercent, false) << (entry.uncachedStats.totalCount > 0 ? "% | " : " | ")
               << markdownEscape(dnssecFor(entry)) << " | "
               << statusToString(entry.status) << " | "
               << markdownEscape(verdictFor(entry, ranking)) << " |\n";
    }
    return out;
}

bool ResultExporter::saveCsv(const QString& path, const QList<ResolverEntry>& entries, QString* error)
{
    return saveText(path, toCsv(entries), error);
}

bool ResultExporter::saveTextTable(const QString& path, const QList<ResolverEntry>& entries, QString* error)
{
    return saveText(path, toTextTable(entries), error);
}
