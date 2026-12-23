#include "benchmark/ResultSummary.h"

#include "benchmark/ResultRanking.h"

#include <QHostAddress>

#include <algorithm>
#include <limits>
#include <optional>

namespace {

// Below this many samples a stopped resolver says too little to rank.
constexpr int minimumPartialSamples = 10;
// Differences of a few milliseconds per lookup disappear in page-load time.
constexpr double noticeableGainMs = 10.0;

QString ms(double value)
{
    return QStringLiteral("%1 ms").arg(value, 0, 'f', 1);
}

QString joinNames(const QStringList& names, int limit = 3)
{
    QStringList shown = names.mid(0, limit);
    if (names.size() > limit) {
        shown.last() += QStringLiteral(" and %1 more").arg(names.size() - limit);
        return shown.join(QStringLiteral(", "));
    }
    if (shown.size() < 2) {
        return shown.join(QString());
    }
    const QString last = shown.takeLast();
    return QStringLiteral("%1 and %2").arg(shown.join(QStringLiteral(", ")), last);
}

bool isLocalNetworkAddress(const QString& text)
{
    const QHostAddress address(text);
    return address.isInSubnet(QHostAddress(QStringLiteral("10.0.0.0")), 8)
        || address.isInSubnet(QHostAddress(QStringLiteral("172.16.0.0")), 12)
        || address.isInSubnet(QHostAddress(QStringLiteral("192.168.0.0")), 16)
        || address.isInSubnet(QHostAddress(QStringLiteral("fc00::")), 7)
        || address.isInSubnet(QHostAddress(QStringLiteral("fe80::")), 10);
}

// Present partially measured resolvers as finished so they can be ranked.
QList<ResolverEntry> acceptPartialResults(QList<ResolverEntry> entries, int* fewestSamples)
{
    int fewest = std::numeric_limits<int>::max();
    bool dropRandomNames = false;
    for (ResolverEntry& entry : entries) {
        if (entry.status == ResolverStatus::Stopped && entry.stats.totalCount >= minimumPartialSamples) {
            entry.status = ResolverStatus::Finished;
        }
        if (entry.status == ResolverStatus::Finished && entry.stats.hasSamples()) {
            fewest = std::min(fewest, entry.stats.totalCount);
            dropRandomNames = dropRandomNames || entry.uncachedStats.totalCount < minimumPartialSamples;
        }
    }
    if (dropRandomNames) {
        for (ResolverEntry& entry : entries) {
            entry.uncachedStats = {};
            entry.uncachedSamples.clear();
            entry.uncachedPassSamples.clear();
        }
    }
    *fewestSamples = fewest == std::numeric_limits<int>::max() ? 0 : fewest;
    return entries;
}

}

ResultSummary summarizeResults(const QList<ResolverEntry>& run, const ResultSummaryContext& context)
{
    ResultSummary summary;
    int fewestSamples = 0;
    const QList<ResolverEntry> entries = context.stopped ? acceptPartialResults(run, &fewestSamples) : run;
    const ResultRanking ranking = rankResolverResults(entries);
    const auto metricsOf = [&ranking](const ResolverEntry& entry) { return resultRankingMetrics(entry, ranking.mode); };

    QList<ResolverEntry> reliable;
    QList<ResolverEntry> unanswered;
    QStringList failing;
    QStringList outliers;
    QStringList authenticated;
    std::optional<ResolverEntry> stable;
    for (const ResolverEntry& entry : ranking.ordered) {
        const ResultRankingMetrics metrics = metricsOf(entry);
        if (metrics.reliable) {
            reliable.push_back(entry);
        } else if (metrics.lossPercent > 1.0) {
            failing << QStringLiteral("%1 (%2%)").arg(entry.effectiveName()).arg(metrics.lossPercent, 0, 'f', 1);
        }
        if (!stable || entry.stats.stddevMs < stable->stats.stddevMs) {
            stable = entry;
        }
        if (resolverHasLatencyOutliers(entry)) {
            outliers << QStringLiteral("%1 (max %2)").arg(entry.effectiveName(), ms(entry.stats.maxMs));
        }
        if (entry.dnssecAuthenticatedDataSeen) {
            authenticated << entry.effectiveName();
        }
    }
    for (const ResolverEntry& entry : entries) {
        if (entry.status == ResolverStatus::Sidelined || entry.status == ResolverStatus::Failed) {
            unanswered.push_back(entry);
        }
    }

    // The resolver in use now: the best-ranked system one, else one that failed.
    std::optional<ResolverEntry> current;
    for (const ResolverEntry& entry : ranking.ordered) {
        if (entry.systemResolver) {
            current = entry;
            break;
        }
    }
    if (!current) {
        const auto failed = std::find_if(unanswered.cbegin(), unanswered.cend(), [](const ResolverEntry& entry) { return entry.systemResolver; });
        if (failed != unanswered.cend()) {
            current = *failed;
        }
    }

    if (reliable.isEmpty()) {
        summary.headline = context.stopped && ranking.ordered.isEmpty()
            ? QStringLiteral("Stopped before there was enough data to compare resolvers.")
            : QStringLiteral("No resolver answered reliably, so there is no recommendation.");
        if (!context.stopped || !ranking.ordered.isEmpty()) {
            summary.advice = QStringLiteral("Check your network connection. A firewall or DNS filter may also be blocking outside resolvers.");
        }
    } else {
        QList<ResolverEntry> leaders;
        QStringList leaderNames;
        for (const ResolverEntry& entry : reliable) {
            if (ranking.leaderIds.contains(entry.id)) {
                leaders.push_back(entry);
                leaderNames << entry.effectiveName();
            }
        }
        const double best = metricsOf(leaders.first()).scoreMs;
        const double worstLeader = metricsOf(leaders.last()).scoreMs;
        const QString fastest = leaders.size() > 1
            ? QStringLiteral("%1, effectively tied at %2–%3").arg(joinNames(leaderNames)).arg(best, 0, 'f', 1).arg(ms(worstLeader))
            : QStringLiteral("%1 (%2)").arg(leaderNames.first(), ms(best));

        if (!current) {
            summary.headline = QStringLiteral("Fastest: %1.").arg(fastest);
        } else if (ranking.leaderIds.contains(current->id)) {
            summary.headline = QStringLiteral("Your current DNS, %1, is as fast as anything tested (%2).")
                                   .arg(current->address, ms(metricsOf(*current).scoreMs));
            if (entries.size() > 1) {
                summary.advice = QStringLiteral("There is no speed reason to switch.");
            }
        } else if (metricsOf(*current).reliable) {
            const double currentMs = metricsOf(*current).scoreMs;
            const double gain = currentMs - best;
            summary.headline = QStringLiteral("You use %1 (%2). Fastest: %3.").arg(current->address, ms(currentMs), fastest);
            summary.advice = gain < noticeableGainMs
                ? QStringLiteral("Switching would save about %1 per lookup, which you are unlikely to notice.").arg(ms(gain))
                : QStringLiteral("Switching would save about %1 per lookup.").arg(ms(gain));
        } else {
            const ResultRankingMetrics metrics = metricsOf(*current);
            summary.headline = current->stats.hasSamples()
                ? QStringLiteral("Your current DNS, %1, failed %2% of queries. Fastest reliable: %3.")
                      .arg(current->address).arg(metrics.lossPercent, 0, 'f', 1).arg(fastest)
                : QStringLiteral("Your current DNS, %1, did not respond. Fastest reliable: %2.").arg(current->address, fastest);
        }
        if (current && !ranking.leaderIds.contains(current->id) && isLocalNetworkAddress(current->address)) {
            summary.advice += QStringLiteral(" %1 is a device on your network, such as a router or Pi-hole. Switching may bypass its ad blocking, filtering or local names.")
                                  .arg(current->address);
            summary.advice = summary.advice.trimmed();
        }
        for (const ResolverEntry& entry : leaders.mid(0, 3)) {
            if (!entry.resolverNotes.isEmpty()) {
                summary.details << QStringLiteral("%1: %2").arg(entry.effectiveName(), entry.resolverNotes);
            }
        }
    }

    if (context.stopped && !ranking.ordered.isEmpty()) {
        const int planned = context.samplesPerResolver * std::max(1, context.requestedPasses);
        summary.headline.prepend(QStringLiteral("Stopped early, based on %1 of %2 samples per resolver. ").arg(fewestSamples).arg(planned));
    }

    if (reliable.size() > 1) {
        QStringList top;
        for (int i = 0; i < std::min<int>(5, reliable.size()); ++i) {
            const ResultRankingMetrics metrics = metricsOf(reliable.at(i));
            top << QStringLiteral("  %1. %2: %3, p90 %4")
                       .arg(ranking.ranks.value(reliable.at(i).id, i + 1))
                       .arg(reliable.at(i).effectiveName(), ms(metrics.scoreMs), ms(metrics.p90ScoreMs));
        }
        summary.details << QStringLiteral("Fastest reliable resolvers:\n%1").arg(top.join(QLatin1Char('\n')));
    }
    if (ranking.hasIndistinguishableLeaders()) {
        summary.details << QStringLiteral("The leaders are indistinguishable within measurement variation: the first two differ by %1, inside a %2 margin.")
                               .arg(QStringLiteral("%1 ms").arg(ranking.leaderGapMs, 0, 'f', 2), QStringLiteral("%1 ms").arg(ranking.leaderUncertaintyMs, 0, 'f', 2));
    }
    if (stable && ranking.ordered.size() > 1) {
        summary.details << QStringLiteral("Most consistent: %1 (standard deviation %2).").arg(stable->effectiveName(), ms(stable->stats.stddevMs));
    }
    if (!failing.isEmpty()) {
        summary.details << QStringLiteral("Failed queries: %1.").arg(failing.join(QStringLiteral(", ")));
    }
    if (!outliers.isEmpty()) {
        summary.details << QStringLiteral("Occasional slow answers, but no failures: %1.").arg(outliers.join(QStringLiteral(", ")));
    }

    QStringList consistency;
    for (const ResolverEntry& entry : std::as_const(reliable)) {
        if (entry.passSamples.size() < 2 || consistency.size() >= 5) {
            continue;
        }
        double lowest = std::numeric_limits<double>::max();
        double highest = 0.0;
        for (const QVector<ResolverSamplePoint>& pass : entry.passSamples) {
            QVector<double> rtts;
            for (const ResolverSamplePoint& sample : pass) {
                if (sample.success) {
                    rtts << sample.rttMs;
                }
            }
            if (!rtts.isEmpty()) {
                const double median = Statistics::fromSamples(rtts, rtts.size()).medianMs;
                lowest = std::min(lowest, median);
                highest = std::max(highest, median);
            }
        }
        if (highest >= lowest) {
            consistency << QStringLiteral("  %1: medians differ by %2 across %3 passes")
                               .arg(entry.effectiveName(), ms(highest - lowest)).arg(entry.passSamples.size());
        }
    }
    if (!consistency.isEmpty()) {
        summary.details << QStringLiteral("Consistency between passes:\n%1").arg(consistency.join(QLatin1Char('\n')));
    }

    if (!unanswered.isEmpty()) {
        QStringList names;
        int encrypted = 0;
        for (const ResolverEntry& entry : std::as_const(unanswered)) {
            names << entry.effectiveName();
            encrypted += entry.protocol == ResolverProtocol::DoH ? 1 : 0;
        }
        summary.details << QStringLiteral("No response (skipped): %1.").arg(names.join(QStringLiteral(", ")));
        const bool anyDohAnswered = std::any_of(ranking.ordered.cbegin(), ranking.ordered.cend(), [](const ResolverEntry& entry) {
            return entry.protocol == ResolverProtocol::DoH;
        });
        if (encrypted > 0 && !anyDohAnswered) {
            summary.details << QStringLiteral("No DoH resolver answered. Your network or DNS filter (Pi-hole and AdGuard Home often do this) may be blocking them; the Log tab has the reason.");
        }
    }
    if (!authenticated.isEmpty()) {
        summary.details << QStringLiteral("Reported DNSSEC-authenticated data (AD bit): %1.").arg(authenticated.join(QStringLiteral(", ")));
    }
    if (!ranking.ordered.isEmpty()) {
        summary.details << (ranking.mode == ResultRankingMode::CachedAndUncached
                ? QStringLiteral("The times above average two medians: cached lookups and random names, which the resolver has to look up afresh.")
                : QStringLiteral("The times above are medians for cached lookups."));
    }
    return summary;
}
