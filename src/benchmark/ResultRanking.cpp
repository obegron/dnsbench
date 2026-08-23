#include "benchmark/ResultRanking.h"

#include "benchmark/Statistics.h"

#include <algorithm>
#include <cmath>

namespace {

constexpr double minimumMeaningfulDifferenceMs = 0.1;
// Normal-approximation standard-error factors for the median and p90. Actual
// pass-to-pass spread is preferred whenever at least two passes are available.
constexpr double medianStandardErrorFactor = 1.253314;
constexpr double p90StandardErrorFactor = 1.709;
constexpr double confidenceMultiplier = 1.96;

struct RankingUncertainty {
    double scoreMs = 0.0;
    double p90ScoreMs = 0.0;
    bool fromRepeatedPasses = false;
};

bool hasUncachedMeasurement(const ResolverEntry& entry)
{
    return entry.uncachedStats.totalCount > 0
        || !entry.uncachedSamples.isEmpty()
        || !entry.uncachedPassSamples.isEmpty();
}

double average(double left, double right)
{
    return (left + right) / 2.0;
}

Statistics statisticsForSamples(const QVector<ResolverSamplePoint>& samples)
{
    QVector<double> rtts;
    rtts.reserve(samples.size());
    for (const ResolverSamplePoint& sample : samples) {
        if (sample.success) {
            rtts.push_back(sample.rttMs);
        }
    }
    return Statistics::fromSamples(rtts, samples.size());
}

double sampleStandardDeviation(const QVector<double>& values)
{
    if (values.size() < 2) {
        return 0.0;
    }
    double sum = 0.0;
    for (double value : values) {
        sum += value;
    }
    const double mean = sum / values.size();
    double squaredDifferences = 0.0;
    for (double value : values) {
        const double difference = value - mean;
        squaredDifferences += difference * difference;
    }
    return std::sqrt(squaredDifferences / (values.size() - 1));
}

RankingUncertainty repeatedPassUncertainty(const ResolverEntry& entry, ResultRankingMode mode)
{
    QVector<double> scores;
    QVector<double> p90Scores;
    const int passCount = mode == ResultRankingMode::CachedAndUncached
        ? std::min(entry.passSamples.size(), entry.uncachedPassSamples.size())
        : entry.passSamples.size();

    for (int pass = 0; pass < passCount; ++pass) {
        ResolverEntry passEntry;
        passEntry.status = ResolverStatus::Finished;
        passEntry.stats = statisticsForSamples(entry.passSamples.at(pass));
        if (mode == ResultRankingMode::CachedAndUncached) {
            passEntry.uncachedStats = statisticsForSamples(entry.uncachedPassSamples.at(pass));
        }
        const ResultRankingMetrics metrics = resultRankingMetrics(passEntry, mode);
        if (metrics.hasScore) {
            scores.push_back(metrics.scoreMs);
            p90Scores.push_back(metrics.p90ScoreMs);
        }
    }

    if (scores.size() < 2) {
        return {};
    }
    return {
        sampleStandardDeviation(scores),
        sampleStandardDeviation(p90Scores),
        true,
    };
}

double statisticUncertainty(const Statistics& stats, double factor)
{
    if (stats.successCount < 2) {
        return minimumMeaningfulDifferenceMs;
    }
    return factor * stats.stddevMs / std::sqrt(static_cast<double>(stats.successCount));
}

RankingUncertainty samplingUncertainty(const ResolverEntry& entry, ResultRankingMode mode)
{
    const double cachedScore = statisticUncertainty(entry.stats, medianStandardErrorFactor);
    const double cachedP90 = statisticUncertainty(entry.stats, p90StandardErrorFactor);
    if (mode == ResultRankingMode::CachedOnly) {
        return {cachedScore, cachedP90, false};
    }

    const double uncachedScore = statisticUncertainty(entry.uncachedStats, medianStandardErrorFactor);
    const double uncachedP90 = statisticUncertainty(entry.uncachedStats, p90StandardErrorFactor);
    return {
        std::hypot(cachedScore / 2.0, uncachedScore / 2.0),
        std::hypot(cachedP90 / 2.0, uncachedP90 / 2.0),
        false,
    };
}

RankingUncertainty rankingUncertainty(const ResolverEntry& entry, ResultRankingMode mode)
{
    const RankingUncertainty repeated = repeatedPassUncertainty(entry, mode);
    return repeated.fromRepeatedPasses ? repeated : samplingUncertainty(entry, mode);
}

double comparisonMargin(double left, double right, bool repeatedPasses)
{
    const double combined = std::hypot(left, right);
    return std::max(minimumMeaningfulDifferenceMs,
        repeatedPasses ? combined : confidenceMultiplier * combined);
}

bool resultLessThan(const ResolverEntry& left, const ResolverEntry& right, ResultRankingMode mode)
{
    const ResultRankingMetrics leftMetrics = resultRankingMetrics(left, mode);
    const ResultRankingMetrics rightMetrics = resultRankingMetrics(right, mode);
    if (leftMetrics.reliable != rightMetrics.reliable) {
        return leftMetrics.reliable;
    }
    if (!leftMetrics.reliable && leftMetrics.lossPercent != rightMetrics.lossPercent) {
        return leftMetrics.lossPercent < rightMetrics.lossPercent;
    }
    if (leftMetrics.hasScore != rightMetrics.hasScore) {
        return leftMetrics.hasScore;
    }
    if (leftMetrics.scoreMs != rightMetrics.scoreMs) {
        return leftMetrics.scoreMs < rightMetrics.scoreMs;
    }
    if (leftMetrics.p90ScoreMs != rightMetrics.p90ScoreMs) {
        return leftMetrics.p90ScoreMs < rightMetrics.p90ScoreMs;
    }
    if (leftMetrics.meanScoreMs != rightMetrics.meanScoreMs) {
        return leftMetrics.meanScoreMs < rightMetrics.meanScoreMs;
    }
    return QString::localeAwareCompare(left.effectiveName(), right.effectiveName()) < 0;
}

}

ResultRankingMode resultRankingMode(const QList<ResolverEntry>& entries)
{
    return std::any_of(entries.cbegin(), entries.cend(), hasUncachedMeasurement)
        ? ResultRankingMode::CachedAndUncached
        : ResultRankingMode::CachedOnly;
}

ResultRankingMetrics resultRankingMetrics(const ResolverEntry& entry, ResultRankingMode mode)
{
    ResultRankingMetrics result;
    if (!entry.stats.hasSamples()) {
        result.lossPercent = entry.stats.totalCount > 0 ? entry.stats.lossPercent : 100.0;
        return result;
    }

    if (mode == ResultRankingMode::CachedOnly) {
        result.hasScore = true;
        result.scoreMs = entry.stats.medianMs;
        result.p90ScoreMs = entry.stats.p90Ms;
        result.meanScoreMs = entry.stats.meanMs;
        result.lossPercent = entry.stats.lossPercent;
    } else {
        const bool hasUncachedSamples = entry.uncachedStats.hasSamples();
        result.lossPercent = average(entry.stats.lossPercent,
            entry.uncachedStats.totalCount > 0 ? entry.uncachedStats.lossPercent : 100.0);
        if (hasUncachedSamples) {
            result.hasScore = true;
            result.scoreMs = average(entry.stats.medianMs, entry.uncachedStats.medianMs);
            result.p90ScoreMs = average(entry.stats.p90Ms, entry.uncachedStats.p90Ms);
            result.meanScoreMs = average(entry.stats.meanMs, entry.uncachedStats.meanMs);
        }
    }
    result.reliable = result.hasScore && result.lossPercent <= 1.0;
    return result;
}

ResultRanking rankResolverResults(const QList<ResolverEntry>& entries)
{
    ResultRanking result;
    result.mode = resultRankingMode(entries);
    for (const ResolverEntry& entry : entries) {
        if (entry.status == ResolverStatus::Finished && entry.stats.hasSamples()) {
            result.ordered.push_back(entry);
        }
    }
    std::sort(result.ordered.begin(), result.ordered.end(), [mode = result.mode](const ResolverEntry& left, const ResolverEntry& right) {
        return resultLessThan(left, right, mode);
    });

    if (!result.ordered.isEmpty()
        && resultRankingMetrics(result.ordered.first(), result.mode).reliable) {
        const ResolverEntry& leader = result.ordered.first();
        result.leaderIds.insert(leader.id);
        const ResultRankingMetrics leaderMetrics = resultRankingMetrics(leader, result.mode);
        const RankingUncertainty leaderUncertainty = rankingUncertainty(leader, result.mode);

        for (int i = 1; i < result.ordered.size(); ++i) {
            const ResolverEntry& candidate = result.ordered.at(i);
            const ResultRankingMetrics candidateMetrics = resultRankingMetrics(candidate, result.mode);
            if (!candidateMetrics.reliable) {
                break;
            }
            const RankingUncertainty candidateUncertainty = rankingUncertainty(candidate, result.mode);
            const bool repeatedPasses = leaderUncertainty.fromRepeatedPasses
                && candidateUncertainty.fromRepeatedPasses;
            const double scoreMargin = comparisonMargin(
                leaderUncertainty.scoreMs,
                candidateUncertainty.scoreMs,
                repeatedPasses);
            const double p90Margin = comparisonMargin(
                leaderUncertainty.p90ScoreMs,
                candidateUncertainty.p90ScoreMs,
                repeatedPasses);
            const double scoreGap = candidateMetrics.scoreMs - leaderMetrics.scoreMs;
            const double p90Gap = std::abs(candidateMetrics.p90ScoreMs - leaderMetrics.p90ScoreMs);

            if (i == 1) {
                result.leaderGapMs = scoreGap;
                result.leaderUncertaintyMs = scoreMargin;
            }
            if (scoreGap <= scoreMargin && p90Gap <= p90Margin) {
                result.leaderIds.insert(candidate.id);
            } else {
                break;
            }
        }
    }

    for (int i = 0; i < result.ordered.size(); ++i) {
        const ResolverEntry& entry = result.ordered.at(i);
        result.ranks.insert(entry.id, result.leaderIds.contains(entry.id) ? 1 : i + 1);
    }
    return result;
}

QString resultRankingBasis(ResultRankingMode mode)
{
    return mode == ResultRankingMode::CachedAndUncached
        ? QStringLiteral("50% cached median + 50% uncached median; 50/50 p90 tie-break")
        : QStringLiteral("cached median; cached p90 tie-break");
}
