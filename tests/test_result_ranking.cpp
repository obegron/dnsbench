#include "benchmark/ResultRanking.h"

#include <QTest>

namespace {

Statistics stats(double median, double p90, double mean, double stddev, double loss = 0.0, int samples = 100)
{
    Statistics result;
    result.medianMs = median;
    result.p90Ms = p90;
    result.meanMs = mean;
    result.stddevMs = stddev;
    result.lossPercent = loss;
    result.successCount = samples;
    result.lossCount = static_cast<int>((loss / 100.0) * samples);
    result.totalCount = result.successCount + result.lossCount;
    return result;
}

ResolverEntry entry(QString id, const Statistics& cached, const Statistics& uncached = {})
{
    ResolverEntry result;
    result.id = std::move(id);
    result.displayName = result.id;
    result.status = ResolverStatus::Finished;
    result.stats = cached;
    result.uncachedStats = uncached;
    return result;
}

QVector<ResolverSamplePoint> pass(double first, double second)
{
    return {
        {0, first, true, {}},
        {1, second, true, {}},
    };
}

}

class ResultRankingTest : public QObject {
    Q_OBJECT

private slots:
    void cachedRankingUsesMedianThenP90()
    {
        const ResolverEntry slowTail = entry(QStringLiteral("slow-tail"), stats(10.0, 30.0, 12.0, 0.1));
        const ResolverEntry fastTail = entry(QStringLiteral("fast-tail"), stats(10.0, 20.0, 11.0, 0.1));

        const ResultRanking ranking = rankResolverResults({slowTail, fastTail});
        QCOMPARE(ranking.mode, ResultRankingMode::CachedOnly);
        QCOMPARE(ranking.ordered.first().id, QStringLiteral("fast-tail"));
        QVERIFY(ranking.hasClearLeader());
    }

    void combinedRankingUsesEqualCachedAndUncachedWeight()
    {
        const ResolverEntry cachedWinner = entry(
            QStringLiteral("cached-winner"),
            stats(5.0, 6.0, 5.0, 0.1),
            stats(25.0, 30.0, 25.0, 0.1));
        const ResolverEntry balanced = entry(
            QStringLiteral("balanced"),
            stats(10.0, 12.0, 10.0, 0.1),
            stats(12.0, 14.0, 12.0, 0.1));

        const ResultRanking ranking = rankResolverResults({cachedWinner, balanced});
        QCOMPARE(ranking.mode, ResultRankingMode::CachedAndUncached);
        QCOMPARE(ranking.ordered.first().id, QStringLiteral("balanced"));
        QCOMPARE(resultRankingMetrics(cachedWinner, ranking.mode).scoreMs, 15.0);
        QCOMPARE(resultRankingMetrics(balanced, ranking.mode).scoreMs, 11.0);
    }

    void combinedRankingIncludesUncachedLoss()
    {
        ResolverEntry unreliable = entry(
            QStringLiteral("unreliable"),
            stats(5.0, 6.0, 5.0, 0.1),
            stats(5.0, 6.0, 5.0, 0.1, 4.0));
        const ResolverEntry reliable = entry(
            QStringLiteral("reliable"),
            stats(10.0, 11.0, 10.0, 0.1),
            stats(10.0, 11.0, 10.0, 0.1));

        const ResultRanking ranking = rankResolverResults({unreliable, reliable});
        QCOMPARE(ranking.ordered.first().id, QStringLiteral("reliable"));
        QCOMPARE(resultRankingMetrics(unreliable, ranking.mode).lossPercent, 2.0);
        QVERIFY(!resultRankingMetrics(unreliable, ranking.mode).reliable);
    }

    void closeResultsAreIndistinguishableWithinSamplingUncertainty()
    {
        const ResolverEntry first = entry(QStringLiteral("first"), stats(10.0, 12.0, 10.5, 5.0));
        const ResolverEntry second = entry(QStringLiteral("second"), stats(10.2, 12.1, 10.6, 5.0));

        const ResultRanking ranking = rankResolverResults({first, second});
        QVERIFY(ranking.hasIndistinguishableLeaders());
        QCOMPARE(ranking.ranks.value(QStringLiteral("first")), 1);
        QCOMPARE(ranking.ranks.value(QStringLiteral("second")), 1);
        QVERIFY(ranking.leaderGapMs < ranking.leaderUncertaintyMs);
    }

    void clearlySeparatedResultsHaveOneLeader()
    {
        const ResolverEntry first = entry(QStringLiteral("first"), stats(10.0, 12.0, 10.5, 0.2));
        const ResolverEntry second = entry(QStringLiteral("second"), stats(11.0, 13.0, 11.5, 0.2));

        const ResultRanking ranking = rankResolverResults({first, second});
        QVERIFY(ranking.hasClearLeader());
        QCOMPARE(ranking.leaderIds, QSet<QString>{QStringLiteral("first")});
        QCOMPARE(ranking.ranks.value(QStringLiteral("second")), 2);
    }

    void repeatedPassVariationControlsLeaderTie()
    {
        ResolverEntry first = entry(QStringLiteral("first"), stats(10.0, 10.1, 10.0, 0.01));
        first.passSamples = {pass(9.0, 9.0), pass(11.0, 11.0)};
        ResolverEntry second = entry(QStringLiteral("second"), stats(10.2, 10.3, 10.2, 0.01));
        second.passSamples = {pass(9.2, 9.2), pass(11.2, 11.2)};

        const ResultRanking ranking = rankResolverResults({first, second});
        QVERIFY(ranking.hasIndistinguishableLeaders());
        QVERIFY(ranking.leaderGapMs < ranking.leaderUncertaintyMs);
    }

    void missingUncachedResponsesCannotLeadCombinedRanking()
    {
        Statistics allLost;
        allLost.lossPercent = 100.0;
        allLost.lossCount = 100;
        allLost.totalCount = 100;
        const ResolverEntry incomplete = entry(
            QStringLiteral("incomplete"),
            stats(1.0, 1.0, 1.0, 0.1),
            allLost);
        const ResolverEntry complete = entry(
            QStringLiteral("complete"),
            stats(10.0, 11.0, 10.0, 0.1),
            stats(12.0, 13.0, 12.0, 0.1));

        const ResultRanking ranking = rankResolverResults({incomplete, complete});
        QCOMPARE(ranking.mode, ResultRankingMode::CachedAndUncached);
        QCOMPARE(ranking.ordered.first().id, QStringLiteral("complete"));
        QVERIFY(!resultRankingMetrics(incomplete, ranking.mode).reliable);
    }
};

QTEST_GUILESS_MAIN(ResultRankingTest)
#include "test_result_ranking.moc"
