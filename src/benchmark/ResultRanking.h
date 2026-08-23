#pragma once

#include "model/ResolverEntry.h"

#include <QHash>
#include <QList>
#include <QSet>
#include <QString>

enum class ResultRankingMode {
    CachedOnly,
    CachedAndUncached
};

struct ResultRankingMetrics {
    bool hasScore = false;
    bool reliable = false;
    double scoreMs = 0.0;
    double p90ScoreMs = 0.0;
    double meanScoreMs = 0.0;
    double lossPercent = 0.0;
};

struct ResultRanking {
    ResultRankingMode mode = ResultRankingMode::CachedOnly;
    QList<ResolverEntry> ordered;
    QHash<QString, int> ranks;
    QSet<QString> leaderIds;
    double leaderGapMs = 0.0;
    double leaderUncertaintyMs = 0.0;

    bool hasClearLeader() const { return leaderIds.size() == 1; }
    bool hasIndistinguishableLeaders() const { return leaderIds.size() > 1; }
};

ResultRankingMode resultRankingMode(const QList<ResolverEntry>& entries);
ResultRankingMetrics resultRankingMetrics(const ResolverEntry& entry, ResultRankingMode mode);
ResultRanking rankResolverResults(const QList<ResolverEntry>& entries);
QString resultRankingBasis(ResultRankingMode mode);

