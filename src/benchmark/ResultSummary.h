#pragma once

#include "model/ResolverEntry.h"

#include <QList>
#include <QString>
#include <QStringList>

struct ResultSummaryContext {
    // The run was stopped: summarise what was measured instead of nothing.
    bool stopped = false;
    int samplesPerResolver = 0;
    int requestedPasses = 1;
};

struct ResultSummary {
    QString headline;    // The answer: what is used now, and what is fastest.
    QString advice;      // What to make of it; may be empty.
    QStringList details; // Supporting statistics.
};

ResultSummary summarizeResults(const QList<ResolverEntry>& run, const ResultSummaryContext& context = {});
