#include "export/ResultExporter.h"

#include "model/ResolverModel.h"

#include <QTest>

namespace {

ResolverEntry measuredEntry()
{
    ResolverEntry entry;
    entry.address = QStringLiteral("1.1.1.1");
    entry.displayName = QStringLiteral("Measured");
    entry.protocol = ResolverProtocol::IPv4;
    entry.port = 53;
    entry.id = ResolverModel::makeId(entry);
    entry.status = ResolverStatus::Finished;
    entry.stats = Statistics::fromSamples({5}, 1);
    return entry;
}

}

class ResultExporterTest : public QObject {
    Q_OBJECT

private slots:
    void marksUnmeasuredUncachedFieldsAsUnavailable()
    {
        const QString table = ResultExporter::toTextTable({measuredEntry()});
        QVERIFY(table.contains(QStringLiteral("| 5.0 | 5.0 | 0.0% | - | - | - |")));

        const QString csv = ResultExporter::toCsv({measuredEntry()});
        QVERIFY(csv.contains(QStringLiteral(",5.0,5.0,5.0,0.0,5.0,5.0,0.0,-,-,-,-,-,-,-,")));
    }

    void distinguishesAllLossFromMissingMeasurements()
    {
        ResolverEntry entry = measuredEntry();
        entry.stats = Statistics::fromSamples({}, 2);

        const QString table = ResultExporter::toTextTable({entry});
        QVERIFY(table.contains(QStringLiteral("| - | - | 100.0% | - | - | - |")));
    }

    void exportsExplicitCombinedRankingScore()
    {
        ResolverEntry entry = measuredEntry();
        entry.stats = Statistics::fromSamples({4.0, 5.0, 6.0}, 3);
        entry.uncachedStats = Statistics::fromSamples({14.0, 15.0, 16.0}, 3);

        const QString csv = ResultExporter::toCsv({entry});
        QVERIFY(csv.startsWith(QStringLiteral("Rank,Ranking Score (ms),Ranking P90 (ms),Ranking Basis")));
        QVERIFY(csv.contains(QStringLiteral("1,10.0,11.0,50% cached median + 50% uncached median; 50/50 p90 tie-break")));

        const QString table = ResultExporter::toTextTable({entry});
        QVERIFY(table.contains(QStringLiteral("| 1 | 10.0 | 11.0 | 50% cached median + 50% uncached median; 50/50 p90 tie-break |")));
    }
};

QTEST_GUILESS_MAIN(ResultExporterTest)
#include "test_result_exporter.moc"
