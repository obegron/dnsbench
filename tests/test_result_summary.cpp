#include "benchmark/ResultSummary.h"

#include <QTest>

namespace {

ResolverEntry entry(const QString& address, double medianMs, bool system = false, int samples = 50, double failedPercent = 0.0)
{
    ResolverEntry result;
    result.id = address;
    result.address = address;
    result.displayName = address;
    result.systemResolver = system;
    result.status = ResolverStatus::Finished;
    QVector<double> rtts;
    const int failed = static_cast<int>(samples * failedPercent / 100.0);
    for (int i = 0; i < samples; ++i) {
        ResolverSamplePoint point;
        point.sampleIndex = i;
        point.success = i >= failed;
        point.rttMs = point.success ? medianMs + (i % 3) * 0.1 : 0.0;
        result.samples.push_back(point);
        if (point.success) {
            rtts.push_back(point.rttMs);
        }
    }
    result.passSamples = {result.samples};
    result.stats = Statistics::fromSamples(rtts, samples);
    return result;
}

ResolverEntry silent(const QString& address, bool system = false)
{
    ResolverEntry result = entry(address, 0.0, system, 3, 100.0);
    result.status = ResolverStatus::Sidelined;
    return result;
}

}

class ResultSummaryTest : public QObject {
    Q_OBJECT

private slots:
    void namesCurrentDnsAndSmallGain()
    {
        const auto summary = summarizeResults({entry("192.168.1.1", 12.0, true), entry("9.9.9.9", 6.0)});
        QVERIFY2(summary.headline.startsWith("You use 192.168.1.1"), qPrintable(summary.headline));
        QVERIFY(summary.headline.contains("Fastest: 9.9.9.9"));
        QVERIFY(summary.advice.contains("unlikely to notice"));
        QVERIFY(summary.advice.contains("device on your network"));
    }

    void reportsWorthwhileGainWithoutLanNote()
    {
        const auto summary = summarizeResults({entry("8.8.8.8", 60.0, true), entry("9.9.9.9", 10.0)});
        QVERIFY(summary.advice.contains("would save about 50.0 ms"));
        QVERIFY(!summary.advice.contains("unlikely to notice"));
        QVERIFY(!summary.advice.contains("device on your network"));
    }

    void doesNotSuggestSwitchingFromTheFastest()
    {
        const auto summary = summarizeResults({entry("192.168.1.1", 2.0, true), entry("9.9.9.9", 20.0)});
        QVERIFY(summary.headline.contains("as fast as anything tested"));
        QVERIFY(summary.advice.contains("no speed reason to switch"));
    }

    void reportsFailingCurrentDns()
    {
        const auto failing = summarizeResults({entry("192.168.1.1", 5.0, true, 50, 20.0), entry("9.9.9.9", 20.0)});
        QVERIFY2(failing.headline.contains("failed 20.0% of queries"), qPrintable(failing.headline));
        const auto dead = summarizeResults({silent("192.168.1.1", true), entry("9.9.9.9", 20.0)});
        QVERIFY2(dead.headline.contains("did not respond"), qPrintable(dead.headline));
    }

    void stoppedRunStillAnswers()
    {
        auto first = entry("9.9.9.9", 10.0, false, 20);
        auto second = entry("8.8.8.8", 30.0, false, 21);
        first.status = second.status = ResolverStatus::Stopped;
        const auto summary = summarizeResults({first, second}, {true, 50, 1});
        QVERIFY2(summary.headline.startsWith("Stopped early, based on 20 of 50 samples"), qPrintable(summary.headline));
        QVERIFY(summary.headline.contains("Fastest: 9.9.9.9"));
        first = entry("9.9.9.9", 10.0, false, 3);
        first.status = ResolverStatus::Stopped;
        QVERIFY(summarizeResults({first}, {true, 50, 1}).headline.contains("before there was enough data"));
    }

    void explainsWhenNothingAnswers()
    {
        const auto summary = summarizeResults({silent("192.168.1.1", true), silent("9.9.9.9")});
        QVERIFY(summary.headline.contains("no recommendation"));
        QVERIFY(summary.advice.contains("Check your network"));
    }
};

QTEST_GUILESS_MAIN(ResultSummaryTest)
#include "test_result_summary.moc"
