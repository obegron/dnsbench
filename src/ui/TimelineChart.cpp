#include "ui/TimelineChart.h"

#include <QChart>
#include <QChartView>
#include <QCheckBox>
#include <QDialog>
#include <QHBoxLayout>
#include <QLineSeries>
#include <QLogValueAxis>
#include <QPainter>
#include <QScatterSeries>
#include <QStringList>
#include <QValueAxis>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>
#include <memory>

namespace {

QChart* createTimelineChart(const ResolverEntry& entry, bool large, bool overlayPasses)
{
    auto* chart = new QChart();
    chart->legend()->setVisible(true);
    chart->setTitle(overlayPasses
            ? QStringLiteral("%1 response timeline (passes overlaid)").arg(entry.effectiveName())
            : QStringLiteral("%1 response timeline").arg(entry.effectiveName()));

    QVector<QVector<ResolverSamplePoint>> passes = entry.passSamples.isEmpty()
        ? QVector<QVector<ResolverSamplePoint>>{entry.samples}
        : entry.passSamples;
    QStringList passNames;
    const auto appendPassNames = [&passNames](const QString& prefix, int count) {
        for (int pass = 0; pass < count; ++pass) {
            passNames.push_back(count > 1
                    ? QStringLiteral("%1 pass %2").arg(prefix).arg(pass + 1)
                    : prefix);
        }
    };
    appendPassNames(QStringLiteral("Cached"), passes.size());
    if (!entry.uncachedSamples.isEmpty()) {
        if (entry.uncachedPassSamples.isEmpty()) {
            passes.push_back(entry.uncachedSamples);
            passNames.push_back(QStringLiteral("Random names"));
        } else {
            appendPassNames(QStringLiteral("Random names"), entry.uncachedPassSamples.size());
            for (const QVector<ResolverSamplePoint>& samples : entry.uncachedPassSamples) {
                passes.push_back(samples);
            }
        }
    }

    QList<QLineSeries*> rttSeries;
    auto* lossSeries = new QScatterSeries(chart);
    lossSeries->setName(QStringLiteral("Failed"));
    lossSeries->setMarkerShape(QScatterSeries::MarkerShapeRectangle);
    lossSeries->setMarkerSize(large ? 9.0 : 7.0);
    lossSeries->setColor(QColor(205, 67, 54));
    lossSeries->setBorderColor(QColor(205, 67, 54));

    const QVector<QColor> colors = {
        QColor(57, 154, 89),
        QColor(66, 135, 245),
        QColor(210, 154, 45),
        QColor(147, 96, 216),
        QColor(36, 169, 181),
    };

    // Resolvers on the local network often answer in well under a millisecond.
    constexpr qreal floorMs = 0.01;
    qreal minRtt = 1.0;
    for (const QVector<ResolverSamplePoint>& samples : passes) {
        for (const ResolverSamplePoint& sample : samples) {
            if (sample.success) {
                minRtt = std::min(minRtt, std::max(floorMs, sample.rttMs));
            }
        }
    }
    const qreal axisMinimum = std::pow(10.0, std::floor(std::log10(minRtt)));

    qreal maxRtt = 1.0;
    int maxSample = 1;
    int sampleOffset = 0;
    for (int pass = 0; pass < passes.size(); ++pass) {
        auto* series = new QLineSeries(chart);
        series->setName(pass < passNames.size()
                ? passNames.at(pass)
                : (passes.size() > 1
                    ? QStringLiteral("Pass %1").arg(pass + 1)
                    : QStringLiteral("RTT (ms, log scale)")));
        series->setColor(colors.at(pass % colors.size()));

        const QVector<ResolverSamplePoint>& samples = passes.at(pass);
        for (const ResolverSamplePoint& sample : samples) {
            const int sampleIndex = (overlayPasses ? 0 : sampleOffset) + sample.sampleIndex + 1;
            const qreal x = sampleIndex;
            maxSample = std::max(maxSample, sampleIndex);
            if (sample.success) {
                const qreal y = std::max(floorMs, sample.rttMs);
                series->append(x, y);
                maxRtt = std::max(maxRtt, y);
            } else {
                lossSeries->append(x, axisMinimum);
            }
        }
        if (!overlayPasses) {
            sampleOffset += samples.size();
        }
        rttSeries.push_back(series);
    }

    for (QLineSeries* series : rttSeries) {
        chart->addSeries(series);
    }
    chart->addSeries(lossSeries);

    auto* axisX = new QValueAxis(chart);
    axisX->setTitleText(QStringLiteral("Sample"));
    axisX->setRange(1, std::max(2, maxSample));
    axisX->setLabelFormat("%d");
    axisX->setTickCount(large ? 12 : 6);

    auto* axisY = new QLogValueAxis(chart);
    axisY->setTitleText(QStringLiteral("Response time"));
    axisY->setBase(10);
    axisY->setLabelFormat("%g ms");
    axisY->setRange(axisMinimum, std::max(10.0, maxRtt * 1.25));

    chart->addAxis(axisX, Qt::AlignBottom);
    chart->addAxis(axisY, Qt::AlignLeft);
    for (QLineSeries* series : rttSeries) {
        series->attachAxis(axisX);
        series->attachAxis(axisY);
    }
    lossSeries->attachAxis(axisX);
    lossSeries->attachAxis(axisY);

    return chart;
}

}

QChart* createTimelineChart(const ResolverEntry& entry, bool large)
{
    return createTimelineChart(entry, large, false);
}

void openTimelineChartDialog(QWidget* parent, const ResolverEntry& entry)
{
    if (entry.samples.isEmpty() && entry.passSamples.isEmpty()) {
        return;
    }

    auto* dialog = new QDialog(parent);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setWindowTitle(QStringLiteral("%1 Timeline").arg(entry.effectiveName()));
    dialog->resize(1100, 650);

    auto* chartView = new QChartView(createTimelineChart(entry, true, false), dialog);
    chartView->setRenderHint(QPainter::Antialiasing);

    auto* overlayToggle = new QCheckBox(QStringLiteral("Overlay passes"), dialog);
    overlayToggle->setEnabled(entry.passSamples.size() > 1 || !entry.uncachedSamples.isEmpty());
    overlayToggle->setToolTip(QStringLiteral("Draw each pass against the same sample numbers instead of end-to-end."));
    QObject::connect(overlayToggle, &QCheckBox::toggled, chartView, [chartView, entry](bool checked) {
        // setChart() hands the previous chart back to the caller.
        const std::unique_ptr<QChart> previous(chartView->chart());
        chartView->setChart(createTimelineChart(entry, true, checked));
    });

    auto* controls = new QHBoxLayout();
    controls->addWidget(overlayToggle);
    controls->addStretch();

    auto* layout = new QVBoxLayout(dialog);
    layout->addLayout(controls);
    layout->addWidget(chartView);
    dialog->show();
}
