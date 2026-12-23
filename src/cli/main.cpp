#include "benchmark/Statistics.h"
#include "cli/HeadlessBenchmark.h"
#include "model/ResolverEntry.h"

#include <QCoreApplication>

// Console entry point, used on Windows where the main program has no console.
int main(int argc, char* argv[])
{
    QCoreApplication app(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("dnsbench"));
    QCoreApplication::setApplicationName(QStringLiteral("DNS Benchmark"));
    QCoreApplication::setApplicationVersion(QStringLiteral(DNSBENCH_VERSION));
    qRegisterMetaType<Statistics>("Statistics");
    qRegisterMetaType<ResolverStatus>("ResolverStatus");
    qRegisterMetaType<QVector<ResolverSamplePoint>>("QVector<ResolverSamplePoint>");
    return runHeadlessBenchmark(app);
}
