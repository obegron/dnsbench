#include "ui/MainWindow.h"

#include "benchmark/PassAggregation.h"
#include "benchmark/ResultRanking.h"
#include "benchmark/ResultSummary.h"
#include "detection/SystemDnsDetector.h"
#include "export/ResultExporter.h"
#include "model/ResolverImport.h"
#include "model/TestSites.h"
#include "ui/AddResolverDialog.h"
#include "ui/ResultsTab.h"
#include "ui/InspectorWidget.h"
#include "ui/ChecksWidget.h"
#include "ui/HistoryWidget.h"
#include "session/SessionStore.h"
#include "ui/TestSitesDialog.h"
#include "ui/TimelineChart.h"

#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QCheckBox>
#include <QDateTime>
#include <QDialog>
#include <QComboBox>
#include <QDir>
#include <QEvent>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QHostAddress>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeySequence>
#include <QLabel>
#include <QMenuBar>
#include <QMenu>
#include <QMessageBox>
#include <QPaintEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpression>
#include <QSettings>
#include <QSet>
#include <QShortcut>
#include <QSignalBlocker>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QSortFilterProxyModel>
#include <QSpinBox>
#include <QSplitter>
#include <QStandardItemModel>
#include <QStandardPaths>
#include <QStatusBar>
#include <QStyle>
#include <QStyledItemDelegate>
#include <QTabWidget>
#include <QTableView>
#include <QTextBrowser>
#include <QTextDocument>
#include <QTextStream>
#include <QTimer>
#include <QToolBar>
#include <QToolButton>
#include <QTemporaryFile>
#include <QUrl>
#include <QVBoxLayout>
#include <QWidget>

#include <algorithm>
#include <cmath>
#include <limits>
#include <memory>

namespace {

constexpr int renderedMarkdownRowLimit = 250;
constexpr int maxModelUpdatesPerFlush = 50;
constexpr int browserImportDefaultLimit = 100;
constexpr int browserImportLookbackDays = 30;
constexpr int defaultSampleCount = 50;
// Assumed response time when estimating how long a run takes.
constexpr int typicalResponseMs = 25;

QString formatDuration(qint64 ms)
{
    const qint64 seconds = (ms + 999) / 1000;
    if (seconds < 60) {
        return QStringLiteral("%1 s").arg(seconds);
    }
    if (seconds < 3600) {
        return QStringLiteral("%1 min %2 s").arg(seconds / 60).arg(seconds % 60, 2, 10, QLatin1Char('0'));
    }
    return QStringLiteral("%1 h %2 min").arg(seconds / 3600).arg(seconds % 3600 / 60, 2, 10, QLatin1Char('0'));
}

enum class ResultFilter {
    All = 0,
    ReliableOnly = 1,
    UnreliableOnly = 2,
    NoResultOnly = 3
};

struct BrowserHistorySource {
    QString browserName;
    QString profileName;
    QString historyPath;

    QString label() const
    {
        return QStringLiteral("%1 - %2").arg(browserName, profileName);
    }
};

class ToolbarMenuButton final : public QToolButton {
public:
    explicit ToolbarMenuButton(QWidget* parent = nullptr)
        : QToolButton(parent)
    {
        setProperty("toolbarMenu", true);
    }

protected:
    void paintEvent(QPaintEvent* event) override
    {
        QToolButton::paintEvent(event);

        const QPalette::ColorGroup group = isEnabled() ? QPalette::Active : QPalette::Disabled;
        const QPalette::ColorRole role = isDown() ? QPalette::HighlightedText : QPalette::WindowText;
        QColor color = palette().color(group, role);
        color.setAlphaF(isEnabled() ? 0.85 : 0.45);

        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        QPen pen(color, 1.5, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
        painter.setPen(pen);

        const qreal centerX = width() - 9.0;
        const qreal centerY = height() / 2.0;
        QPainterPath chevron;
        chevron.moveTo(centerX - 3.0, centerY - 1.5);
        chevron.lineTo(centerX, centerY + 1.5);
        chevron.lineTo(centerX + 3.0, centerY - 1.5);
        painter.drawPath(chevron);
    }
};

struct BrowserDomainStats {
    QString domain;
    int visits = 0;
    int typed = 0;
    qint64 lastVisitTime = 0;
};

void addChromiumHistorySources(QList<BrowserHistorySource>* sources, const QString& browserName, const QString& userDataRoot)
{
    const QDir root(userDataRoot);
    if (!root.exists()) {
        return;
    }

    auto addProfile = [&](const QString& profileName, const QString& historyPath) {
        if (!QFileInfo::exists(historyPath)) {
            return;
        }
        if (profileName == QLatin1String("System Profile")) {
            return;
        }
        sources->push_back(BrowserHistorySource{browserName, profileName, historyPath});
    };

    addProfile(QStringLiteral("Default"), root.filePath(QStringLiteral("History")));
    const QFileInfoList profileDirs = root.entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::Readable);
    for (const QFileInfo& profileDir : profileDirs) {
        const QString profileName = profileDir.fileName();
        addProfile(profileName, QDir(profileDir.absoluteFilePath()).filePath(QStringLiteral("History")));
    }
}

QList<BrowserHistorySource> browserHistorySources()
{
    QList<BrowserHistorySource> sources;
    const QString home = QStandardPaths::writableLocation(QStandardPaths::HomeLocation);
#if defined(Q_OS_WIN)
    const QString localBase = QString::fromLocal8Bit(qgetenv("LOCALAPPDATA"));
    const QString roamingBase = QString::fromLocal8Bit(qgetenv("APPDATA"));
    addChromiumHistorySources(&sources, QStringLiteral("Chrome"), QDir(localBase).filePath(QStringLiteral("Google/Chrome/User Data")));
    addChromiumHistorySources(&sources, QStringLiteral("Chrome Beta"), QDir(localBase).filePath(QStringLiteral("Google/Chrome Beta/User Data")));
    addChromiumHistorySources(&sources, QStringLiteral("Chrome Dev"), QDir(localBase).filePath(QStringLiteral("Google/Chrome Dev/User Data")));
    addChromiumHistorySources(&sources, QStringLiteral("Chromium"), QDir(localBase).filePath(QStringLiteral("Chromium/User Data")));
    addChromiumHistorySources(&sources, QStringLiteral("Brave"), QDir(localBase).filePath(QStringLiteral("BraveSoftware/Brave-Browser/User Data")));
    addChromiumHistorySources(&sources, QStringLiteral("Brave Nightly"), QDir(localBase).filePath(QStringLiteral("BraveSoftware/Brave-Browser-Nightly/User Data")));
    addChromiumHistorySources(&sources, QStringLiteral("Edge"), QDir(localBase).filePath(QStringLiteral("Microsoft/Edge/User Data")));
    addChromiumHistorySources(&sources, QStringLiteral("Edge Beta"), QDir(localBase).filePath(QStringLiteral("Microsoft/Edge Beta/User Data")));
    addChromiumHistorySources(&sources, QStringLiteral("Edge Dev"), QDir(localBase).filePath(QStringLiteral("Microsoft/Edge Dev/User Data")));
    addChromiumHistorySources(&sources, QStringLiteral("Vivaldi"), QDir(localBase).filePath(QStringLiteral("Vivaldi/User Data")));
    addChromiumHistorySources(&sources, QStringLiteral("Opera"), QDir(roamingBase).filePath(QStringLiteral("Opera Software/Opera Stable")));
#elif defined(Q_OS_MACOS)
    const QDir appSupport(QDir(home).filePath(QStringLiteral("Library/Application Support")));
    addChromiumHistorySources(&sources, QStringLiteral("Chrome"), appSupport.filePath(QStringLiteral("Google/Chrome")));
    addChromiumHistorySources(&sources, QStringLiteral("Chrome Beta"), appSupport.filePath(QStringLiteral("Google/Chrome Beta")));
    addChromiumHistorySources(&sources, QStringLiteral("Chrome Dev"), appSupport.filePath(QStringLiteral("Google/Chrome Dev")));
    addChromiumHistorySources(&sources, QStringLiteral("Chromium"), appSupport.filePath(QStringLiteral("Chromium")));
    addChromiumHistorySources(&sources, QStringLiteral("Brave"), appSupport.filePath(QStringLiteral("BraveSoftware/Brave-Browser")));
    addChromiumHistorySources(&sources, QStringLiteral("Brave Nightly"), appSupport.filePath(QStringLiteral("BraveSoftware/Brave-Browser-Nightly")));
    addChromiumHistorySources(&sources, QStringLiteral("Edge"), appSupport.filePath(QStringLiteral("Microsoft Edge")));
    addChromiumHistorySources(&sources, QStringLiteral("Edge Beta"), appSupport.filePath(QStringLiteral("Microsoft Edge Beta")));
    addChromiumHistorySources(&sources, QStringLiteral("Edge Dev"), appSupport.filePath(QStringLiteral("Microsoft Edge Dev")));
    addChromiumHistorySources(&sources, QStringLiteral("Vivaldi"), appSupport.filePath(QStringLiteral("Vivaldi")));
    addChromiumHistorySources(&sources, QStringLiteral("Opera"), appSupport.filePath(QStringLiteral("com.operasoftware.Opera")));
#else
    const QDir config(QDir(home).filePath(QStringLiteral(".config")));
    addChromiumHistorySources(&sources, QStringLiteral("Chrome"), config.filePath(QStringLiteral("google-chrome")));
    addChromiumHistorySources(&sources, QStringLiteral("Chrome Beta"), config.filePath(QStringLiteral("google-chrome-beta")));
    addChromiumHistorySources(&sources, QStringLiteral("Chrome Unstable"), config.filePath(QStringLiteral("google-chrome-unstable")));
    addChromiumHistorySources(&sources, QStringLiteral("Chromium"), config.filePath(QStringLiteral("chromium")));
    addChromiumHistorySources(&sources, QStringLiteral("Brave"), config.filePath(QStringLiteral("BraveSoftware/Brave-Browser")));
    addChromiumHistorySources(&sources, QStringLiteral("Brave Nightly"), config.filePath(QStringLiteral("BraveSoftware/Brave-Browser-Nightly")));
    addChromiumHistorySources(&sources, QStringLiteral("Brave Origin Nightly"), config.filePath(QStringLiteral("BraveSoftware/Brave-Origin-Nightly")));
    addChromiumHistorySources(&sources, QStringLiteral("Edge"), config.filePath(QStringLiteral("microsoft-edge")));
    addChromiumHistorySources(&sources, QStringLiteral("Edge Beta"), config.filePath(QStringLiteral("microsoft-edge-beta")));
    addChromiumHistorySources(&sources, QStringLiteral("Edge Dev"), config.filePath(QStringLiteral("microsoft-edge-dev")));
    addChromiumHistorySources(&sources, QStringLiteral("Vivaldi"), config.filePath(QStringLiteral("vivaldi")));
    addChromiumHistorySources(&sources, QStringLiteral("Opera"), config.filePath(QStringLiteral("opera")));
    addChromiumHistorySources(&sources, QStringLiteral("Chromium Snap"), QDir(home).filePath(QStringLiteral("snap/chromium/common/chromium")));
#endif

    std::sort(sources.begin(), sources.end(), [](const BrowserHistorySource& left, const BrowserHistorySource& right) {
        const int browserCompare = QString::localeAwareCompare(left.browserName, right.browserName);
        if (browserCompare != 0) {
            return browserCompare < 0;
        }
        return QString::localeAwareCompare(left.profileName, right.profileName) < 0;
    });
    return sources;
}

QString normalizedBrowserDomain(const QString& urlText)
{
    const QUrl url(urlText);
    QString host = url.host(QUrl::FullyDecoded).trimmed().toLower();
    while (host.endsWith(QLatin1Char('.'))) {
        host.chop(1);
    }
    if (host.startsWith(QStringLiteral("www."))) {
        host = host.mid(4);
    }

    QHostAddress address;
    if (host.isEmpty() || !host.contains(QLatin1Char('.')) || address.setAddress(host)) {
        return {};
    }
    return host;
}

QStringList domainsFromChromiumHistory(const QString& historyPath, int limit, int lookbackDays, QString* error)
{
    QTemporaryFile copy(QDir::tempPath() + QStringLiteral("/dnsbench-browser-history-XXXXXX.sqlite"));
    copy.setAutoRemove(true);
    if (!copy.open()) {
        if (error) {
            *error = copy.errorString();
        }
        return {};
    }
    const QString copyPath = copy.fileName();
    copy.close();
    QFile::remove(copyPath);
    if (!QFile::copy(historyPath, copyPath)) {
        if (error) {
            *error = QStringLiteral("Could not copy browser history database. Close the browser and try again if the profile is locked.");
        }
        return {};
    }

    const QString connectionName = QStringLiteral("browser-history-%1").arg(reinterpret_cast<quintptr>(&copy));
    QStringList result;
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), connectionName);
        db.setDatabaseName(copyPath);
        if (!db.open()) {
            if (error) {
                *error = db.lastError().text();
            }
            db = {};
            QSqlDatabase::removeDatabase(connectionName);
            return {};
        }

        const qint64 chromeEpochDeltaSeconds = 11644473600LL;
        const qint64 cutoff = (QDateTime::currentDateTimeUtc().addDays(-lookbackDays).toSecsSinceEpoch() + chromeEpochDeltaSeconds) * 1000000LL;

        QSqlQuery query(db);
        query.prepare(QStringLiteral(
            "SELECT url, visit_count, typed_count, last_visit_time "
            "FROM urls "
            "WHERE last_visit_time >= ? "
            "ORDER BY visit_count DESC, typed_count DESC, last_visit_time DESC "
            "LIMIT 5000"));
        query.addBindValue(cutoff);
        if (!query.exec()) {
            if (error) {
                *error = query.lastError().text();
            }
            db.close();
            db = {};
            QSqlDatabase::removeDatabase(connectionName);
            return {};
        }

        QHash<QString, BrowserDomainStats> domains;
        while (query.next()) {
            const QString domain = normalizedBrowserDomain(query.value(0).toString());
            if (domain.isEmpty()) {
                continue;
            }
            BrowserDomainStats& stats = domains[domain];
            stats.domain = domain;
            stats.visits += std::max(1, query.value(1).toInt());
            stats.typed += query.value(2).toInt();
            stats.lastVisitTime = std::max(stats.lastVisitTime, query.value(3).toLongLong());
        }

        QList<BrowserDomainStats> ranked = domains.values();
        std::sort(ranked.begin(), ranked.end(), [](const BrowserDomainStats& left, const BrowserDomainStats& right) {
            const int leftScore = left.visits + left.typed * 3;
            const int rightScore = right.visits + right.typed * 3;
            if (leftScore != rightScore) {
                return leftScore > rightScore;
            }
            if (left.lastVisitTime != right.lastVisitTime) {
                return left.lastVisitTime > right.lastVisitTime;
            }
            return left.domain < right.domain;
        });

        for (const BrowserDomainStats& domain : ranked) {
            result.push_back(domain.domain);
            if (result.size() >= limit) {
                break;
            }
        }

        db.close();
    }
    QSqlDatabase::removeDatabase(connectionName);
    return result;
}

enum class BenchmarkProfile {
    Conservative = 0,
    HomeWifi = 1,
    WiredLan = 2,
    FastNetwork = 3,
    Custom = 4
};

struct BenchmarkProfileSettings {
    int delayMs = 100;
};

BenchmarkProfileSettings settingsForProfile(BenchmarkProfile profile)
{
    switch (profile) {
    case BenchmarkProfile::Conservative:
        return {200};
    case BenchmarkProfile::HomeWifi:
        return {150};
    case BenchmarkProfile::WiredLan:
        return {100};
    case BenchmarkProfile::FastNetwork:
        return {50};
    case BenchmarkProfile::Custom:
        break;
    }
    return {100};
}

BenchmarkProfile profileForSettings(int delayMs)
{
    for (BenchmarkProfile profile : {
             BenchmarkProfile::Conservative,
             BenchmarkProfile::HomeWifi,
             BenchmarkProfile::WiredLan,
             BenchmarkProfile::FastNetwork}) {
        const BenchmarkProfileSettings candidate = settingsForProfile(profile);
        if (candidate.delayMs == delayMs) {
            return profile;
        }
    }
    return BenchmarkProfile::Custom;
}

class PinnedSortProxyModel : public QSortFilterProxyModel {
public:
    using QSortFilterProxyModel::QSortFilterProxyModel;

    void setResultFilter(ResultFilter filter)
    {
        if (m_resultFilter == filter) {
            return;
        }
#if QT_VERSION >= QT_VERSION_CHECK(6, 10, 0)
        beginFilterChange();
        m_resultFilter = filter;
        endFilterChange(QSortFilterProxyModel::Direction::Rows);
#else
        m_resultFilter = filter;
        invalidateFilter();
#endif
    }

    void setCombinedRanking(bool combinedRanking)
    {
        if (m_combinedRanking == combinedRanking) {
            return;
        }
        m_combinedRanking = combinedRanking;
        invalidate(); // Affects both the order and the filter.
    }

    void setHiddenProtocols(const QSet<int>& protocols)
    {
        if (m_hiddenProtocols == protocols) {
            return;
        }
#if QT_VERSION >= QT_VERSION_CHECK(6, 10, 0)
        beginFilterChange();
        m_hiddenProtocols = protocols;
        endFilterChange(QSortFilterProxyModel::Direction::Rows);
#else
        m_hiddenProtocols = protocols;
        invalidateFilter();
#endif
    }

protected:
    bool filterAcceptsRow(int sourceRow, const QModelIndex& sourceParent) const override
    {
        if (m_hiddenProtocols.contains(sourceModel()->index(sourceRow, ResolverModel::ProtocolColumn, sourceParent).data(Qt::UserRole).toInt())) {
            return false;
        }
        if (m_resultFilter == ResultFilter::All) {
            return true;
        }

        const QModelIndex statusIndex = sourceModel()->index(sourceRow, ResolverModel::StatusColumn, sourceParent);
        const int rank = resultRank(sourceRow, sourceParent);
        switch (m_resultFilter) {
        case ResultFilter::All:
            return true;
        case ResultFilter::ReliableOnly:
            return rank == 0;
        case ResultFilter::UnreliableOnly:
            return rank == 1 || hasLatencyOutliers(sourceRow, sourceParent);
        case ResultFilter::NoResultOnly:
            return rank >= 3
                || static_cast<ResolverStatus>(statusIndex.data(Qt::UserRole).toInt()) == ResolverStatus::Running;
        }
        return true;
    }

    bool lessThan(const QModelIndex& left, const QModelIndex& right) const override
    {
        const bool leftPinned = left.data(ResolverModel::PinnedRole).toBool();
        const bool rightPinned = right.data(ResolverModel::PinnedRole).toBool();
        if (leftPinned != rightPinned) {
            return sortOrder() == Qt::AscendingOrder ? leftPinned : !leftPinned;
        }

        const int leftRank = sortRank(left.row());
        const int rightRank = sortRank(right.row());
        if (leftRank != rightRank) {
            return sortOrder() == Qt::AscendingOrder ? leftRank < rightRank : leftRank > rightRank;
        }

        switch (static_cast<ResolverModel::Column>(left.column())) {
        case ResolverModel::TestColumn:
            return left.data(Qt::UserRole).toBool() && !right.data(Qt::UserRole).toBool();
        case ResolverModel::DisplayNameColumn:
        case ResolverModel::AddressColumn:
        case ResolverModel::ProtocolColumn:
        case ResolverModel::DnssecColumn:
        case ResolverModel::StatusColumn:
            return QString::localeAwareCompare(
                left.data(Qt::DisplayRole).toString(),
                right.data(Qt::DisplayRole).toString()) < 0;
        case ResolverModel::MedianColumn:
        case ResolverModel::P90Column:
        case ResolverModel::MeanColumn:
        case ResolverModel::StddevColumn:
        case ResolverModel::MinColumn:
        case ResolverModel::MaxColumn:
        case ResolverModel::LossColumn:
            if (m_combinedRanking) {
                // Two numbers per cell: order by their average, as the ranking does.
                return left.data(Qt::UserRole).toDouble() + left.data(ResolverModel::UncachedValueRole).toDouble()
                    < right.data(Qt::UserRole).toDouble() + right.data(ResolverModel::UncachedValueRole).toDouble();
            }
            if (left.data(Qt::UserRole).toDouble() != right.data(Qt::UserRole).toDouble()) {
                return left.data(Qt::UserRole).toDouble() < right.data(Qt::UserRole).toDouble();
            }
            return left.data(ResolverModel::UncachedValueRole).toDouble() < right.data(ResolverModel::UncachedValueRole).toDouble();
        case ResolverModel::TimelineColumn:
            return left.sibling(left.row(), ResolverModel::MedianColumn).data(Qt::UserRole).toDouble()
                < right.sibling(right.row(), ResolverModel::MedianColumn).data(Qt::UserRole).toDouble();
        case ResolverModel::ColumnCount:
            break;
        }
        return false;
    }

private:
    ResultFilter m_resultFilter = ResultFilter::All;
    bool m_combinedRanking = false;
    QSet<int> m_hiddenProtocols;

    int resultRank(int sourceRow, const QModelIndex& sourceParent = {}) const
    {
        const QModelIndex statusIndex = sourceModel()->index(sourceRow, ResolverModel::StatusColumn, sourceParent);
        const QModelIndex lossIndex = sourceModel()->index(sourceRow, ResolverModel::LossColumn, sourceParent);
        const auto status = static_cast<ResolverStatus>(statusIndex.data(Qt::UserRole).toInt());
        const bool hasSamples = statusIndex.data(ResolverModel::HasSamplesRole).toBool();
        double lossPercent = lossIndex.data(Qt::UserRole).toDouble();
        const bool hasUncachedSamples = statusIndex.data(ResolverModel::HasUncachedSamplesRole).toBool();
        if (m_combinedRanking) {
            lossPercent = (lossPercent + lossIndex.data(ResolverModel::UncachedValueRole).toDouble()) / 2.0;
        }

        switch (status) {
        case ResolverStatus::Finished:
        case ResolverStatus::Stopped:
            if (!hasSamples || (m_combinedRanking && !hasUncachedSamples)) {
                return 4;
            }
            return lossPercent <= 1.0 ? 0 : 1;
        case ResolverStatus::Running:
            return 2;
        case ResolverStatus::Sidelined:
        case ResolverStatus::Failed:
            return 3;
        case ResolverStatus::Idle:
        case ResolverStatus::Disabled:
            return 5;
        }
        return 5;
    }

    int sortRank(int sourceRow) const
    {
        return resultRank(sourceRow);
    }

    bool hasLatencyOutliers(int sourceRow, const QModelIndex& sourceParent = {}) const
    {
        const QModelIndex statusIndex = sourceModel()->index(sourceRow, ResolverModel::StatusColumn, sourceParent);
        if (!statusIndex.data(ResolverModel::HasSamplesRole).toBool()) {
            return false;
        }
        const auto status = static_cast<ResolverStatus>(statusIndex.data(Qt::UserRole).toInt());
        if (status != ResolverStatus::Finished) {
            return false;
        }
        const QModelIndex lossIndex = sourceModel()->index(sourceRow, ResolverModel::LossColumn, sourceParent);
        double lossPercent = lossIndex.data(Qt::UserRole).toDouble();
        const double medianMs = sourceModel()->index(sourceRow, ResolverModel::MedianColumn, sourceParent).data(Qt::UserRole).toDouble();
        const double stddevMs = sourceModel()->index(sourceRow, ResolverModel::StddevColumn, sourceParent).data(Qt::UserRole).toDouble();
        bool hasOutlier = stddevMs > std::max(20.0, medianMs * 3.0);
        if (m_combinedRanking && statusIndex.data(ResolverModel::HasUncachedSamplesRole).toBool()) {
            lossPercent = (lossPercent + lossIndex.data(ResolverModel::UncachedValueRole).toDouble()) / 2.0;
            const QModelIndex medianIndex = sourceModel()->index(sourceRow, ResolverModel::MedianColumn, sourceParent);
            const QModelIndex stddevIndex = sourceModel()->index(sourceRow, ResolverModel::StddevColumn, sourceParent);
            const double uncachedMedianMs = medianIndex.data(ResolverModel::UncachedValueRole).toDouble();
            const double uncachedStddevMs = stddevIndex.data(ResolverModel::UncachedValueRole).toDouble();
            hasOutlier = hasOutlier
                || uncachedStddevMs > std::max(20.0, uncachedMedianMs * 3.0);
        }
        return lossPercent <= 1.0 && hasOutlier;
    }
};

class LatencyBarDelegate : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;

    void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override
    {
        const auto status = static_cast<ResolverStatus>(index.sibling(index.row(), ResolverModel::StatusColumn).data(Qt::UserRole).toInt());
        if ((status != ResolverStatus::Finished && status != ResolverStatus::Stopped) || !index.data(ResolverModel::HasSamplesRole).toBool()) {
            QStyledItemDelegate::paint(painter, option, index);
            return;
        }

        QStyleOptionViewItem itemOption(option);
        initStyleOption(&itemOption, index);
        itemOption.text.clear();
        QStyle* style = itemOption.widget ? itemOption.widget->style() : QApplication::style();
        style->drawControl(QStyle::CE_ItemViewItem, &itemOption, painter, itemOption.widget);

        const double median = index.data(Qt::UserRole).toDouble();
        const double loss = index.sibling(index.row(), ResolverModel::LossColumn).data(Qt::UserRole).toDouble();
        const double scaleMs = 100.0;
        const QRect bar = option.rect.adjusted(6, 7, -6, -7);
        const int fillWidth = std::max(2, static_cast<int>(bar.width() * std::min(median, scaleMs) / scaleMs));

        QColor fill(57, 154, 89);
        if (loss > 1.0 || median > 50.0) {
            fill = QColor(196, 69, 54);
        } else if (median > 20.0) {
            fill = QColor(210, 154, 45);
        }

        painter->save();
        painter->setRenderHint(QPainter::Antialiasing, false);
        QColor track = option.palette.color(QPalette::Text);
        track.setAlphaF(0.10F);
        painter->fillRect(bar, track);
        painter->fillRect(QRect(bar.left(), bar.top(), fillWidth, bar.height()), fill);
        const bool selected = option.state.testFlag(QStyle::State_Selected);
        painter->setPen(option.palette.color(selected ? QPalette::HighlightedText : QPalette::Text));
        painter->drawText(option.rect.adjusted(8, 0, -8, 0), Qt::AlignVCenter | Qt::AlignRight,
            index.data(Qt::DisplayRole).toString());
        painter->restore();
    }
};

class TimelineSparklineDelegate : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;

    void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override
    {
        const QVector<ResolverSamplePoint> samples = index.data(Qt::UserRole).value<QVector<ResolverSamplePoint>>();
        if (samples.isEmpty()) {
            QStyledItemDelegate::paint(painter, option, index);
            return;
        }

        QStyleOptionViewItem itemOption(option);
        initStyleOption(&itemOption, index);
        itemOption.text.clear();
        QStyle* style = itemOption.widget ? itemOption.widget->style() : QApplication::style();
        style->drawControl(QStyle::CE_ItemViewItem, &itemOption, painter, itemOption.widget);

        qreal maxRtt = 1.0;
        int successCount = 0;
        for (const ResolverSamplePoint& sample : samples) {
            if (sample.success) {
                ++successCount;
                maxRtt = std::max(maxRtt, static_cast<qreal>(std::max(1.0, sample.rttMs)));
            }
        }

        const double median = index.sibling(index.row(), ResolverModel::MedianColumn).data(Qt::UserRole).toDouble();
        const double p90 = index.sibling(index.row(), ResolverModel::P90Column).data(Qt::UserRole).toDouble();
        const double loss = index.sibling(index.row(), ResolverModel::LossColumn).data(Qt::UserRole).toDouble();
        const QColor quality = qualityColor(median, p90, loss);
        const QColor mutedQuality(quality.red(), quality.green(), quality.blue(), 60);
        const QColor lossColor = loss > 1.0 ? QColor(205, 67, 54) : QColor(183, 93, 52);

        const QRectF plot = option.rect.adjusted(6, 5, -6, -5);
        const qreal logMax = std::log10(std::max<qreal>(10.0, maxRtt));
        const int lastIndex = std::max(1, samples.last().sampleIndex);

        QPainterPath path;
        bool hasPoint = false;

        painter->save();
        painter->setRenderHint(QPainter::Antialiasing, true);
        painter->setPen(QPen(mutedQuality, 1));
        painter->drawLine(plot.left(), plot.center().y(), plot.right(), plot.center().y());

        for (const ResolverSamplePoint& sample : samples) {
            const qreal x = plot.left() + (plot.width() * sample.sampleIndex / lastIndex);
            if (!sample.success) {
                painter->setPen(QPen(lossColor, 2));
                painter->drawLine(QPointF(x, plot.bottom()), QPointF(x, plot.bottom() - std::max<qreal>(3.0, plot.height() * 0.22)));
                continue;
            }

            const qreal logValue = std::log10(std::max<qreal>(1.0, sample.rttMs));
            const qreal normalized = logMax <= 0.0 ? 0.0 : std::clamp(logValue / logMax, 0.0, 1.0);
            const qreal y = plot.bottom() - normalized * plot.height();
            if (!hasPoint) {
                path.moveTo(x, y);
                hasPoint = true;
            } else {
                path.lineTo(x, y);
            }
        }

        if (hasPoint) {
            painter->setPen(QPen(quality, 1.8));
            painter->drawPath(path);
        }

        if (successCount == 0) {
            painter->setPen(QPen(lossColor, 1.4));
            painter->drawLine(plot.bottomLeft(), plot.bottomRight());
        }

        painter->restore();
    }

private:
    static QColor blend(const QColor& from, const QColor& to, double t)
    {
        const double clamped = std::clamp(t, 0.0, 1.0);
        return QColor(
            static_cast<int>(from.red() + (to.red() - from.red()) * clamped),
            static_cast<int>(from.green() + (to.green() - from.green()) * clamped),
            static_cast<int>(from.blue() + (to.blue() - from.blue()) * clamped));
    }

    static QColor qualityColor(double medianMs, double p90Ms, double lossPercent)
    {
        const QColor green(57, 154, 89);
        const QColor amber(210, 154, 45);
        const QColor red(196, 69, 54);

        const double latencyScore = std::max(medianMs / 45.0, p90Ms / 120.0);
        const double lossScore = lossPercent / 5.0;
        const double score = std::max(latencyScore, lossScore);
        if (score <= 1.0) {
            return blend(green, amber, score);
        }
        return blend(amber, red, (score - 1.0) / 1.2);
    }
};

ResolverEntry publicResolver(
    const QString& family,
    const QString& name,
    const QString& address,
    ResolverProtocol protocol,
    int port = -1,
    const QString& notes = {})
{
    ResolverEntry entry;
    entry.displayName = name;
    entry.address = address;
    entry.protocol = protocol;
    entry.port = port > 0 ? port : defaultPortForProtocol(protocol);
    entry.builtInResolver = true;
    entry.providerFamily = family;
    entry.resolverNotes = notes;
    entry.id = ResolverModel::makeId(entry);
    return entry;
}

QString resolverPortDetailsLine(const ResolverEntry& entry)
{
    if (entry.protocol != ResolverProtocol::DoH) {
        return QStringLiteral("Port: %1").arg(entry.port);
    }
    return QStringLiteral("Endpoint: %1").arg(ResolverImport::dohEndpoint(entry.address, entry.port).toString());
}

QList<ResolverEntry> builtInResolvers()
{
    return {
        publicResolver(QStringLiteral("Cloudflare"), QStringLiteral("Cloudflare 1.1.1.1"), QStringLiteral("1.1.1.1"), ResolverProtocol::IPv4, 53, QStringLiteral("General-purpose public resolver.")),
        publicResolver(QStringLiteral("Cloudflare"), QStringLiteral("Cloudflare 1.0.0.1"), QStringLiteral("1.0.0.1"), ResolverProtocol::IPv4, 53, QStringLiteral("General-purpose public resolver.")),
        publicResolver(QStringLiteral("Cloudflare"), QStringLiteral("Cloudflare IPv6"), QStringLiteral("2606:4700:4700::1111"), ResolverProtocol::IPv6, 53, QStringLiteral("General-purpose public resolver.")),
        publicResolver(QStringLiteral("Cloudflare"), QStringLiteral("Cloudflare DoH"), QStringLiteral("https://cloudflare-dns.com/dns-query"), ResolverProtocol::DoH, 443, QStringLiteral("General-purpose encrypted resolver.")),
        publicResolver(QStringLiteral("Cloudflare"), QStringLiteral("Cloudflare DoT"), QStringLiteral("1.1.1.1"), ResolverProtocol::DoT, 853, QStringLiteral("General-purpose encrypted resolver.")),
        publicResolver(QStringLiteral("Google"), QStringLiteral("Google 8.8.8.8"), QStringLiteral("8.8.8.8"), ResolverProtocol::IPv4, 53, QStringLiteral("General-purpose public resolver.")),
        publicResolver(QStringLiteral("Google"), QStringLiteral("Google 8.8.4.4"), QStringLiteral("8.8.4.4"), ResolverProtocol::IPv4, 53, QStringLiteral("General-purpose public resolver.")),
        publicResolver(QStringLiteral("Google"), QStringLiteral("Google IPv6"), QStringLiteral("2001:4860:4860::8888"), ResolverProtocol::IPv6, 53, QStringLiteral("General-purpose public resolver.")),
        publicResolver(QStringLiteral("Google"), QStringLiteral("Google DoH"), QStringLiteral("https://dns.google/dns-query"), ResolverProtocol::DoH, 443, QStringLiteral("General-purpose encrypted resolver.")),
        publicResolver(QStringLiteral("Google"), QStringLiteral("Google DoT"), QStringLiteral("8.8.8.8"), ResolverProtocol::DoT, 853, QStringLiteral("General-purpose encrypted resolver.")),
        publicResolver(QStringLiteral("Quad9"), QStringLiteral("Quad9 9.9.9.9"), QStringLiteral("9.9.9.9"), ResolverProtocol::IPv4, 53, QStringLiteral("Security-filtering resolver.")),
        publicResolver(QStringLiteral("Quad9"), QStringLiteral("Quad9 149.112.112.112"), QStringLiteral("149.112.112.112"), ResolverProtocol::IPv4, 53, QStringLiteral("Security-filtering resolver.")),
        publicResolver(QStringLiteral("Quad9"), QStringLiteral("Quad9 IPv6"), QStringLiteral("2620:fe::fe"), ResolverProtocol::IPv6, 53, QStringLiteral("Security-filtering resolver.")),
        publicResolver(QStringLiteral("Quad9"), QStringLiteral("Quad9 DoH"), QStringLiteral("https://dns.quad9.net/dns-query"), ResolverProtocol::DoH, 443, QStringLiteral("Security-filtering encrypted resolver.")),
        publicResolver(QStringLiteral("Quad9"), QStringLiteral("Quad9 DoT"), QStringLiteral("9.9.9.9"), ResolverProtocol::DoT, 853, QStringLiteral("Security-filtering encrypted resolver.")),
        publicResolver(QStringLiteral("OpenDNS"), QStringLiteral("OpenDNS 208.67.222.222"), QStringLiteral("208.67.222.222"), ResolverProtocol::IPv4, 53, QStringLiteral("Cisco public resolver with security filtering.")),
        publicResolver(QStringLiteral("OpenDNS"), QStringLiteral("OpenDNS 208.67.220.220"), QStringLiteral("208.67.220.220"), ResolverProtocol::IPv4, 53, QStringLiteral("Cisco public resolver with security filtering.")),
        publicResolver(QStringLiteral("AdGuard"), QStringLiteral("AdGuard 94.140.14.14"), QStringLiteral("94.140.14.14"), ResolverProtocol::IPv4, 53, QStringLiteral("Ad/tracker blocking resolver.")),
        publicResolver(QStringLiteral("AdGuard"), QStringLiteral("AdGuard 94.140.15.15"), QStringLiteral("94.140.15.15"), ResolverProtocol::IPv4, 53, QStringLiteral("Ad/tracker blocking resolver.")),
        publicResolver(QStringLiteral("AdGuard"), QStringLiteral("AdGuard DoH"), QStringLiteral("https://dns.adguard-dns.com/dns-query"), ResolverProtocol::DoH, 443, QStringLiteral("Ad/tracker blocking encrypted resolver.")),
        publicResolver(QStringLiteral("AdGuard"), QStringLiteral("AdGuard DoT"), QStringLiteral("94.140.14.14"), ResolverProtocol::DoT, 853, QStringLiteral("Ad/tracker blocking encrypted resolver.")),
        publicResolver(QStringLiteral("Control D"), QStringLiteral("Control D 76.76.2.0"), QStringLiteral("76.76.2.0"), ResolverProtocol::IPv4, 53, QStringLiteral("Configurable filtering resolver; p0 is unfiltered.")),
        publicResolver(QStringLiteral("Control D"), QStringLiteral("Control D 76.76.10.0"), QStringLiteral("76.76.10.0"), ResolverProtocol::IPv4, 53, QStringLiteral("Configurable filtering resolver; p0 is unfiltered.")),
        publicResolver(QStringLiteral("Control D"), QStringLiteral("Control D DoH"), QStringLiteral("https://freedns.controld.com/p0"), ResolverProtocol::DoH, 443, QStringLiteral("Unfiltered encrypted resolver profile.")),
    };
}

bool isBuiltInResolverId(const QString& id)
{
    static const QSet<QString> ids = [] {
        QSet<QString> result;
        for (const ResolverEntry& entry : builtInResolvers()) {
            result.insert(entry.id);
        }
        return result;
    }();
    return ids.contains(id);
}

QToolButton* addMenuButton(QToolBar* toolbar, const QString& text, QMenu* menu)
{
    auto* button = new ToolbarMenuButton(toolbar);
    button->setText(text);
    button->setPopupMode(QToolButton::InstantPopup);
    button->setToolButtonStyle(Qt::ToolButtonTextOnly);
    button->setMenu(menu);
    toolbar->addWidget(button);
    return button;
}

}

MainWindow::MainWindow(QWidget* parent)
    : QMainWindow(parent)
{
    buildUi();
    connectController();
    loadSettings();
    QTimer::singleShot(0, this, &MainWindow::finishStartup);
}

MainWindow::~MainWindow()
{
    prepareForExit();
}

void MainWindow::prepareForExit()
{
    if (m_preparedForExit) {
        return;
    }
    m_preparedForExit = true;

    if (m_inspector) m_inspector->shutdown();
    if (m_checks) m_checks->shutdown();
    if (m_controller.isRunning()) stopBenchmark();
    saveSettings();
}

void MainWindow::changeEvent(QEvent* event)
{
    QMainWindow::changeEvent(event);
    if (event->type() == QEvent::PaletteChange || event->type() == QEvent::StyleChange) {
        applyToolbarTheme();
    }
}

void MainWindow::applyToolbarTheme()
{
    if (QToolBar* toolbar = findChild<QToolBar*>(QStringLiteral("benchmarkToolbar"))) {
        toolbar->setStyleSheet(QStringLiteral(R"css(
            QToolBar#benchmarkToolbar {
                background: palette(window);
                color: palette(window-text);
                border: 0;
                border-bottom: 1px solid palette(mid);
                spacing: 2px;
                padding: 2px;
            }
            QToolBar#benchmarkToolbar QToolButton {
                background: transparent;
                color: palette(window-text);
                border: 1px solid transparent;
                border-radius: 3px;
                padding: 4px 6px;
            }
            QToolBar#benchmarkToolbar QToolButton[toolbarMenu="true"] {
                padding-right: 18px;
            }
            QToolBar#benchmarkToolbar QToolButton[toolbarMenu="true"]::menu-indicator {
                image: none;
                width: 0;
                height: 0;
            }
            QToolBar#benchmarkToolbar QToolButton:hover {
                background: palette(alternate-base);
                border-color: palette(mid);
            }
            QToolBar#benchmarkToolbar QToolButton:pressed {
                background: palette(highlight);
                color: palette(highlighted-text);
            }
            QToolBar#benchmarkToolbar QLabel,
            QToolBar#benchmarkToolbar QCheckBox {
                color: palette(window-text);
            }
        )css"));
    }
}

void MainWindow::updateRunAction()
{
    if (!m_runButton) {
        return;
    }
    const bool running = m_controller.isRunning();
    const int count = selectedForTest().size();
    m_runButton->setText(running ? QStringLiteral("Stop") : QStringLiteral("Start (%1)").arg(count));
    m_runButton->setToolTip(running
            ? QStringLiteral("Stop and show the results so far (Esc)")
            : QStringLiteral("Benchmark the ticked resolvers (F5)"));
    m_progress->setVisible(running);
    m_estimateLabel->setVisible(!running);
    if (!running) {
        m_etaLabel->setText(QStringLiteral("Ready"));
    }
}

void MainWindow::buildUi()
{
    setWindowTitle(QStringLiteral("DNS Benchmark"));
    resize(1200, 760);

    m_proxy = new PinnedSortProxyModel(this);
    m_proxy->setSourceModel(&m_model);
    m_proxy->setSortRole(Qt::UserRole);
    m_proxy->setDynamicSortFilter(true);

    m_table = new QTableView(this);
    m_table->setObjectName(QStringLiteral("benchmarkResults"));
    m_table->setModel(m_proxy);
    m_table->setSortingEnabled(true);
    m_table->sortByColumn(ResolverModel::MedianColumn, Qt::AscendingOrder);
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_table->horizontalHeader()->setStretchLastSection(false);
    m_table->horizontalHeader()->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_table->horizontalHeader(), &QHeaderView::customContextMenuRequested, this, &MainWindow::showHeaderMenu);
    m_table->setAccessibleName(QStringLiteral("Resolvers and benchmark results"));
    for (int column : {ResolverModel::MeanColumn, ResolverModel::StddevColumn, ResolverModel::MinColumn, ResolverModel::MaxColumn}) {
        m_table->setColumnHidden(column, true);
    }
    m_table->verticalHeader()->setVisible(false);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_table->setAlternatingRowColors(true);
    m_table->setItemDelegateForColumn(ResolverModel::MedianColumn, new LatencyBarDelegate(m_table));
    m_table->setItemDelegateForColumn(ResolverModel::TimelineColumn, new TimelineSparklineDelegate(m_table));
    m_table->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_table, &QTableView::customContextMenuRequested, this, &MainWindow::showResolverContextMenu);
    connect(m_table, &QTableView::clicked, this, &MainWindow::openTimelineForIndex);
    connect(m_table, &QTableView::doubleClicked, this, &MainWindow::showResolverDetailsForIndex);
    for (int key : {Qt::Key_Return, Qt::Key_Enter}) {
        auto* details = new QShortcut(QKeySequence(key), m_table);
        details->setContext(Qt::WidgetShortcut);
        connect(details, &QShortcut::activated, this, [this]() { showResolverDetailsForIndex(m_table->currentIndex()); });
    }
    auto* copyRows = new QShortcut(QKeySequence::Copy, m_table);
    copyRows->setContext(Qt::WidgetShortcut);
    connect(copyRows, &QShortcut::activated, this, &MainWindow::copySelectedRows);
    auto* removeSelectedAction = new QAction(QStringLiteral("Remove Selected Resolvers"), this);
    removeSelectedAction->setShortcut(QKeySequence::Delete);
    removeSelectedAction->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    connect(removeSelectedAction, &QAction::triggered, this, &MainWindow::removeSelectedResolvers);
    m_table->addAction(removeSelectedAction);

    m_resultsTab = new ResultsTab(this);
    m_log = new QPlainTextEdit(this);
    m_log->setReadOnly(true);
    m_log->document()->setMaximumBlockCount(5000);
    m_log->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_log, &QPlainTextEdit::customContextMenuRequested, this, [this](const QPoint& position) {
        std::unique_ptr<QMenu> menu(m_log->createStandardContextMenu());
        menu->addSeparator();
        menu->addAction(QStringLiteral("Clear Log"), this, [this]() {
            m_log->clear();
        });
        menu->exec(m_log->viewport()->mapToGlobal(position));
    });
    QFont monospace(QStringLiteral("monospace"));
    monospace.setStyleHint(QFont::Monospace);
    m_log->setFont(monospace);

    m_testSites = defaultDomains();

    auto* tabs = new QTabWidget(this);
    tabs->addTab(m_resultsTab, QStringLiteral("Results"));
    tabs->addTab(m_log, QStringLiteral("Log"));

    m_modelFlushTimer = new QTimer(this);
    m_modelFlushTimer->setInterval(100);
    connect(m_modelFlushTimer, &QTimer::timeout, this, &MainWindow::flushPendingModelUpdates);

    auto* splitter = new QSplitter(Qt::Vertical, this);
    splitter->addWidget(m_table);
    splitter->addWidget(tabs);
    splitter->setStretchFactor(0, 4);
    splitter->setStretchFactor(1, 1);
    m_workspaces = new QTabWidget(this);
    m_workspaces->setObjectName(QStringLiteral("workspaces"));
    auto* benchmarkPage = new QWidget(m_workspaces);
    auto* benchmarkLayout = new QVBoxLayout(benchmarkPage);
    benchmarkLayout->setContentsMargins(0, 0, 0, 0);
    benchmarkLayout->setSpacing(0);
    m_workspaces->addTab(benchmarkPage, QStringLiteral("Benchmark"));
    m_inspector = new InspectorWidget(m_workspaces);
    m_history = new HistoryWidget(m_workspaces);
    m_checks = new ChecksWidget(m_workspaces);
    m_workspaces->addTab(m_inspector, QStringLiteral("Inspect"));
    m_workspaces->addTab(m_checks, QStringLiteral("Checks"));
    m_workspaces->addTab(m_history, QStringLiteral("History"));
    setCentralWidget(m_workspaces);
    connect(m_inspector, &InspectorWidget::addResolverRequested, this, [this]() {
        addResolver();
    });
    connect(m_inspector, &InspectorWidget::sessionSaved, m_history, &HistoryWidget::refresh);
    connect(m_inspector, &InspectorWidget::runningChanged, this, [this](bool running) {
        m_runButton->setEnabled(!running);
        m_checks->setOtherTestRunning(running);
    });
    connect(m_checks, &ChecksWidget::runningChanged, this, [this](bool running) {
        m_runButton->setEnabled(!running);
        m_inspector->setBenchmarkRunning(running);
    });
    connect(m_checks, &ChecksWidget::sessionSaved, m_history, &HistoryWidget::refresh);
    connect(m_history, &HistoryWidget::openRequested, this, &MainWindow::openSession);
    connect(m_workspaces, &QTabWidget::currentChanged, this, [this](int index) {
        if (m_workspaces->widget(index) == m_history) m_history->refresh();
    });

    auto* toolbar = new QToolBar(QStringLiteral("Benchmark"), benchmarkPage);
    benchmarkLayout->addWidget(toolbar);
    toolbar->setObjectName(QStringLiteral("benchmarkToolbar"));
    toolbar->setMovable(false);
    toolbar->setIconSize(QSize(16, 16));
    auto* runButton = new QPushButton(QStringLiteral("Start"), this);
    runButton->setObjectName(QStringLiteral("benchmarkRun"));
    runButton->setMinimumWidth(80);
    connect(runButton, &QPushButton::clicked, this, [this]() {
        if (m_controller.isRunning()) {
            stopBenchmark();
        } else {
            startBenchmark();
        }
    });
    toolbar->addWidget(runButton);
    m_runButton = runButton;
    toolbar->addSeparator();

    // The menus live in the toolbar, so register shortcuts with the window too.
    const auto withShortcut = [this](QAction* action, const QKeySequence& shortcut) {
        action->setShortcut(shortcut);
        addAction(action);
    };
    auto* resolverMenu = new QMenu(toolbar);
    resolverMenu->setToolTipsVisible(true);
    withShortcut(resolverMenu->addAction(QStringLiteral("Add Resolver..."), this, &MainWindow::addResolver), QKeySequence::New);
    QAction* importAction = resolverMenu->addAction(QStringLiteral("Import from File..."), this, &MainWindow::importResolvers);
    importAction->setToolTip(QStringLiteral("Import resolvers from CSV, TSV, Markdown, JSON, or one resolver per line."));
    resolverMenu->addAction(QStringLiteral("Detect System DNS"), this, &MainWindow::detectSystemDns);
    resolverMenu->addAction(QStringLiteral("Restore Built-in Resolvers"), this, &MainWindow::restoreBuiltInResolvers);
    resolverMenu->addSeparator();
    resolverMenu->addAction(QStringLiteral("Tick All"), this, [this]() { m_model.setAllEnabled(true); });
    resolverMenu->addAction(QStringLiteral("Untick All"), this, [this]() { m_model.setAllEnabled(false); });
    addMenuButton(toolbar, QStringLiteral("Resolvers"), resolverMenu);

    auto* resultsMenu = new QMenu(toolbar);
    withShortcut(resultsMenu->addAction(QStringLiteral("Export to File..."), this, &MainWindow::exportResults), QKeySequence(Qt::CTRL | Qt::Key_E));
    resultsMenu->addAction(QStringLiteral("Copy as Table..."), this, &MainWindow::cloneResults);
    addMenuButton(toolbar, QStringLiteral("Results"), resultsMenu);

    auto* sitesMenu = new QMenu(toolbar);
    sitesMenu->addAction(QStringLiteral("Manage Test Sites..."), this, &MainWindow::showTestSitesDialog);
    sitesMenu->addSeparator();
    sitesMenu->addAction(QStringLiteral("Import from Browser..."), this, &MainWindow::importSitesFromBrowser);
    sitesMenu->addAction(QStringLiteral("Reset Test Sites"), this, &MainWindow::resetTestSites);
    addMenuButton(toolbar, QStringLiteral("Sites"), sitesMenu);
    toolbar->addWidget(new QLabel(QStringLiteral("Show"), this));
    m_resultFilterCombo = new QComboBox(this);
    m_resultFilterCombo->addItem(QStringLiteral("All results"), static_cast<int>(ResultFilter::All));
    m_resultFilterCombo->addItem(QStringLiteral("Reliable only"), static_cast<int>(ResultFilter::ReliableOnly));
    m_resultFilterCombo->addItem(QStringLiteral("Failures / outliers"), static_cast<int>(ResultFilter::UnreliableOnly));
    m_resultFilterCombo->addItem(QStringLiteral("No result"), static_cast<int>(ResultFilter::NoResultOnly));
    m_resultFilterCombo->setToolTip(QStringLiteral("Filter visible resolver rows by measured result quality."));
    m_resultFilterCombo->setMaximumWidth(140);
    connect(m_resultFilterCombo, &QComboBox::currentIndexChanged, this, [this]() {
        if (auto* proxy = dynamic_cast<PinnedSortProxyModel*>(m_proxy)) {
            proxy->setResultFilter(static_cast<ResultFilter>(m_resultFilterCombo->currentData().toInt()));
        }
    });
    m_resultFilterCombo->setAccessibleName(QStringLiteral("Show results"));
    toolbar->addWidget(m_resultFilterCombo);
    toolbar->addSeparator();
    m_estimateLabel = new QLabel(this);
    m_estimateLabel->setObjectName(QStringLiteral("benchmarkEstimate"));
    m_estimateLabel->setContentsMargins(6, 0, 6, 0);
    m_estimateLabel->setToolTip(QStringLiteral("Estimated from the ticked resolvers and the settings below. Resolvers that do not answer take longer."));
    toolbar->addWidget(m_estimateLabel);
    toolbar = new QToolBar(QStringLiteral("Test settings"), benchmarkPage);
    toolbar->setMovable(false);
    toolbar->setObjectName(QStringLiteral("benchmarkSettingsToolbar"));
    benchmarkLayout->addWidget(toolbar);
    m_sessionBanner = new QFrame(benchmarkPage);
    m_sessionBanner->setObjectName(QStringLiteral("sessionBanner"));
    m_sessionBanner->setFrameShape(QFrame::StyledPanel);
    m_sessionBanner->setAutoFillBackground(true);
    m_sessionBanner->setBackgroundRole(QPalette::AlternateBase);
    auto* bannerLayout = new QHBoxLayout(m_sessionBanner);
    m_sessionLabel = new QLabel(m_sessionBanner);
    m_sessionLabel->setTextFormat(Qt::PlainText);
    auto* backButton = new QPushButton(QStringLiteral("Back to my setup"), m_sessionBanner);
    backButton->setObjectName(QStringLiteral("sessionBack"));
    connect(backButton, &QPushButton::clicked, this, [this]() {
        if (!m_controller.isRunning()) {
            leaveSessionView();
        }
    });
    bannerLayout->addWidget(m_sessionLabel, 1);
    bannerLayout->addWidget(backButton);
    m_sessionBanner->hide();
    benchmarkLayout->addWidget(m_sessionBanner);
    benchmarkLayout->addWidget(splitter, 1);

    m_ipv4Toggle = new QCheckBox(QStringLiteral("UDP / IPv4"), this);
    m_ipv6Toggle = new QCheckBox(QStringLiteral("UDP / IPv6"), this);
    m_dohToggle = new QCheckBox(QStringLiteral("DoH"), this);
    m_dotToggle = new QCheckBox(QStringLiteral("DoT"), this);
    m_uncachedToggle = new QCheckBox(QStringLiteral("Random names"), this);
    m_uncachedToggle->setToolTip(QStringLiteral("Query unique names under the site list. Negative answers may still be synthesized from cache; this does not guarantee uncached resolution."));
    for (QCheckBox* box : {m_ipv4Toggle, m_ipv6Toggle, m_dohToggle, m_dotToggle, m_uncachedToggle}) {
        if (box != m_uncachedToggle) {
            box->setChecked(true);
            box->setToolTip(QStringLiteral("Show and test %1 resolvers").arg(box->text()));
            connect(box, &QCheckBox::toggled, this, &MainWindow::updateProtocolFilter);
        } else {
            connect(box, &QCheckBox::toggled, this, &MainWindow::updateEstimate);
        }
        toolbar->addWidget(box);
    }
    toolbar->addSeparator();
    auto* samplesLabel = new QLabel(QStringLiteral("Samples"), this);
    toolbar->addWidget(samplesLabel);
    m_sampleSpin = new QSpinBox(this);
    m_sampleSpin->setObjectName(QStringLiteral("benchmarkSamples"));
    m_sampleSpin->setRange(1, 25000);
    m_sampleSpin->setValue(defaultSampleCount);
    m_sampleSpin->setToolTip(QStringLiteral("Timed queries per resolver. 50 is enough to tell clearly different resolvers apart; use more for close calls."));
    m_sampleSpin->setMaximumWidth(88);
    samplesLabel->setBuddy(m_sampleSpin);
    m_sampleSpin->setAccessibleName(QStringLiteral("Samples"));
    toolbar->addWidget(m_sampleSpin);

    toolbar->addSeparator();
    auto* passesLabel = new QLabel(QStringLiteral("Passes"), this);
    toolbar->addWidget(passesLabel);
    m_passSpin = new QSpinBox(this);
    m_passSpin->setRange(1, 5);
    m_passSpin->setValue(1);
    m_passSpin->setToolTip(QStringLiteral("Repeat the same benchmark to check whether rankings are stable."));
    m_passSpin->setMaximumWidth(58);
    passesLabel->setBuddy(m_passSpin);
    m_passSpin->setAccessibleName(QStringLiteral("Passes"));
    toolbar->addWidget(m_passSpin);

    toolbar->addSeparator();
    auto* pacingLabel = new QLabel(QStringLiteral("Pacing"), this);
    toolbar->addWidget(pacingLabel);
    m_benchmarkProfileCombo = new QComboBox(this);
    m_benchmarkProfileCombo->addItem(QStringLiteral("Conservative"), static_cast<int>(BenchmarkProfile::Conservative));
    m_benchmarkProfileCombo->addItem(QStringLiteral("Home / Wi-Fi"), static_cast<int>(BenchmarkProfile::HomeWifi));
    m_benchmarkProfileCombo->addItem(QStringLiteral("Wired / LAN"), static_cast<int>(BenchmarkProfile::WiredLan));
    m_benchmarkProfileCombo->addItem(QStringLiteral("Fast"), static_cast<int>(BenchmarkProfile::FastNetwork));
    m_benchmarkProfileCombo->addItem(QStringLiteral("Custom"), static_cast<int>(BenchmarkProfile::Custom));
    m_benchmarkProfileCombo->setToolTip(QStringLiteral("Chooses the default delay between queries for the network environment."));
    m_benchmarkProfileCombo->setMaximumWidth(130);
    pacingLabel->setBuddy(m_benchmarkProfileCombo);
    m_benchmarkProfileCombo->setAccessibleName(QStringLiteral("Pacing"));
    toolbar->addWidget(m_benchmarkProfileCombo);

    toolbar->addSeparator();
    auto* delayLabel = new QLabel(QStringLiteral("Delay"), this);
    toolbar->addWidget(delayLabel);
    m_delaySpin = new QSpinBox(this);
    m_delaySpin->setObjectName(QStringLiteral("benchmarkDelay"));
    m_delaySpin->setRange(0, 5000);
    m_delaySpin->setValue(settingsForProfile(BenchmarkProfile::WiredLan).delayMs);
    m_delaySpin->setSuffix(QStringLiteral(" ms"));
    m_delaySpin->setToolTip(QStringLiteral("Global delay between round-robin queries."));
    m_delaySpin->setMaximumWidth(92);
    delayLabel->setBuddy(m_delaySpin);
    m_delaySpin->setAccessibleName(QStringLiteral("Delay"));
    toolbar->addWidget(m_delaySpin);

    const int wiredProfileIndex = m_benchmarkProfileCombo->findData(static_cast<int>(BenchmarkProfile::WiredLan));
    m_benchmarkProfileCombo->setCurrentIndex(wiredProfileIndex >= 0 ? wiredProfileIndex : 0);
    connect(m_benchmarkProfileCombo, &QComboBox::currentIndexChanged, this, [this]() {
        applyBenchmarkProfile(m_benchmarkProfileCombo->currentData().toInt());
    });
    connect(m_delaySpin, &QSpinBox::valueChanged, this, [this]() {
        markBenchmarkProfileCustom();
        updateEstimate();
    });
    connect(m_sampleSpin, &QSpinBox::valueChanged, this, &MainWindow::updateEstimate);
    connect(m_passSpin, &QSpinBox::valueChanged, this, &MainWindow::updateEstimate);

    m_progress = new QProgressBar(this);
    m_progress->setRange(0, 100);
    m_progress->setValue(0);
    m_etaLabel = new QLabel(QStringLiteral("Ready"), this);
    m_verboseLogToggle = new QCheckBox(QStringLiteral("Verbose Log"), this);
    m_verboseLogToggle->setToolTip(QStringLiteral("Log every query and response. Leave off for smoother large benchmarks."));
    statusBar()->addPermanentWidget(m_verboseLogToggle);
    auto* statusSeparator = new QFrame(this);
    statusSeparator->setFrameShape(QFrame::VLine);
    statusSeparator->setFrameShadow(QFrame::Plain);
    statusSeparator->setFixedHeight(fontMetrics().height() + 6);
    statusBar()->addPermanentWidget(statusSeparator);
    statusBar()->addPermanentWidget(m_etaLabel);
    statusBar()->addPermanentWidget(m_progress, 1);

    // Keep Inspect and Checks in step with every change to the resolver list.
    m_catalogTimer = new QTimer(this);
    m_catalogTimer->setSingleShot(true);
    m_catalogTimer->setInterval(0);
    connect(m_catalogTimer, &QTimer::timeout, this, &MainWindow::syncCatalog);
    for (auto signal : {&QAbstractItemModel::rowsInserted, &QAbstractItemModel::rowsRemoved}) {
        connect(&m_model, signal, m_catalogTimer, qOverload<>(&QTimer::start));
    }
    connect(&m_model, &QAbstractItemModel::modelReset, m_catalogTimer, qOverload<>(&QTimer::start));
    connect(&m_model, &QAbstractItemModel::dataChanged, this, [this]() {
        if (!m_controller.isRunning()) {
            updateEstimate();
        }
    });

    menuBar()->hide();
    addShortcuts();
    applyToolbarTheme();
    updateRunAction();
}

void MainWindow::addShortcuts()
{
    const auto add = [this](const QKeySequence& key, auto action) {
        connect(new QShortcut(key, this), &QShortcut::activated, this, action);
    };
    add(QKeySequence(Qt::Key_F5), [this]() {
        if (m_controller.isRunning() || m_inspector->isRunning() || m_checks->isRunning()) {
            return;
        }
        if (m_workspaces->currentWidget() == m_inspector) {
            m_inspector->start();
        } else if (m_workspaces->currentWidget() == m_checks) {
            m_checks->start();
        } else if (m_workspaces->currentWidget() != m_history) {
            startBenchmark();
        }
    });
    add(QKeySequence(Qt::Key_Escape), [this]() {
        if (m_controller.isRunning()) {
            stopBenchmark();
        }
        m_inspector->stop();
        m_checks->stop();
    });
    for (int i = 0; i < m_workspaces->count(); ++i) {
        const QKeySequence key(Qt::CTRL | static_cast<Qt::Key>(Qt::Key_1 + i));
        add(key, [this, i]() { m_workspaces->setCurrentIndex(i); });
        m_workspaces->setTabToolTip(i, key.toString(QKeySequence::NativeText));
    }
}

void MainWindow::syncCatalog()
{
    const QList<ResolverEntry> entries = ownEntries();
    m_inspector->setResolvers(entries);
    m_checks->setResolvers(entries);
    updateEstimate();
}

QList<ResolverEntry> MainWindow::selectedForTest() const
{
    const auto shown = [this](ResolverProtocol protocol) {
        switch (protocol) {
        case ResolverProtocol::IPv4:
            return m_ipv4Toggle->isChecked();
        case ResolverProtocol::IPv6:
            return m_ipv6Toggle->isChecked();
        case ResolverProtocol::DoH:
            return m_dohToggle->isChecked();
        case ResolverProtocol::DoT:
            return m_dotToggle->isChecked();
        }
        return true;
    };
    QList<ResolverEntry> result;
    for (const ResolverEntry& entry : ownEntries()) {
        if (entry.enabled && shown(entry.protocol)) {
            result.push_back(entry);
        }
    }
    return result;
}

void MainWindow::updateEstimate()
{
    if (m_controller.isRunning()) {
        return;
    }
    const QList<ResolverEntry> selected = selectedForTest();
    const qint64 queries = static_cast<qint64>(m_passSpin->value())
        * BenchmarkController::plannedQueryCount(selected, m_sampleSpin->value(), loadDomains().size(), true, m_uncachedToggle->isChecked());
    m_estimateLabel->setText(selected.isEmpty()
            ? QStringLiteral("Tick at least one resolver to test")
            : QStringLiteral("About %1 for %2 queries").arg(
                  formatDuration(queries * (m_delaySpin->value() + typicalResponseMs)), locale().toString(queries)));
    updateRunAction();
}

void MainWindow::updateProtocolFilter()
{
    QSet<int> hidden;
    if (!m_viewingSession) {
        const std::initializer_list<std::pair<QCheckBox*, ResolverProtocol>> toggles = {
            {m_ipv4Toggle, ResolverProtocol::IPv4},
            {m_ipv6Toggle, ResolverProtocol::IPv6},
            {m_dohToggle, ResolverProtocol::DoH},
            {m_dotToggle, ResolverProtocol::DoT},
        };
        for (const auto& [toggle, protocol] : toggles) {
            if (!toggle->isChecked()) {
                hidden.insert(static_cast<int>(protocol));
            }
        }
    }
    static_cast<PinnedSortProxyModel*>(m_proxy)->setHiddenProtocols(hidden);
    updateEstimate();
}

void MainWindow::showHeaderMenu(const QPoint& position)
{
    QMenu menu(this);
    for (int column = ResolverModel::AddressColumn; column < ResolverModel::ColumnCount; ++column) {
        QAction* action = menu.addAction(m_model.headerData(column, Qt::Horizontal).toString());
        action->setCheckable(true);
        action->setChecked(!m_table->isColumnHidden(column));
        connect(action, &QAction::toggled, this, [this, column](bool shown) { m_table->setColumnHidden(column, !shown); });
    }
    menu.exec(m_table->horizontalHeader()->mapToGlobal(position));
}

void MainWindow::copySelectedRows()
{
    QList<int> rows;
    for (const QModelIndex& index : m_table->selectionModel()->selectedRows()) {
        rows << index.row();
    }
    std::sort(rows.begin(), rows.end());
    QStringList lines;
    for (int row : std::as_const(rows)) {
        QStringList cells;
        for (int column = ResolverModel::DisplayNameColumn; column < ResolverModel::ColumnCount; ++column) {
            if (!m_table->isColumnHidden(column) && column != ResolverModel::TimelineColumn) {
                cells << m_proxy->index(row, column).data(Qt::DisplayRole).toString();
            }
        }
        lines << cells.join(QLatin1Char('\t'));
    }
    if (!lines.isEmpty()) {
        QApplication::clipboard()->setText(lines.join(QLatin1Char('\n')));
    }
}

ResolverEntry MainWindow::entryForIndex(const QModelIndex& proxyIndex) const
{
    const QList<ResolverEntry> entries = m_model.entries();
    const int row = m_proxy->mapToSource(proxyIndex).row();
    return row >= 0 && row < entries.size() ? entries.at(row) : ResolverEntry();
}

QJsonObject MainWindow::currentConfig() const
{
    return {{"samples", m_sampleSpin->value()}, {"passes", m_passSpin->value()}, {"delayMs", m_delaySpin->value()},
        {"domains", QJsonArray::fromStringList(loadDomains())}, {"randomNames", m_uncachedToggle->isChecked()}};
}

void MainWindow::enterSessionView(const QList<ResolverEntry>& entries, const QString& message)
{
    if (!m_viewingSession) {
        m_ownEntries = m_model.entries();
        m_ownRun = m_run;
        m_viewingSession = true;
    }
    m_model.clear();
    m_model.addResolvers(entries);
    m_sessionLabel->setText(message);
    m_sessionBanner->show();
    updateProtocolFilter();
}

void MainWindow::leaveSessionView()
{
    if (!m_viewingSession) {
        return;
    }
    m_viewingSession = false;
    m_model.clear();
    m_model.addResolvers(m_ownEntries);
    m_ownEntries.clear();
    m_run = m_ownRun;
    m_sessionBanner->hide();
    updateProtocolFilter();
    if (m_run.ids.isEmpty()) {
        m_resultsTab->setMessage(QStringLiteral("No benchmark has been run yet."));
    } else {
        updateConclusions();
    }
}

void MainWindow::connectController()
{
    connect(&m_controller, &BenchmarkController::progressUpdated, this, &MainWindow::updateProgress);
    connect(&m_controller, &BenchmarkController::resolverFinished, this, &MainWindow::queueResolverFinished);
    connect(&m_controller, &BenchmarkController::resolverStatusChanged, this, &MainWindow::queueResolverStatus);
    connect(&m_controller, &BenchmarkController::logLine, this, &MainWindow::appendLogLine);
    connect(&m_controller, &BenchmarkController::benchmarkFinished, this, [this]() {
        while (!m_pendingStatusUpdates.isEmpty() || !m_pendingResolverUpdates.isEmpty()) {
            flushPendingModelUpdates();
        }
        m_modelFlushTimer->stop();
        if (m_currentPass > 0 && m_currentPass < m_requestedPasses && !m_repeatRunEntries.isEmpty()) {
            ++m_currentPass;
            startBenchmarkPass(true);
            return;
        }
        finishBenchmarkRun();
    });
}

void MainWindow::finishStartup()
{
    detectSystemDns();
    addBuiltInResolvers();
    for (const ResolverEntry& entry : m_model.entries()) {
        if (m_unselectedIds.contains(entry.id)) {
            m_model.setResolverEnabled(entry.id, false);
        }
        if (m_pinnedIds.contains(entry.id) || m_unpinnedIds.contains(entry.id)) {
            m_model.setPinned(entry.id, m_pinnedIds.contains(entry.id));
        }
    }
    syncCatalog();
    m_table->resizeColumnsToContents();
    // Leave room for results, and keep long DoH URLs from pushing them away.
    const std::initializer_list<std::pair<int, int>> minimumWidths = {
        {ResolverModel::MedianColumn, 140}, {ResolverModel::P90Column, 85}, {ResolverModel::StatusColumn, 115},
        {ResolverModel::TimelineColumn, 150}};
    for (const auto& [column, width] : minimumWidths) {
        m_table->setColumnWidth(column, std::max(width, m_table->columnWidth(column)));
    }
    m_table->setColumnWidth(ResolverModel::AddressColumn, std::min(220, m_table->columnWidth(ResolverModel::AddressColumn)));
}

void MainWindow::finishBenchmarkRun()
{
    applyRepeatedPassAggregates();
    saveBenchmarkSession();
    m_inspector->setBenchmarkRunning(false);
    m_checks->setOtherTestRunning(false);
    findChild<QToolBar*>(QStringLiteral("benchmarkSettingsToolbar"))->setEnabled(true);
    m_currentPass = 0;
    m_repeatRunEntries.clear();
    m_requestedPasses = 1;

    m_proxy->setDynamicSortFilter(true);
    m_proxy->sort(m_table->horizontalHeader()->sortIndicatorSection(), m_table->horizontalHeader()->sortIndicatorOrder());
    updateConclusions();
    updateRunAction();
}

void MainWindow::applyRepeatedPassAggregates()
{
    if (m_requestedPasses <= 1) {
        return;
    }
    // After a stop, one completed pass is worth more than a fragment of the next.
    const int requiredPasses = m_run.stopped ? 1 : 2;

    for (const ResolverEntry& entry : std::as_const(m_repeatRunEntries)) {
        const QVector<QVector<ResolverSamplePoint>> passSamples = m_repeatPassSamples.value(entry.id);
        const QVector<Statistics> passStats = m_repeatPassStats.value(entry.id);
        if (passSamples.size() < requiredPasses || passStats.size() < requiredPasses) {
            continue;
        }

        const Statistics aggregateStats = aggregateStatsForPasses(passSamples, passStats);
        const QVector<ResolverSamplePoint> combinedSamples = combinePassSamples(passSamples, passStats);
        const QVector<Statistics> uncachedPassStats = m_repeatUncachedPassStats.value(entry.id);
        const QVector<QVector<ResolverSamplePoint>> uncachedPassSamples = m_repeatUncachedPassSamples.value(entry.id);
        m_model.updateStats(
            entry.id,
            aggregateStats,
            aggregateStatusForPasses(m_repeatPassStatuses.value(entry.id)),
            m_repeatDnssecSeen.value(entry.id, false),
            combinedSamples,
            passSamples,
            aggregateStatsForPasses(uncachedPassSamples, uncachedPassStats),
            combinePassSamples(uncachedPassSamples, uncachedPassStats),
            uncachedPassSamples);
    }
}

void MainWindow::startBenchmarkPass(bool resetRuntimeState)
{
    if (resetRuntimeState) {
        for (const ResolverEntry& entry : std::as_const(m_repeatRunEntries)) {
            m_model.resetRuntimeState(entry.id);
        }
    }

    m_pendingResolverUpdates.clear();
    m_pendingStatusUpdates.clear();
    const QString passText = m_requestedPasses > 1
        ? QStringLiteral(" pass %1/%2").arg(m_currentPass).arg(m_requestedPasses)
        : QString();
    appendLogLine(QStringLiteral("Starting benchmark%1.").arg(passText));
    m_controller.setVerboseLogging(m_verboseLogToggle->isChecked());
    const QJsonObject config = m_benchmarkSession["config"].toObject();
    QStringList domains;
    for (const auto& v : config["domains"].toArray()) domains << v.toString();
    m_controller.start(m_repeatRunEntries, config["samples"].toInt(), config["delayMs"].toInt(), domains, true, config["randomNames"].toBool());
    updateRunAction();
}

void MainWindow::beginBenchmarkRun(const QList<ResolverEntry>& runEntries, const QJsonObject& config, bool resetAllRuntimeState)
{
    if (m_inspector->isRunning() || m_checks->isRunning()) {
        statusBar()->showMessage(QStringLiteral("Stop the active test before starting a benchmark."), 5000);
        return;
    }
    const int passes = config["passes"].toInt(1);
    m_benchmarkSession = SessionStore::create(QStringLiteral("benchmark"), QStringLiteral("Benchmark · %1 resolvers").arg(runEntries.size()), config);
    m_inspector->setBenchmarkRunning(true);
    m_checks->setOtherTestRunning(true);
    findChild<QToolBar*>(QStringLiteral("benchmarkSettingsToolbar"))->setEnabled(false);
    m_modelFlushTimer->stop();
    m_pendingResolverUpdates.clear();
    m_pendingStatusUpdates.clear();
    m_repeatPassStats.clear();
    m_repeatPassSamples.clear();
    m_repeatUncachedPassStats.clear();
    m_repeatUncachedPassSamples.clear();
    m_repeatPassStatuses.clear();
    m_repeatDnssecSeen.clear();
    m_repeatRunEntries = runEntries;
    m_requestedPasses = passes;
    m_currentPass = 1;
    m_run = {{}, false, config["samples"].toInt(), passes};
    for (const ResolverEntry& entry : runEntries) {
        m_run.ids.insert(entry.id);
    }

    if (auto* proxy = dynamic_cast<PinnedSortProxyModel*>(m_proxy)) {
        proxy->setCombinedRanking(config["randomNames"].toBool());
    }

    m_proxy->setDynamicSortFilter(false);
    if (resetAllRuntimeState) {
        m_model.resetRuntimeState();
    } else {
        for (const ResolverEntry& entry : std::as_const(runEntries)) {
            m_model.resetRuntimeState(entry.id);
        }
    }
    m_progress->setValue(0);
    m_resultsTab->setMessage(runEntries.size() == 1
            ? QStringLiteral("Benchmarking %1...").arg(runEntries.first().effectiveName())
            : QStringLiteral("Benchmarking %1 resolvers...").arg(runEntries.size()));
    appendLogLine(QStringLiteral("Preparing benchmark of %1 resolver(s), %2 pass(es).").arg(runEntries.size()).arg(passes));
    startBenchmarkPass(false);
}

void MainWindow::detectSystemDns()
{
    if (m_controller.isRunning()) {
        return;
    }
    leaveSessionView();
    const std::unique_ptr<SystemDnsDetector> detector = createSystemDnsDetector();
    if (!detector) {
        appendLogLine(QStringLiteral("System DNS detection is not implemented for this platform yet."));
        return;
    }

    const QList<ResolverEntry> detected = detector->detect();
    for (const ResolverEntry& entry : detected) {
        if (!m_model.find(entry.id)) {
            m_model.addResolver(entry);
        }
    }
    appendLogLine(QStringLiteral("Detected %1 system DNS resolver(s).").arg(detected.size()));
}

void MainWindow::addBuiltInResolvers()
{
    int added = 0;
    for (const ResolverEntry& entry : builtInResolvers()) {
        if (m_hiddenBuiltInResolverIds.contains(entry.id)) {
            continue;
        }
        if (!m_model.find(entry.id)) {
            m_model.addResolver(entry);
            ++added;
        }
    }
    appendLogLine(QStringLiteral("Added %1 built-in public resolver(s).").arg(added));
}

void MainWindow::restoreBuiltInResolvers()
{
    if (m_controller.isRunning()) {
        return;
    }
    leaveSessionView();
    m_hiddenBuiltInResolverIds.clear();
    addBuiltInResolvers();
}

void MainWindow::addResolver()
{
    if (m_controller.isRunning()) {
        QMessageBox::information(this, QStringLiteral("Benchmark Running"), QStringLiteral("Stop the current benchmark before adding resolvers."));
        return;
    }
    AddResolverDialog dialog(this);
    if (dialog.exec() != QDialog::Accepted) {
        return;
    }

    const ResolverEntry entry = dialog.resolver();
    if (m_controller.isRunning()) {
        return;
    }
    leaveSessionView();
    if (m_model.find(entry.id)) {
        QMessageBox::information(this, QStringLiteral("Resolver Exists"), QStringLiteral("That resolver is already in the list."));
        return;
    }
    m_model.addResolver(entry);
    saveSettings();
    const QModelIndex added = m_proxy->mapFromSource(m_model.index(m_model.rowCount() - 1, ResolverModel::DisplayNameColumn));
    if (added.isValid()) {
        m_table->selectRow(added.row());
        m_table->scrollTo(added);
    }
}

void MainWindow::importResolvers()
{
    if (m_controller.isRunning()) {
        QMessageBox::information(this, QStringLiteral("Benchmark Running"), QStringLiteral("Stop the current benchmark before importing resolvers."));
        return;
    }

    const QString path = QFileDialog::getOpenFileName(
        this,
        QStringLiteral("Import Resolvers"),
        QString(),
        QStringLiteral("Resolver Lists (*.csv *.tsv *.txt *.md *.json);;All Files (*)"));
    if (path.isEmpty()) {
        return;
    }

    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        QMessageBox::warning(this, QStringLiteral("Import Failed"), file.errorString());
        return;
    }

    leaveSessionView();
    const ResolverImport::Result import = ResolverImport::parse(file.readAll());
    QSet<QString> seen;
    for (const ResolverEntry& entry : m_model.entries()) {
        seen.insert(entry.id);
    }

    QList<ResolverEntry> toAdd;
    toAdd.reserve(import.entries.size());
    int duplicates = 0;
    for (const ResolverEntry& entry : std::as_const(import.entries)) {
        if (seen.contains(entry.id)) {
            ++duplicates;
            continue;
        }
        seen.insert(entry.id);
        toAdd.push_back(entry);
    }

    if (!toAdd.isEmpty()) {
        m_model.addResolvers(toAdd);
    }

    saveSettings();
    appendLogLine(QStringLiteral("Imported %1 resolver(s) from %2. Skipped %3 invalid row(s), %4 duplicate(s).")
        .arg(toAdd.size())
        .arg(QFileInfo(path).fileName())
        .arg(import.skipped)
        .arg(duplicates));

    QString message = QStringLiteral("Imported %1 resolver(s).\nSkipped %2 invalid row(s), %3 duplicate(s).")
        .arg(toAdd.size())
        .arg(import.skipped)
        .arg(duplicates);
    if (!import.warnings.isEmpty()) {
        message += QStringLiteral("\n\nFirst issues:\n%1").arg(import.warnings.join(QStringLiteral("\n")));
    }
    QMessageBox::information(this, QStringLiteral("Import Complete"), message);
}

void MainWindow::startBenchmark()
{
    if (m_controller.isRunning()) {
        QMessageBox::information(this, QStringLiteral("Benchmark Running"), QStringLiteral("Stop the current benchmark before starting another one."));
        return;
    }

    if (m_inspector->isRunning() || m_checks->isRunning()) {
        statusBar()->showMessage(QStringLiteral("Stop the active test before starting a benchmark."), 5000);
        return;
    }
    leaveSessionView();
    const QList<ResolverEntry> runEntries = selectedForTest();
    if (runEntries.isEmpty()) {
        QMessageBox::information(this, QStringLiteral("No Resolvers"), QStringLiteral("Tick at least one resolver in the Test column, and make sure its protocol is ticked above the list."));
        return;
    }
    beginBenchmarkRun(runEntries, currentConfig(), true);
}

void MainWindow::startBenchmarkForResolvers(const QList<ResolverEntry>& entries)
{
    if (m_controller.isRunning()) {
        QMessageBox::information(this, QStringLiteral("Benchmark Running"), QStringLiteral("Stop the current benchmark before starting another one."));
        return;
    }

    QList<ResolverEntry> runEntries;
    runEntries.reserve(entries.size());
    QSet<QString> seen;
    for (ResolverEntry entry : entries) {
        if (entry.id.isEmpty() || seen.contains(entry.id)) {
            continue;
        }
        entry.enabled = true;
        seen.insert(entry.id);
        runEntries.push_back(entry);
    }

    if (runEntries.isEmpty()) {
        QMessageBox::information(this, QStringLiteral("No Resolvers"), QStringLiteral("No resolvers were selected for this benchmark."));
        return;
    }

    beginBenchmarkRun(runEntries, currentConfig(), false);
}

void MainWindow::stopBenchmark()
{
    m_run.stopped = true;
    while (!m_pendingResolverUpdates.isEmpty() || !m_pendingStatusUpdates.isEmpty()) flushPendingModelUpdates();
    const QList<ResolverEntry> stoppedEntries = m_repeatRunEntries;
    m_currentPass = 0;
    m_pendingStatusUpdates.clear();
    m_pendingResolverUpdates.clear();
    m_modelFlushTimer->stop();
    for (const ResolverEntry& entry : stoppedEntries) {
        const ResolverEntry* measured = m_model.find(entry.id);
        if (measured && measured->status != ResolverStatus::Sidelined) {
            m_model.updateStatus(entry.id, ResolverStatus::Stopped);
        }
    }
    m_controller.stop();
    updateRunAction();
}

void MainWindow::exportResults()
{
    const QString path = QFileDialog::getSaveFileName(this, QStringLiteral("Export Results"), QStringLiteral("dnsbench-results.csv"), QStringLiteral("CSV (*.csv);;Markdown Table (*.md *.txt)"));
    if (path.isEmpty()) {
        return;
    }

    QString error;
    const bool markdownExport = path.endsWith(QStringLiteral(".txt"), Qt::CaseInsensitive)
        || path.endsWith(QStringLiteral(".md"), Qt::CaseInsensitive);
    const bool ok = markdownExport
        ? ResultExporter::saveTextTable(path, m_model.entries(), &error)
        : ResultExporter::saveCsv(path, m_model.entries(), &error);
    if (!ok) {
        QMessageBox::warning(this, QStringLiteral("Export Failed"), error);
    }
}

void MainWindow::cloneResults()
{
    auto* dialog = new QDialog(this);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setWindowTitle(QStringLiteral("Copy Results"));
    dialog->resize(1000, 500);

    const QString markdown = ResultExporter::toTextTable(m_model.entries());
    const bool renderMarkdown = m_model.rowCount() <= renderedMarkdownRowLimit;
    QWidget* text = nullptr;
    if (renderMarkdown) {
        auto* browser = new QTextBrowser(dialog);
        browser->setOpenExternalLinks(false);
        browser->setMarkdown(markdown);
        text = browser;
    } else {
        auto* editor = new QPlainTextEdit(dialog);
        editor->setReadOnly(true);
        editor->setLineWrapMode(QPlainTextEdit::NoWrap);
        editor->setPlainText(markdown);
        text = editor;
    }

    auto* copyButton = new QPushButton(QStringLiteral("Copy Markdown"), dialog);
    connect(copyButton, &QPushButton::clicked, dialog, [markdown]() {
        QApplication::clipboard()->setText(markdown);
    });

    auto* controls = new QHBoxLayout();
    if (!renderMarkdown) {
        controls->addWidget(new QLabel(QStringLiteral("Large result set shown as plain text for responsiveness."), dialog));
    }
    controls->addStretch();
    controls->addWidget(copyButton);

    auto* layout = new QVBoxLayout(dialog);
    layout->addLayout(controls);
    layout->addWidget(text);
    dialog->show();
}

void MainWindow::showTestSitesDialog()
{
    const bool readOnly = m_controller.isRunning();
    TestSitesDialog dialog(m_testSites, readOnly, this);
    if (dialog.exec() != QDialog::Accepted || readOnly) {
        return;
    }
    m_testSites = dialog.sites();

    QSettings settings;
    settings.setValue(QStringLiteral("benchmark/testSites"), TestSites::serialize(m_testSites));
    appendLogLine(QStringLiteral("Saved %1 test site(s).").arg(m_testSites.size()));
}

void MainWindow::importSitesFromBrowser()
{
    if (m_controller.isRunning()) {
        QMessageBox::information(this, QStringLiteral("Benchmark Running"), QStringLiteral("Stop the current benchmark before importing test sites."));
        return;
    }

    const QList<BrowserHistorySource> sources = browserHistorySources();
    if (sources.isEmpty()) {
        QMessageBox::information(
            this,
            QStringLiteral("No Browser History Found"),
            QStringLiteral("No Chromium-family browser history databases were found. Supported profiles include Chrome, Chromium, Brave, Edge, Vivaldi, and Opera."));
        return;
    }

    QStringList labels;
    labels.reserve(sources.size());
    for (const BrowserHistorySource& source : sources) {
        labels.push_back(QStringLiteral("%1 (%2)").arg(source.label(), source.historyPath));
    }

    bool ok = false;
    const QString selected = QInputDialog::getItem(
        this,
        QStringLiteral("Import Sites from Browser"),
        QStringLiteral("Browser profile"),
        labels,
        0,
        false,
        &ok);
    if (!ok || selected.isEmpty()) {
        return;
    }

    const int selectedIndex = labels.indexOf(selected);
    if (selectedIndex < 0 || selectedIndex >= sources.size()) {
        return;
    }

    QString error;
    const QStringList domains = domainsFromChromiumHistory(
        sources.at(selectedIndex).historyPath,
        browserImportDefaultLimit,
        browserImportLookbackDays,
        &error);
    if (domains.isEmpty()) {
        QMessageBox::warning(
            this,
            QStringLiteral("Import Failed"),
            error.isEmpty()
                ? QStringLiteral("No usable domains were found in the selected browser profile for the last %1 days.").arg(browserImportLookbackDays)
                : error);
        return;
    }

    m_testSites = domains;
    QSettings settings;
    settings.setValue(QStringLiteral("benchmark/testSites"), TestSites::serialize(m_testSites));
    appendLogLine(QStringLiteral("Imported %1 browser site(s) from %2, using the last %3 days.")
        .arg(domains.size())
        .arg(sources.at(selectedIndex).label())
        .arg(browserImportLookbackDays));
    QMessageBox::information(
        this,
        QStringLiteral("Sites Imported"),
        QStringLiteral("Imported %1 normalized domain(s) from %2.\n\nThe Sites list will be saved with your settings.")
            .arg(domains.size())
            .arg(sources.at(selectedIndex).label()));
}

void MainWindow::resetTestSites()
{
    if (m_controller.isRunning()) {
        QMessageBox::information(this, QStringLiteral("Benchmark Running"), QStringLiteral("Stop the current benchmark before resetting test sites."));
        return;
    }
    m_testSites = defaultDomains();
    QSettings settings;
    settings.setValue(QStringLiteral("benchmark/testSites"), TestSites::serialize(m_testSites));
    appendLogLine(QStringLiteral("Restored bundled test site list."));
}

void MainWindow::showResolverContextMenu(const QPoint& position)
{
    const QModelIndex proxyIndex = m_table->indexAt(position);
    if (!proxyIndex.isValid()) {
        return;
    }
    if (!m_table->selectionModel()->isSelected(proxyIndex)) {
        m_table->selectionModel()->select(proxyIndex, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    }

    const QModelIndex sourceIndex = m_proxy->mapToSource(proxyIndex);
    const QModelIndex addressIndex = m_model.index(sourceIndex.row(), ResolverModel::AddressColumn);
    const QModelIndex nameIndex = m_model.index(sourceIndex.row(), ResolverModel::DisplayNameColumn);
    const QString address = addressIndex.data(Qt::DisplayRole).toString();
    const QString name = nameIndex.data(Qt::DisplayRole).toString();
    const QString cellText = sourceIndex.data(Qt::DisplayRole).toString();
    const QList<ResolverEntry> entries = m_model.entries();
    if (sourceIndex.row() < 0 || sourceIndex.row() >= entries.size()) {
        return;
    }
    const ResolverEntry entry = entries.at(sourceIndex.row());
    QList<ResolverEntry> selectedEntries;
    const QModelIndexList selectedRows = m_table->selectionModel()->selectedRows();
    selectedEntries.reserve(selectedRows.size());
    QSet<QString> selectedIds;
    for (const QModelIndex& selectedProxyRow : selectedRows) {
        const QModelIndex selectedSourceIndex = m_proxy->mapToSource(selectedProxyRow);
        if (!selectedSourceIndex.isValid()
            || selectedSourceIndex.row() < 0
            || selectedSourceIndex.row() >= entries.size()) {
            continue;
        }
        const ResolverEntry selectedEntry = entries.at(selectedSourceIndex.row());
        if (selectedIds.contains(selectedEntry.id)) {
            continue;
        }
        selectedIds.insert(selectedEntry.id);
        selectedEntries.push_back(selectedEntry);
    }
    if (selectedEntries.isEmpty()) {
        selectedEntries.push_back(entry);
    }

    QMenu menu(this);
    QAction* benchmarkAction = menu.addAction(selectedEntries.size() > 1
            ? QStringLiteral("Benchmark Selected Resolvers (%1)").arg(selectedEntries.size())
            : QStringLiteral("Benchmark This Resolver"),
        this,
        [this, selectedEntries]() {
            startBenchmarkForResolvers(selectedEntries);
    });
    benchmarkAction->setEnabled(!m_controller.isRunning());
    menu.addAction(QStringLiteral("Resolver Details"), this, [this, row = sourceIndex.row()]() {
        const QModelIndex detailIndex = m_model.index(row, ResolverModel::DisplayNameColumn);
        if (detailIndex.isValid()) {
            showResolverDetailsForIndex(m_proxy->mapFromSource(detailIndex));
        }
    });
    QAction* timelineAction = menu.addAction(QStringLiteral("Show Timeline"), this, [this, entry]() { openTimelineChartDialog(this, entry); });
    timelineAction->setEnabled(!entry.samples.isEmpty());
    menu.addSeparator();
    QAction* testAction = menu.addAction(QStringLiteral("Include in Test"), this, [this, selectedEntries](bool checked) {
        for (const ResolverEntry& selectedEntry : selectedEntries) {
            m_model.setResolverEnabled(selectedEntry.id, checked);
        }
    });
    testAction->setCheckable(true);
    testAction->setChecked(entry.enabled);
    testAction->setEnabled(!m_viewingSession);
    QAction* pinAction = menu.addAction(QStringLiteral("Keep at Top"), this, [this, selectedEntries](bool checked) {
        for (const ResolverEntry& selectedEntry : selectedEntries) {
            m_model.setPinned(selectedEntry.id, checked);
        }
    });
    pinAction->setCheckable(true);
    pinAction->setChecked(entry.pinned);
    menu.addSeparator();
    const int selectedRowCount = selectedEntries.size();
    QAction* removeAction = menu.addAction(selectedRowCount > 1
            ? QStringLiteral("Remove Selected Resolvers (%1)").arg(selectedRowCount)
            : QStringLiteral("Remove Resolver"),
        this,
        [this]() {
            removeSelectedResolvers();
    });
    removeAction->setEnabled(!m_controller.isRunning() && !m_viewingSession);
    menu.addSeparator();
    menu.addAction(QStringLiteral("Copy Address"), this, [address]() {
        QApplication::clipboard()->setText(address);
    });
    menu.addAction(QStringLiteral("Copy Display Name"), this, [name]() {
        QApplication::clipboard()->setText(name);
    });
    menu.addAction(QStringLiteral("Copy Cell"), this, [cellText]() {
        QApplication::clipboard()->setText(cellText);
    });
    menu.exec(m_table->viewport()->mapToGlobal(position));
}

void MainWindow::removeSelectedResolvers()
{
    if (m_controller.isRunning()) {
        QMessageBox::information(this, QStringLiteral("Benchmark Running"), QStringLiteral("Stop the current benchmark before removing resolvers."));
        return;
    }

    if (m_viewingSession) {
        statusBar()->showMessage(QStringLiteral("Go back to your setup to remove resolvers."), 5000);
        return;
    }

    QModelIndexList selectedRows = m_table->selectionModel()->selectedRows();
    if (selectedRows.isEmpty()) {
        return;
    }

    // Built-in and system resolvers can be restored from the menu; others cannot.
    const ResolverEntry first = entryForIndex(selectedRows.first());
    if (selectedRows.size() > 1 || (!first.builtInResolver && !first.systemResolver)) {
        const QMessageBox::StandardButton answer = QMessageBox::question(
            this,
            QStringLiteral("Remove Resolvers"),
            selectedRows.size() > 1
                ? QStringLiteral("Remove %1 selected resolvers?").arg(selectedRows.size())
                : QStringLiteral("Remove %1?").arg(first.effectiveName()));
        if (answer != QMessageBox::Yes) {
            return;
        }
    }

    QModelIndexList sourceRows;
    sourceRows.reserve(selectedRows.size());
    const QList<ResolverEntry> currentEntries = m_model.entries();
    for (const QModelIndex& proxyRow : std::as_const(selectedRows)) {
        const QModelIndex sourceIndex = m_proxy->mapToSource(proxyRow);
        if (!sourceIndex.isValid()) {
            continue;
        }
        if (sourceIndex.row() >= 0 && sourceIndex.row() < currentEntries.size()
            && currentEntries.at(sourceIndex.row()).builtInResolver) {
            m_hiddenBuiltInResolverIds.insert(currentEntries.at(sourceIndex.row()).id);
        }
        sourceRows.push_back(sourceIndex);
    }

    m_model.removeRowsByIndexes(sourceRows);
    saveSettings();
}

void MainWindow::openTimelineForIndex(const QModelIndex& proxyIndex)
{
    if (!proxyIndex.isValid() || proxyIndex.column() != ResolverModel::TimelineColumn) {
        return;
    }

    const QModelIndex sourceIndex = m_proxy->mapToSource(proxyIndex);
    const QList<ResolverEntry> entries = m_model.entries();
    if (sourceIndex.row() < 0 || sourceIndex.row() >= entries.size()) {
        return;
    }
    openTimelineChartDialog(this, entries.at(sourceIndex.row()));
}

void MainWindow::showResolverDetailsForIndex(const QModelIndex& proxyIndex)
{
    if (!proxyIndex.isValid()) {
        return;
    }

    const QModelIndex sourceIndex = m_proxy->mapToSource(proxyIndex);
    const QList<ResolverEntry> entries = m_model.entries();
    if (sourceIndex.row() < 0 || sourceIndex.row() >= entries.size()) {
        return;
    }

    const ResolverEntry entry = entries.at(sourceIndex.row());
    auto* dialog = new QDialog(this);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setWindowTitle(QStringLiteral("%1 Details").arg(entry.effectiveName()));
    dialog->resize(760, 560);

    QString details;
    QTextStream stream(&details);
    stream << "Name: " << entry.effectiveName() << '\n';
    stream << "Address: " << entry.address << '\n';
    stream << "Protocol: " << protocolToString(entry.protocol) << '\n';
    stream << resolverPortDetailsLine(entry) << '\n';
    if (!entry.providerFamily.isEmpty()) {
        stream << "Provider: " << entry.providerFamily << '\n';
    }
    if (!entry.resolverNotes.isEmpty()) {
        stream << "Notes: " << entry.resolverNotes << '\n';
    }
    stream << "Verdict: " << resolverVerdict(entry) << '\n';
    const ResultRanking ranking = rankResolverResults(entries);
    const ResultRankingMetrics rankingMetrics = resultRankingMetrics(entry, ranking.mode);
    if (ranking.ranks.contains(entry.id) && rankingMetrics.hasScore) {
        stream << "Rank: " << ranking.ranks.value(entry.id) << '\n';
        stream << "Ranking score: " << QString::number(rankingMetrics.scoreMs, 'f', 1) << " ms\n";
        stream << "Ranking p90: " << QString::number(rankingMetrics.p90ScoreMs, 'f', 1) << " ms\n";
        stream << "Ranking basis: " << resultRankingBasis(ranking.mode) << '\n';
        if (ranking.leaderIds.contains(entry.id) && ranking.hasIndistinguishableLeaders()) {
            stream << "Ranking note: tied for first within measurement variation\n";
        }
    }
    QHash<QString, int> outcomes;
    for (const auto& sample : entry.samples) {
        const QString label = sample.outcome == QLatin1String("dns-response")
            ? QStringLiteral("DNS response code %1").arg(sample.rcode) : sample.outcome;
        if (!label.isEmpty()) ++outcomes[label];
    }
    for (const auto& sample : entry.uncachedSamples) {
        const QString label = sample.outcome == QLatin1String("dns-response")
            ? QStringLiteral("DNS response code %1").arg(sample.rcode) : sample.outcome;
        if (!label.isEmpty()) ++outcomes[label];
    }
    if (!outcomes.isEmpty()) {
        stream << "Recorded query outcomes (all phases)\n";
        for (auto it = outcomes.cbegin(); it != outcomes.cend(); ++it) stream << "  " << it.key() << ": " << it.value() << '\n';
        stream << '\n';
    }
    stream << "DNSSEC AD: " << (entry.dnssecAuthenticatedDataSeen ? QStringLiteral("seen") : QStringLiteral("not seen")) << "\n\n";

    if (entry.stats.hasSamples()) {
        stream << "Cached stats\n";
        stream << "  Median: " << QString::number(entry.stats.medianMs, 'f', 1) << " ms\n";
        stream << "  P90: " << QString::number(entry.stats.p90Ms, 'f', 1) << " ms\n";
        stream << "  Mean: " << QString::number(entry.stats.meanMs, 'f', 1) << " ms\n";
        stream << "  Stddev: " << QString::number(entry.stats.stddevMs, 'f', 1) << " ms\n";
        stream << "  Min/Max: " << QString::number(entry.stats.minMs, 'f', 1) << " / " << QString::number(entry.stats.maxMs, 'f', 1) << " ms\n";
        stream << "  Failed queries: " << QString::number(entry.stats.lossPercent, 'f', 1) << "%\n\n";
    }
    if (entry.uncachedStats.totalCount > 0) {
        stream << "Random-name stats (cache misses not guaranteed)\n";
        stream << "  Median: " << QString::number(entry.uncachedStats.medianMs, 'f', 1) << " ms\n";
        stream << "  P90: " << QString::number(entry.uncachedStats.p90Ms, 'f', 1) << " ms\n";
        stream << "  Mean: " << QString::number(entry.uncachedStats.meanMs, 'f', 1) << " ms\n";
        stream << "  Stddev: " << QString::number(entry.uncachedStats.stddevMs, 'f', 1) << " ms\n";
        stream << "  Min/Max: " << QString::number(entry.uncachedStats.minMs, 'f', 1) << " / " << QString::number(entry.uncachedStats.maxMs, 'f', 1) << " ms\n";
        stream << "  Failed queries: " << QString::number(entry.uncachedStats.lossPercent, 'f', 1) << "%\n\n";
    }

    int failures = 0;
    int outliers = 0;
    double outlierThreshold = 0.0;
    if (entry.stats.hasSamples()) {
        outlierThreshold = std::max(entry.stats.p90Ms * 2.0, entry.stats.medianMs + 20.0);
    }

    stream << "Samples\n";
    if (outlierThreshold > 0) {
        stream << "  Outlier threshold: >= " << QString::number(outlierThreshold, 'f', 1) << " ms\n";
    }

    QHash<QString, int> failureCounts;
    QVector<ResolverSamplePoint> notableSamples;
    constexpr int maxNotableSamples = 24;
    for (const ResolverSamplePoint& sample : entry.samples) {
        if (!sample.success) {
            ++failures;
            const QString reason = sample.errorString.isEmpty() ? QStringLiteral("failed") : sample.errorString;
            ++failureCounts[reason];
            if (notableSamples.size() < maxNotableSamples) {
                notableSamples.push_back(sample);
            }
            continue;
        }
        if (outlierThreshold > 0 && sample.rttMs >= outlierThreshold) {
            ++outliers;
            if (notableSamples.size() < maxNotableSamples) {
                notableSamples.push_back(sample);
            }
        }
    }

    if (entry.samples.isEmpty()) {
        stream << "  No sample timeline recorded.\n";
    } else {
        stream << "  Failed samples: " << failures << " / " << entry.samples.size() << '\n';
        stream << "  Latency outliers: " << outliers << " / " << entry.samples.size() << '\n';

        if (!failureCounts.isEmpty()) {
            QStringList reasons = failureCounts.keys();
            std::sort(reasons.begin(), reasons.end(), [&failureCounts](const QString& left, const QString& right) {
                if (failureCounts.value(left) != failureCounts.value(right)) {
                    return failureCounts.value(left) > failureCounts.value(right);
                }
                return left < right;
            });

            stream << "\nFailure reasons\n";
            for (const QString& reason : reasons) {
                stream << "  " << failureCounts.value(reason) << "x " << reason << '\n';
            }
        }

        if (entry.passSamples.size() > 1) {
            stream << "\nPass summary\n";
            for (int pass = 0; pass < entry.passSamples.size(); ++pass) {
                int passFailures = 0;
                int passOutliers = 0;
                for (const ResolverSamplePoint& sample : entry.passSamples.at(pass)) {
                    if (!sample.success) {
                        ++passFailures;
                    } else if (outlierThreshold > 0 && sample.rttMs >= outlierThreshold) {
                        ++passOutliers;
                    }
                }
                stream << "  Pass " << (pass + 1) << ": " << passFailures << " failed, " << passOutliers << " outliers\n";
            }
        }

        if (!notableSamples.isEmpty()) {
            stream << "\nNotable samples";
            if (notableSamples.size() < failures + outliers) {
                stream << " (first " << notableSamples.size() << " of " << (failures + outliers) << ')';
            }
            stream << '\n';
            for (const ResolverSamplePoint& sample : notableSamples) {
                stream << "  ";
                if (entry.passSamples.size() > 1) {
                    stream << "pass " << (sample.passIndex + 1) << ", ";
                }
                stream << "#" << (sample.sampleIndex + 1) << ": ";
                if (!sample.success) {
                    stream << "failed";
                    if (!sample.errorString.isEmpty()) {
                        stream << " - " << sample.errorString;
                    }
                } else {
                    stream << QString::number(sample.rttMs, 'f', 1) << " ms outlier";
                }
                stream << '\n';
            }
        } else {
            stream << "  No failed samples or latency outliers recorded.\n";
        }
    }

    auto* editor = new QPlainTextEdit(dialog);
    editor->setReadOnly(true);
    editor->setLineWrapMode(QPlainTextEdit::NoWrap);
    editor->setPlainText(details);

    auto* layout = new QVBoxLayout(dialog);
    layout->addWidget(editor);
    dialog->show();
}

void MainWindow::queueResolverFinished(const QString& resolverId, const Statistics& stats, ResolverStatus status, bool dnssecAuthenticatedDataSeen, const QVector<ResolverSamplePoint>& samples, const Statistics& uncachedStats, const QVector<ResolverSamplePoint>& uncachedSamples)
{
    m_pendingResolverUpdates.insert(resolverId, PendingResolverUpdate{stats, status, dnssecAuthenticatedDataSeen, samples, uncachedStats, uncachedSamples});
    const bool terminalStatus = status == ResolverStatus::Finished
        || status == ResolverStatus::Sidelined
        || status == ResolverStatus::Failed;
    if (m_requestedPasses > 1 && terminalStatus) {
        const int passIndex = std::max(0, m_currentPass - 1);
        auto setPassValue = [passIndex](auto* values, const auto& value) {
            if (values->size() <= passIndex) {
                values->resize(passIndex + 1);
            }
            (*values)[passIndex] = value;
        };
        QVector<ResolverSamplePoint> passSamples = samples;
        for (ResolverSamplePoint& sample : passSamples) {
            sample.passIndex = passIndex;
        }
        setPassValue(&m_repeatPassSamples[resolverId], passSamples);
        setPassValue(&m_repeatPassStats[resolverId], stats);
        setPassValue(&m_repeatPassStatuses[resolverId], status);
        m_repeatDnssecSeen[resolverId] = m_repeatDnssecSeen.value(resolverId, false) || dnssecAuthenticatedDataSeen;
        if (uncachedStats.totalCount > 0 || !uncachedSamples.isEmpty()) {
            QVector<ResolverSamplePoint> passUncachedSamples = uncachedSamples;
            for (ResolverSamplePoint& sample : passUncachedSamples) {
                sample.passIndex = passIndex;
            }
            setPassValue(&m_repeatUncachedPassSamples[resolverId], passUncachedSamples);
            setPassValue(&m_repeatUncachedPassStats[resolverId], uncachedStats);
        }
    }
    if (!m_modelFlushTimer->isActive()) {
        m_modelFlushTimer->start();
    }
}

void MainWindow::queueResolverStatus(const QString& resolverId, ResolverStatus status)
{
    m_pendingStatusUpdates.insert(resolverId, status);
    if (!m_modelFlushTimer->isActive()) {
        m_modelFlushTimer->start();
    }
}

void MainWindow::flushPendingModelUpdates()
{
    if (m_pendingStatusUpdates.isEmpty() && m_pendingResolverUpdates.isEmpty()) {
        m_modelFlushTimer->stop();
        return;
    }

    int processed = 0;
    const QStringList statusKeys = m_pendingStatusUpdates.keys();
    for (const QString& resolverId : statusKeys) {
        if (processed >= maxModelUpdatesPerFlush) {
            break;
        }
        const auto it = m_pendingStatusUpdates.constFind(resolverId);
        if (it == m_pendingStatusUpdates.cend()) {
            continue;
        }
        if (m_pendingResolverUpdates.contains(resolverId)) {
            m_pendingStatusUpdates.remove(resolverId);
            continue;
        }
        const ResolverStatus status = it.value();
        m_pendingStatusUpdates.remove(resolverId);
        m_model.updateStatus(resolverId, status);
        ++processed;
    }

    const QStringList resolverKeys = m_pendingResolverUpdates.keys();
    for (const QString& resolverId : resolverKeys) {
        if (processed >= maxModelUpdatesPerFlush) {
            break;
        }
        const auto it = m_pendingResolverUpdates.constFind(resolverId);
        if (it == m_pendingResolverUpdates.cend()) {
            continue;
        }
        const PendingResolverUpdate update = it.value();
        m_pendingResolverUpdates.remove(resolverId);
        m_model.updateStats(resolverId, update.stats, update.status, update.dnssecAuthenticatedDataSeen, update.samples, {update.samples}, update.uncachedStats, update.uncachedSamples, update.uncachedSamples.isEmpty() ? QVector<QVector<ResolverSamplePoint>>() : QVector<QVector<ResolverSamplePoint>>{update.uncachedSamples});
        ++processed;
    }

    if (processed > 0) {
        m_proxy->sort(m_table->horizontalHeader()->sortIndicatorSection(), m_table->horizontalHeader()->sortIndicatorOrder());
    }

    if (m_pendingStatusUpdates.isEmpty() && m_pendingResolverUpdates.isEmpty()) {
        m_modelFlushTimer->stop();
    } else if (!m_modelFlushTimer->isActive()) {
        m_modelFlushTimer->start();
    }
}

void MainWindow::appendLogLine(const QString& line)
{
    m_log->appendPlainText(QStringLiteral("[%1] %2").arg(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")), line));
}

void MainWindow::updateProgress(int completed, int total, qint64 elapsedMs)
{
    // Each pass has the same number of queries, so report the run as a whole.
    const int pass = std::max(1, m_currentPass);
    const qint64 overallTotal = static_cast<qint64>(total) * m_requestedPasses;
    const qint64 overallCompleted = static_cast<qint64>(total) * (pass - 1) + completed;
    m_progress->setRange(0, 1000);
    m_progress->setValue(overallTotal == 0 ? 0 : static_cast<int>(overallCompleted * 1000 / overallTotal));

    QString text = m_requestedPasses > 1 ? QStringLiteral("Pass %1 of %2 · ").arg(pass).arg(m_requestedPasses) : QString();
    text += QStringLiteral("%1 of %2 queries").arg(locale().toString(overallCompleted), locale().toString(overallTotal));
    if (completed > 0 && overallCompleted < overallTotal) {
        text += QStringLiteral(" · about %1 left").arg(formatDuration(elapsedMs * (overallTotal - overallCompleted) / completed));
    }
    m_etaLabel->setText(text);
}

void MainWindow::updateConclusions()
{
    QList<ResolverEntry> entries;
    for (const ResolverEntry& entry : m_model.entries()) {
        if (m_run.ids.contains(entry.id)) {
            entries.push_back(entry);
        }
    }
    m_resultsTab->setSummary(summarizeResults(entries, {m_run.stopped, m_run.samples, m_run.passes}));
    if (auto* proxy = dynamic_cast<PinnedSortProxyModel*>(m_proxy)) {
        proxy->setCombinedRanking(resultRankingMode(entries) == ResultRankingMode::CachedAndUncached);
    }
}

void MainWindow::applyBenchmarkProfile(int profileId)
{
    const auto profile = static_cast<BenchmarkProfile>(profileId);
    if (profile == BenchmarkProfile::Custom) {
        return;
    }

    const BenchmarkProfileSettings profileSettings = settingsForProfile(profile);
    const QSignalBlocker delayBlocker(m_delaySpin);
    m_delaySpin->setValue(profileSettings.delayMs);
}

void MainWindow::markBenchmarkProfileCustom()
{
    if (!m_benchmarkProfileCombo) {
        return;
    }
    const int customProfile = static_cast<int>(BenchmarkProfile::Custom);
    if (m_benchmarkProfileCombo->currentData().toInt() == customProfile) {
        return;
    }

    const QSignalBlocker profileBlocker(m_benchmarkProfileCombo);
    const int customIndex = m_benchmarkProfileCombo->findData(customProfile);
    if (customIndex >= 0) {
        m_benchmarkProfileCombo->setCurrentIndex(customIndex);
    }
}

void MainWindow::loadSettings()
{
    QSettings settings;
    const BenchmarkProfileSettings wiredSettings = settingsForProfile(BenchmarkProfile::WiredLan);
    if (!settings.value(QStringLiteral("benchmark/defaultsV2Applied"), false).toBool()) {
        if (settings.value(QStringLiteral("benchmark/interQueryDelayMs"), 50).toInt() == 50) {
            settings.setValue(QStringLiteral("benchmark/interQueryDelayMs"), wiredSettings.delayMs);
        }
        settings.setValue(QStringLiteral("benchmark/defaultsV2Applied"), true);
    }
    if (!settings.value(QStringLiteral("benchmark/wiredLanDefaultApplied"), false).toBool()) {
        const int currentProfile = settings.value(QStringLiteral("benchmark/profile"), static_cast<int>(BenchmarkProfile::WiredLan)).toInt();
        if (currentProfile == static_cast<int>(BenchmarkProfile::HomeWifi)) {
            settings.setValue(QStringLiteral("benchmark/profile"), static_cast<int>(BenchmarkProfile::WiredLan));
            settings.setValue(QStringLiteral("benchmark/interQueryDelayMs"), wiredSettings.delayMs);
        }
        settings.setValue(QStringLiteral("benchmark/wiredLanDefaultApplied"), true);
    }
    if (!settings.value(QStringLiteral("benchmark/defaultsV3Applied"), false).toBool()) {
        // 250 was the old default and made a first run take over a quarter of an hour.
        if (settings.value(QStringLiteral("benchmark/sampleCount"), 250).toInt() == 250) {
            settings.setValue(QStringLiteral("benchmark/sampleCount"), defaultSampleCount);
        }
        settings.setValue(QStringLiteral("benchmark/defaultsV3Applied"), true);
    }
    const int savedDelayMs = settings.value(QStringLiteral("benchmark/interQueryDelayMs"), wiredSettings.delayMs).toInt();
    const int profileId = settings.contains(QStringLiteral("benchmark/profile"))
        ? settings.value(QStringLiteral("benchmark/profile")).toInt()
        : static_cast<int>(profileForSettings(savedDelayMs));

    restoreGeometry(settings.value(QStringLiteral("window/geometry")).toByteArray());
    m_sampleSpin->setValue(settings.value(QStringLiteral("benchmark/sampleCount"), defaultSampleCount).toInt());
    m_passSpin->setValue(settings.value(QStringLiteral("benchmark/passes"), 1).toInt());
    const int profileIndex = m_benchmarkProfileCombo->findData(profileId);
    m_benchmarkProfileCombo->setCurrentIndex(profileIndex >= 0 ? profileIndex : m_benchmarkProfileCombo->findData(static_cast<int>(BenchmarkProfile::WiredLan)));
    if (static_cast<BenchmarkProfile>(m_benchmarkProfileCombo->currentData().toInt()) == BenchmarkProfile::Custom) {
        m_delaySpin->setValue(savedDelayMs);
    } else {
        applyBenchmarkProfile(m_benchmarkProfileCombo->currentData().toInt());
    }
    m_ipv4Toggle->setChecked(settings.value(QStringLiteral("protocols/ipv4"), true).toBool());
    m_ipv6Toggle->setChecked(settings.value(QStringLiteral("protocols/ipv6"), true).toBool());
    m_dohToggle->setChecked(settings.value(QStringLiteral("protocols/doh"), true).toBool());
    m_dotToggle->setChecked(settings.value(QStringLiteral("protocols/dot"), true).toBool());
    m_uncachedToggle->setChecked(settings.value(QStringLiteral("benchmark/randomNames"), false).toBool());
    m_verboseLogToggle->setChecked(settings.value(QStringLiteral("log/verbose"), false).toBool());
    const QString savedDomains = settings.value(QStringLiteral("benchmark/testSites")).toString();
    if (!savedDomains.trimmed().isEmpty()) {
        const QStringList parsedDomains = TestSites::parse(savedDomains);
        if (!parsedDomains.isEmpty()) {
            m_testSites = parsedDomains;
        }
    }
    const int resultFilter = settings.value(QStringLiteral("results/filter"), static_cast<int>(ResultFilter::All)).toInt();
    const int resultFilterIndex = m_resultFilterCombo->findData(resultFilter);
    m_resultFilterCombo->setCurrentIndex(resultFilterIndex >= 0 ? resultFilterIndex : 0);
    const QStringList hiddenBuiltIns = settings.value(QStringLiteral("resolvers/hiddenBuiltIns")).toStringList();
    m_hiddenBuiltInResolverIds = QSet<QString>(hiddenBuiltIns.cbegin(), hiddenBuiltIns.cend());

    const auto readIds = [&settings](const char* key) {
        const QStringList ids = settings.value(QLatin1String(key)).toStringList();
        return QSet<QString>(ids.cbegin(), ids.cend());
    };
    m_unselectedIds = readIds("resolvers/unselectedIds");
    m_pinnedIds = readIds("resolvers/pinnedIds");
    m_unpinnedIds = readIds("resolvers/unpinnedIds");
    if (settings.contains(QStringLiteral("table/hiddenColumns"))) {
        const QStringList hidden = settings.value(QStringLiteral("table/hiddenColumns")).toStringList();
        for (int column = ResolverModel::AddressColumn; column < ResolverModel::ColumnCount; ++column) {
            m_table->setColumnHidden(column, hidden.contains(QString::number(column)));
        }
    }

    const int count = settings.beginReadArray(QStringLiteral("resolvers"));
    for (int i = 0; i < count; ++i) {
        settings.setArrayIndex(i);
        bool ok = false;
        ResolverEntry entry;
        entry.displayName = settings.value(QStringLiteral("displayName")).toString();
        entry.address = settings.value(QStringLiteral("address")).toString();
        entry.protocol = protocolFromString(settings.value(QStringLiteral("protocol")).toString(), &ok);
        entry.port = settings.value(QStringLiteral("port"), defaultPortForProtocol(entry.protocol)).toInt();
        entry.pinned = settings.value(QStringLiteral("pinned"), false).toBool();
        if (ok && !entry.address.isEmpty()) {
            entry.id = ResolverModel::makeId(entry);
            // Match on the endpoint: a custom resolver may share a built-in's name.
            if (isBuiltInResolverId(entry.id) || m_model.find(entry.id)) {
                continue;
            }
            m_model.addResolver(entry);
        }
    }
    settings.endArray();
}

void MainWindow::saveSettings()
{
    QSettings settings;
    settings.setValue(QStringLiteral("window/geometry"), saveGeometry());
    settings.setValue(QStringLiteral("benchmark/randomNames"), m_uncachedToggle->isChecked());
    settings.setValue(QStringLiteral("benchmark/sampleCount"), m_sampleSpin->value());
    settings.setValue(QStringLiteral("benchmark/passes"), m_passSpin->value());
    settings.setValue(QStringLiteral("benchmark/profile"), m_benchmarkProfileCombo->currentData().toInt());
    settings.setValue(QStringLiteral("benchmark/interQueryDelayMs"), m_delaySpin->value());
    settings.setValue(QStringLiteral("protocols/ipv4"), m_ipv4Toggle->isChecked());
    settings.setValue(QStringLiteral("protocols/ipv6"), m_ipv6Toggle->isChecked());
    settings.setValue(QStringLiteral("protocols/doh"), m_dohToggle->isChecked());
    settings.setValue(QStringLiteral("protocols/dot"), m_dotToggle->isChecked());
    settings.setValue(QStringLiteral("log/verbose"), m_verboseLogToggle->isChecked());
    settings.setValue(QStringLiteral("benchmark/testSites"), TestSites::serialize(m_testSites));
    settings.setValue(QStringLiteral("results/filter"), m_resultFilterCombo->currentData().toInt());
    settings.setValue(QStringLiteral("resolvers/hiddenBuiltIns"), QStringList(m_hiddenBuiltInResolverIds.cbegin(), m_hiddenBuiltInResolverIds.cend()));

    const QList<ResolverEntry> entries = ownEntries();
    // Update rather than replace: resolvers absent right now, such as another
    // network's system DNS, keep their stored choice.
    const auto setMember = [](QSet<QString>* ids, const QString& id, bool member) {
        if (member) {
            ids->insert(id);
        } else {
            ids->remove(id);
        }
    };
    for (const ResolverEntry& entry : entries) {
        setMember(&m_unselectedIds, entry.id, !entry.enabled);
        setMember(&m_pinnedIds, entry.id, entry.pinned && !entry.systemResolver);
        setMember(&m_unpinnedIds, entry.id, !entry.pinned && entry.systemResolver);
    }
    settings.setValue(QStringLiteral("resolvers/unselectedIds"), QStringList(m_unselectedIds.cbegin(), m_unselectedIds.cend()));
    settings.setValue(QStringLiteral("resolvers/pinnedIds"), QStringList(m_pinnedIds.cbegin(), m_pinnedIds.cend()));
    settings.setValue(QStringLiteral("resolvers/unpinnedIds"), QStringList(m_unpinnedIds.cbegin(), m_unpinnedIds.cend()));
    QStringList hiddenColumns;
    for (int column = 0; column < ResolverModel::ColumnCount; ++column) {
        if (m_table->isColumnHidden(column)) {
            hiddenColumns << QString::number(column);
        }
    }
    settings.setValue(QStringLiteral("table/hiddenColumns"), hiddenColumns);
    settings.beginWriteArray(QStringLiteral("resolvers"));
    int index = 0;
    for (const ResolverEntry& entry : entries) {
        if (entry.systemResolver || entry.builtInResolver) {
            continue;
        }
        settings.setArrayIndex(index++);
        settings.setValue(QStringLiteral("displayName"), entry.displayName);
        settings.setValue(QStringLiteral("address"), entry.address);
        settings.setValue(QStringLiteral("protocol"), protocolToString(entry.protocol));
        settings.setValue(QStringLiteral("port"), entry.port);
        settings.setValue(QStringLiteral("pinned"), entry.pinned);
    }
    settings.endArray();
}

QStringList MainWindow::defaultDomains() const
{
    QFile file(QStringLiteral(":/test_domains.txt"));
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return {};
    }

    QStringList domains;
    while (!file.atEnd()) {
        const QString line = QString::fromUtf8(file.readLine()).trimmed();
        if (!line.isEmpty() && !line.startsWith(QLatin1Char('#'))) {
            domains.push_back(line);
        }
    }
    return domains;
}

QStringList MainWindow::loadDomains() const
{
    if (m_testSites.isEmpty()) {
        return defaultDomains();
    }
    return m_testSites;
}

void MainWindow::saveBenchmarkSession()
{
    if (m_benchmarkSession.isEmpty()) return;
    QJsonArray results;
    for (const ResolverEntry& entry : m_model.entries()) {
        if (m_run.ids.contains(entry.id)) results.append(SessionStore::resolverToJson(entry));
    }
    m_benchmarkSession["results"] = results;
    m_benchmarkSession["complete"] = !m_run.stopped;
    m_benchmarkSession["finishedAt"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    QString error;
    bool saved = SessionStore::save(m_benchmarkSession, &error);
    if (!saved && SessionStore::save(SessionStore::withoutSamples(m_benchmarkSession))) {
        appendLogLine(QStringLiteral("Saved the session without individual query samples: %1").arg(error));
        saved = true;
    }
    if (saved) {
        m_history->refresh();
    } else {
        appendLogLine(QStringLiteral("Could not save session: %1").arg(error));
        statusBar()->showMessage(QStringLiteral("This run could not be saved in History: %1").arg(error), 15000);
    }
    m_benchmarkSession = {};
}

void MainWindow::openSession(const QJsonObject& session, bool repeat)
{
    if (m_controller.isRunning() || m_inspector->isRunning() || m_checks->isRunning()) {
        statusBar()->showMessage(QStringLiteral("Stop the active test before opening another session."), 5000);
        return;
    }
    if (session["kind"] == "checks") {
        m_checks->openSession(session);
        m_workspaces->setCurrentWidget(m_checks);
        if (repeat) m_checks->start();
        return;
    }
    if (session["kind"] == "inspect") {
        m_inspector->openSession(session);
        m_workspaces->setCurrentWidget(m_inspector);
        if (repeat) m_inspector->start();
        return;
    }
    const auto config = session["config"].toObject();
    QList<ResolverEntry> entries;
    for (const auto& v : session["results"].toArray()) {
        entries << SessionStore::resolverFromJson(v.toObject());
    }
    const QString name = QStringLiteral("\u201c%1\u201d (%2)").arg(session["label"].toString(), SessionStore::displayTime(session));
    enterSessionView(entries, repeat
            ? QStringLiteral("Repeating %1 with its saved settings.").arg(name)
            : QStringLiteral("Viewing saved session %1.").arg(name));
    m_workspaces->setCurrentIndex(0);
    if (repeat) {
        beginBenchmarkRun(entries, config, true);
        return;
    }
    m_run = {{}, !session["complete"].toBool(), config["samples"].toInt(), config["passes"].toInt(1)};
    for (const ResolverEntry& entry : std::as_const(entries)) {
        m_run.ids.insert(entry.id);
    }
    updateConclusions();
}
