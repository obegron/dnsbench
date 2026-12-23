#include "model/ResolverModel.h"

#include <QBrush>
#include <QColor>
#include <QFont>
#include <QGuiApplication>
#include <QLocale>
#include <QPalette>
#include <QSet>
#include <QStringList>

#include <algorithm>

QString ResolverEntry::effectiveName() const
{
    if (!displayName.trimmed().isEmpty()) {
        return displayName;
    }
    return address;
}

QString protocolToString(ResolverProtocol protocol)
{
    switch (protocol) {
    case ResolverProtocol::IPv4:
        return QStringLiteral("IPv4");
    case ResolverProtocol::IPv6:
        return QStringLiteral("IPv6");
    case ResolverProtocol::DoH:
        return QStringLiteral("DoH");
    case ResolverProtocol::DoT:
        return QStringLiteral("DoT");
    }
    return QStringLiteral("IPv4");
}

QString protocolDisplayString(ResolverProtocol protocol)
{
    return protocolToString(protocol);
}

ResolverProtocol protocolFromString(const QString& value, bool* ok)
{
    const QString normalized = value.trimmed().toLower();
    if (normalized == QLatin1String("ipv4")) {
        if (ok) {
            *ok = true;
        }
        return ResolverProtocol::IPv4;
    }
    if (normalized == QLatin1String("ipv6")) {
        if (ok) {
            *ok = true;
        }
        return ResolverProtocol::IPv6;
    }
    if (normalized == QLatin1String("doh")) {
        if (ok) {
            *ok = true;
        }
        return ResolverProtocol::DoH;
    }
    if (normalized == QLatin1String("dot")) {
        if (ok) {
            *ok = true;
        }
        return ResolverProtocol::DoT;
    }
    if (ok) {
        *ok = false;
    }
    return ResolverProtocol::IPv4;
}

QString statusToString(ResolverStatus status)
{
    switch (status) {
    case ResolverStatus::Idle:
        return QStringLiteral("Idle");
    case ResolverStatus::Running:
        return QStringLiteral("Running");
    case ResolverStatus::Finished:
        return QStringLiteral("Finished");
    case ResolverStatus::Failed:
        return QStringLiteral("Failed");
    case ResolverStatus::Sidelined:
        return QStringLiteral("Sidelined");
    case ResolverStatus::Stopped:
        return QStringLiteral("Stopped");
    case ResolverStatus::Disabled:
        return QStringLiteral("Disabled");
    }
    return QStringLiteral("Idle");
}

QString resolverVerdict(const ResolverEntry& entry)
{
    if (entry.status == ResolverStatus::Disabled || (!entry.enabled && entry.status == ResolverStatus::Idle)) {
        return QStringLiteral("Not selected");
    }
    if (entry.status == ResolverStatus::Idle) {
        return QStringLiteral("Ready");
    }
    if (entry.status == ResolverStatus::Sidelined) {
        return QStringLiteral("No response");
    }
    if (entry.status != ResolverStatus::Finished) {
        return statusToString(entry.status);
    }
    if (!entry.stats.hasSamples()) {
        return QStringLiteral("No result");
    }
    if (resolverHasLoss(entry)) {
        return QStringLiteral("Failed queries");
    }
    if (resolverHasLatencyOutliers(entry)) {
        return QStringLiteral("Latency outliers");
    }
    const double rankingMedian = entry.uncachedStats.totalCount > 0 && entry.uncachedStats.hasSamples()
        ? (entry.stats.medianMs + entry.uncachedStats.medianMs) / 2.0
        : entry.stats.medianMs;
    if (rankingMedian <= 10.0) {
        return QStringLiteral("Very fast");
    }
    if (rankingMedian <= 25.0) {
        return QStringLiteral("Fast");
    }
    return QStringLiteral("Measured");
}

bool resolverHasLoss(const ResolverEntry& entry)
{
    if (!entry.stats.hasSamples()) {
        return false;
    }
    const double rankedLoss = entry.uncachedStats.totalCount > 0
        ? (entry.stats.lossPercent + entry.uncachedStats.lossPercent) / 2.0
        : entry.stats.lossPercent;
    return rankedLoss > 1.0;
}

bool resolverHasLatencyOutliers(const ResolverEntry& entry)
{
    return entry.stats.hasSamples()
        && !resolverHasLoss(entry)
        && (entry.stats.stddevMs > std::max(20.0, entry.stats.medianMs * 3.0)
            || (entry.uncachedStats.hasSamples()
                && entry.uncachedStats.stddevMs > std::max(20.0, entry.uncachedStats.medianMs * 3.0)));
}

bool resolverIsReliable(const ResolverEntry& entry)
{
    return entry.stats.hasSamples()
        && (entry.uncachedStats.totalCount == 0 || entry.uncachedStats.hasSamples())
        && !resolverHasLoss(entry);
}

int defaultPortForProtocol(ResolverProtocol protocol)
{
    switch (protocol) {
    case ResolverProtocol::DoT:
        return 853;
    case ResolverProtocol::DoH:
        return 443;
    case ResolverProtocol::IPv4:
    case ResolverProtocol::IPv6:
        return 53;
    }
    return 53;
}

ResolverModel::ResolverModel(QObject* parent)
    : QAbstractTableModel(parent)
{
}

int ResolverModel::rowCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : m_entries.size();
}

int ResolverModel::columnCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : ColumnCount;
}

QVariant ResolverModel::data(const QModelIndex& index, int role) const
{
    if (!index.isValid() || index.row() < 0 || index.row() >= m_entries.size()) {
        return {};
    }

    const ResolverEntry& entry = m_entries.at(index.row());
    const auto column = static_cast<Column>(index.column());

    if (role == Qt::CheckStateRole && column == TestColumn) {
        return entry.enabled ? Qt::Checked : Qt::Unchecked;
    }

    if (role == Qt::AccessibleTextRole && column == TestColumn) {
        return QStringLiteral("Test %1").arg(entry.effectiveName());
    }

    if (role == PinnedRole) {
        return entry.pinned;
    }

    if (role == Qt::FontRole && column == DisplayNameColumn && entry.pinned) {
        QFont font;
        font.setBold(true);
        return font;
    }
    if (role == Qt::ToolTipRole) {
        QStringList lines;
        lines << entry.effectiveName();
        if (!entry.providerFamily.isEmpty()) {
            lines << QStringLiteral("Provider: %1").arg(entry.providerFamily);
        }
        lines << QStringLiteral("Protocol: %1").arg(protocolToString(entry.protocol));
        lines << QStringLiteral("Address: %1").arg(entry.address);
        if (!entry.resolverNotes.isEmpty()) {
            lines << entry.resolverNotes;
        }
        if (entry.pinned) {
            lines << QStringLiteral("Kept at the top (right-click to change).");
        }
        if (entry.status == ResolverStatus::Finished && entry.stats.hasSamples()) {
            lines << QStringLiteral("Verdict: %1").arg(resolverVerdict(entry));
            if (resolverHasLoss(entry)) {
                lines << QStringLiteral("Failed queries affect reliability. DNS errors and transport failures are included.");
            } else if (resolverHasLatencyOutliers(entry)) {
                lines << QStringLiteral("No failed queries, but some samples were much slower than typical.");
            }
        }
        return lines.join(QLatin1Char('\n'));
    }

    if (role == Qt::ForegroundRole) {
        if (entry.status == ResolverStatus::Disabled || (!entry.enabled && entry.status == ResolverStatus::Idle)) {
            return QBrush(QGuiApplication::palette().color(QPalette::PlaceholderText));
        }
        if (column == DnssecColumn
            && entry.dnssecAuthenticatedDataSeen) {
            const bool dark = QGuiApplication::palette().color(QPalette::Base).lightness() < 128;
            return QBrush(dark ? QColor(110, 205, 140) : QColor(25, 120, 55));
        }
    }

    if (role == HasSamplesRole) {
        return entry.stats.hasSamples();
    }

    if (role == HasUncachedSamplesRole) {
        return entry.uncachedStats.hasSamples();
    }

    if (role == UncachedValueRole) {
        switch (column) {
        case MedianColumn:
            return entry.uncachedStats.medianMs;
        case P90Column:
            return entry.uncachedStats.p90Ms;
        case MeanColumn:
            return entry.uncachedStats.meanMs;
        case StddevColumn:
            return entry.uncachedStats.stddevMs;
        case MinColumn:
            return entry.uncachedStats.minMs;
        case MaxColumn:
            return entry.uncachedStats.maxMs;
        case LossColumn:
            return entry.uncachedStats.lossPercent;
        default:
            break;
        }
        return {};
    }

    if (role == Qt::UserRole) {
        switch (column) {
        case TestColumn:
            return entry.enabled;
        case ProtocolColumn:
            return static_cast<int>(entry.protocol);
        case MedianColumn:
            return entry.stats.medianMs;
        case P90Column:
            return entry.stats.p90Ms;
        case MeanColumn:
            return entry.stats.meanMs;
        case StddevColumn:
            return entry.stats.stddevMs;
        case MinColumn:
            return entry.stats.minMs;
        case MaxColumn:
            return entry.stats.maxMs;
        case LossColumn:
            return entry.stats.lossPercent;
        case TimelineColumn:
            return QVariant::fromValue(entry.samples);
        case DnssecColumn:
            return entry.dnssecAuthenticatedDataSeen ? 1 : 0;
        case StatusColumn:
            return static_cast<int>(entry.status);
        default:
            break;
        }
    }

    if (role != Qt::DisplayRole && role != Qt::EditRole) {
        return {};
    }

    switch (column) {
    case TestColumn:
        return QString();
    case DisplayNameColumn:
        return entry.effectiveName();
    case AddressColumn:
        if (entry.protocol == ResolverProtocol::DoH) {
            return entry.address;
        }
        return entry.port == defaultPortForProtocol(entry.protocol)
            ? entry.address
            : QStringLiteral("%1:%2").arg(entry.address).arg(entry.port);
    case ProtocolColumn:
        return protocolDisplayString(entry.protocol);
    case MedianColumn:
    case P90Column:
    case MeanColumn:
    case StddevColumn:
    case MinColumn:
    case MaxColumn:
    case LossColumn:
        return statData(entry, column, role);
    case TimelineColumn:
        return QString();
    case DnssecColumn:
        if (entry.dnssecAuthenticatedDataSeen) {
            return QStringLiteral("AD seen");
        }
        if (entry.status == ResolverStatus::Finished && entry.stats.hasSamples()) {
            return QStringLiteral("No AD");
        }
        return QStringLiteral("-");
    case StatusColumn:
        return resolverVerdict(entry);
    case ColumnCount:
        break;
    }

    return {};
}

QVariant ResolverModel::headerData(int section, Qt::Orientation orientation, int role) const
{
    if (orientation == Qt::Horizontal && role == Qt::ToolTipRole) {
        const QString pair = hasUncachedResults() ? QStringLiteral(" Shown as cached / random names.") : QString();
        switch (static_cast<Column>(section)) {
        case TestColumn:
            return QStringLiteral("Ticked resolvers are included when you press Start.");
        case MedianColumn:
            return QStringLiteral("The typical response time: half of the answers were faster.") + pair;
        case P90Column:
            return QStringLiteral("90% of the answers were at least this fast. Shows how bad the slow ones are.") + pair;
        case LossColumn:
            return QStringLiteral("Queries with a DNS error, timeout or connection failure.") + pair;
        case DnssecColumn:
            return QStringLiteral("Whether the resolver reported DNSSEC-authenticated data (AD). Use Checks to test validation.");
        case TimelineColumn:
            return QStringLiteral("Response time of each query. Click a cell for the full chart.");
        case StddevColumn:
            return QStringLiteral("Standard deviation: how much response times vary.") + pair;
        default:
            return {};
        }
    }
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole) {
        return QAbstractTableModel::headerData(section, orientation, role);
    }

    switch (static_cast<Column>(section)) {
    case TestColumn:
        return QStringLiteral("Test");
    case DisplayNameColumn:
        return QStringLiteral("Name");
    case AddressColumn:
        return QStringLiteral("Address");
    case ProtocolColumn:
        return QStringLiteral("Protocol");
    case MedianColumn:
        return QStringLiteral("Median (ms)");
    case P90Column:
        return QStringLiteral("P90 (ms)");
    case MeanColumn:
        return QStringLiteral("Mean (ms)");
    case StddevColumn:
        return QStringLiteral("Stddev");
    case MinColumn:
        return QStringLiteral("Min");
    case MaxColumn:
        return QStringLiteral("Max");
    case LossColumn:
        return QStringLiteral("Failed (%)");
    case TimelineColumn:
        return QStringLiteral("Timeline");
    case DnssecColumn:
        return QStringLiteral("DNSSEC");
    case StatusColumn:
        return QStringLiteral("Status");
    case ColumnCount:
        break;
    }
    return {};
}

Qt::ItemFlags ResolverModel::flags(const QModelIndex& index) const
{
    if (!index.isValid()) {
        return Qt::NoItemFlags;
    }

    Qt::ItemFlags result = Qt::ItemIsEnabled | Qt::ItemIsSelectable;
    if (index.column() == TestColumn) {
        result |= Qt::ItemIsUserCheckable;
    }
    return result;
}

bool ResolverModel::setData(const QModelIndex& index, const QVariant& value, int role)
{
    if (!index.isValid() || index.row() < 0 || index.row() >= m_entries.size()) {
        return false;
    }

    ResolverEntry& entry = m_entries[index.row()];
    if (index.column() == TestColumn && role == Qt::CheckStateRole) {
        entry.enabled = value.toInt() == Qt::Checked;
        emit dataChanged(this->index(index.row(), 0), this->index(index.row(), ColumnCount - 1));
        emit resolverChanged(entry);
        return true;
    }

    return false;
}

void ResolverModel::addResolver(const ResolverEntry& entry)
{
    ResolverEntry copy = entry;
    if (copy.id.isEmpty()) {
        copy.id = makeId(copy);
    }
    const int row = m_entries.size();
    beginInsertRows({}, row, row);
    m_entries.push_back(copy);
    endInsertRows();
}

void ResolverModel::addResolvers(const QList<ResolverEntry>& entries, bool prepend)
{
    if (entries.isEmpty()) {
        return;
    }

    QList<ResolverEntry> copies;
    copies.reserve(entries.size());
    for (ResolverEntry entry : entries) {
        if (entry.id.isEmpty()) {
            entry.id = makeId(entry);
        }
        copies.push_back(entry);
    }

    const int first = prepend ? 0 : m_entries.size();
    const int last = first + copies.size() - 1;
    beginInsertRows({}, first, last);
    if (prepend) {
        for (auto it = copies.crbegin(); it != copies.crend(); ++it) {
            m_entries.push_front(*it);
        }
    } else {
        m_entries.append(copies);
    }
    endInsertRows();
}

void ResolverModel::clear()
{
    beginResetModel();
    m_entries.clear();
    endResetModel();
}

void ResolverModel::removeRowsByIndexes(const QModelIndexList& indexes)
{
    QSet<int> rows;
    for (const QModelIndex& index : indexes) {
        if (index.isValid()) {
            rows.insert(index.row());
        }
    }

    QList<int> sortedRows = rows.values();
    std::sort(sortedRows.begin(), sortedRows.end(), std::greater<>());
    for (int row : sortedRows) {
        if (row < 0 || row >= m_entries.size()) {
            continue;
        }
        beginRemoveRows({}, row, row);
        m_entries.removeAt(row);
        endRemoveRows();
    }
}

void ResolverModel::updateStats(const QString& id, const Statistics& stats, ResolverStatus status, bool dnssecAuthenticatedDataSeen, const QVector<ResolverSamplePoint>& samples, const QVector<QVector<ResolverSamplePoint>>& passSamples, const Statistics& uncachedStats, const QVector<ResolverSamplePoint>& uncachedSamples, const QVector<QVector<ResolverSamplePoint>>& uncachedPassSamples)
{
    const int row = rowForId(id);
    if (row < 0) {
        return;
    }

    m_entries[row].stats = stats;
    m_entries[row].status = status;
    m_entries[row].dnssecAuthenticatedDataSeen = dnssecAuthenticatedDataSeen;
    m_entries[row].samples = samples;
    m_entries[row].passSamples = passSamples;
    m_entries[row].uncachedStats = uncachedStats;
    m_entries[row].uncachedSamples = uncachedSamples;
    m_entries[row].uncachedPassSamples = uncachedPassSamples;
    emit dataChanged(index(row, 0), index(row, ColumnCount - 1),
        {Qt::DisplayRole, Qt::UserRole, Qt::ForegroundRole, HasSamplesRole, HasUncachedSamplesRole, UncachedValueRole});
    emit resolverChanged(m_entries[row]);
}

void ResolverModel::updateStatus(const QString& id, ResolverStatus status)
{
    const int row = rowForId(id);
    if (row < 0) {
        return;
    }

    m_entries[row].status = status;
    emit dataChanged(index(row, StatusColumn), index(row, StatusColumn),
        {Qt::DisplayRole, Qt::UserRole, Qt::ForegroundRole});
    emit resolverChanged(m_entries[row]);
}

void ResolverModel::setResolverEnabled(const QString& id, bool enabled)
{
    const int row = rowForId(id);
    if (row < 0) {
        return;
    }

    m_entries[row].enabled = enabled;
    emit dataChanged(index(row, 0), index(row, ColumnCount - 1));
    emit resolverChanged(m_entries[row]);
}

void ResolverModel::setAllEnabled(bool enabled)
{
    if (m_entries.isEmpty()) {
        return;
    }
    for (ResolverEntry& entry : m_entries) {
        entry.enabled = enabled;
    }
    emit dataChanged(index(0, 0), index(m_entries.size() - 1, ColumnCount - 1));
}

void ResolverModel::setPinned(const QString& id, bool pinned)
{
    const int row = rowForId(id);
    if (row < 0) {
        return;
    }
    m_entries[row].pinned = pinned;
    emit dataChanged(index(row, 0), index(row, ColumnCount - 1));
}

bool ResolverModel::hasUncachedResults() const
{
    return std::any_of(m_entries.cbegin(), m_entries.cend(), [](const ResolverEntry& entry) {
        return entry.uncachedStats.totalCount > 0;
    });
}

void ResolverModel::resetRuntimeState()
{
    if (m_entries.isEmpty()) {
        return;
    }

    for (ResolverEntry& entry : m_entries) {
        entry.stats = {};
        entry.status = ResolverStatus::Idle;
        entry.dnssecAuthenticatedDataSeen = false;
        entry.samples.clear();
        entry.passSamples.clear();
        entry.uncachedStats = {};
        entry.uncachedSamples.clear();
        entry.uncachedPassSamples.clear();
    }
    emit dataChanged(index(0, 0), index(m_entries.size() - 1, ColumnCount - 1));
}

void ResolverModel::resetRuntimeState(const QString& id)
{
    const int row = rowForId(id);
    if (row < 0) {
        return;
    }

    m_entries[row].stats = {};
    m_entries[row].status = ResolverStatus::Idle;
    m_entries[row].dnssecAuthenticatedDataSeen = false;
    m_entries[row].samples.clear();
    m_entries[row].passSamples.clear();
    m_entries[row].uncachedStats = {};
    m_entries[row].uncachedSamples.clear();
    m_entries[row].uncachedPassSamples.clear();
    emit dataChanged(index(row, 0), index(row, ColumnCount - 1));
    emit resolverChanged(m_entries[row]);
}

QList<ResolverEntry> ResolverModel::entries() const
{
    return m_entries;
}

ResolverEntry* ResolverModel::findMutable(const QString& id)
{
    for (ResolverEntry& entry : m_entries) {
        if (entry.id == id) {
            return &entry;
        }
    }
    return nullptr;
}

const ResolverEntry* ResolverModel::find(const QString& id) const
{
    for (const ResolverEntry& entry : m_entries) {
        if (entry.id == id) {
            return &entry;
        }
    }
    return nullptr;
}

QString ResolverModel::makeId(const ResolverEntry& entry)
{
    return QStringLiteral("%1|%2|%3").arg(protocolToString(entry.protocol), entry.address).arg(entry.port);
}

int ResolverModel::rowForId(const QString& id) const
{
    for (int i = 0; i < m_entries.size(); ++i) {
        if (m_entries.at(i).id == id) {
            return i;
        }
    }
    return -1;
}

QVariant ResolverModel::statData(const ResolverEntry& entry, Column column, int role) const
{
    const Statistics& stats = entry.stats;
    const Statistics& uncachedStats = entry.uncachedStats;
    if (stats.totalCount == 0) {
        return role == Qt::DisplayRole ? QStringLiteral("-") : QVariant();
    }

    const QLocale locale;
    if (stats.successCount == 0) {
        switch (column) {
        case MedianColumn:
        case P90Column:
        case MeanColumn:
        case StddevColumn:
        case MinColumn:
        case MaxColumn:
            return role == Qt::DisplayRole ? QStringLiteral("-") : QVariant();
        case LossColumn:
            return locale.toString(stats.lossPercent, 'f', 1);
        default:
            return {};
        }
    }

    auto formatValue = [&locale](const Statistics& source, Column statColumn) {
        if (source.totalCount == 0) {
            return QStringLiteral("-");
        }
        if (source.successCount == 0 && statColumn != LossColumn) {
            return QStringLiteral("-");
        }
        switch (statColumn) {
        case MedianColumn:
            return locale.toString(source.medianMs, 'f', 1);
        case P90Column:
            return locale.toString(source.p90Ms, 'f', 1);
        case MeanColumn:
            return locale.toString(source.meanMs, 'f', 1);
        case StddevColumn:
            return locale.toString(source.stddevMs, 'f', 1);
        case MinColumn:
            return locale.toString(source.minMs, 'f', 1);
        case MaxColumn:
            return locale.toString(source.maxMs, 'f', 1);
        case LossColumn:
            return locale.toString(source.lossPercent, 'f', 1);
        default:
            return QString();
        }
    };

    if (role == Qt::DisplayRole && uncachedStats.totalCount > 0) {
        return QStringLiteral("%1 / %2").arg(formatValue(stats, column), formatValue(uncachedStats, column));
    }

    switch (column) {
    case MedianColumn:
        return locale.toString(stats.medianMs, 'f', 1);
    case P90Column:
        return locale.toString(stats.p90Ms, 'f', 1);
    case MeanColumn:
        return locale.toString(stats.meanMs, 'f', 1);
    case StddevColumn:
        return locale.toString(stats.stddevMs, 'f', 1);
    case MinColumn:
        return stats.successCount == 0 ? QStringLiteral("-") : locale.toString(stats.minMs, 'f', 1);
    case MaxColumn:
        return stats.successCount == 0 ? QStringLiteral("-") : locale.toString(stats.maxMs, 'f', 1);
    case LossColumn:
        return locale.toString(stats.lossPercent, 'f', 1);
    default:
        return {};
    }
}
