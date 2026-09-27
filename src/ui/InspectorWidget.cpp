#include "ui/InspectorWidget.h"
#include "benchmark/DohResolver.h"
#include "benchmark/DotResolver.h"
#include "benchmark/UdpResolver.h"
#include "session/SessionStore.h"
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDateTime>
#include <QFormLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QSet>
#include <QSpinBox>
#include <QSplitter>
#include <QTableWidget>
#include <QTimer>
#include <QTreeWidget>
#include <QUrl>
#include <QVBoxLayout>
#include <QtEndian>

namespace {
DnsPacket::Response parsed(const QJsonObject& row, const QJsonObject& config)
{
    const auto packet = QByteArray::fromBase64(row["packet"].toString().toLatin1());
    const auto id = packet.size() >= 2 ? qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(packet.constData())) : 0;
    return DnsPacket::parseResponse(packet, id, config["domain"].toString(), config["queryType"].toInt(1));
}
QString outcomeText(const QJsonObject& row, const DnsPacket::Response& response)
{
    if (response.valid)
        return response.flags & 0x0200 ? QStringLiteral("Truncated") : response.status();
    const auto outcome = row["outcome"].toString();
    if (outcome == "timeout")
        return "Timeout";
    if (outcome == "cancelled")
        return "Cancelled";
    if (outcome == "malformed")
        return "Malformed response";
    return "Transport error";
}
}

InspectorWidget::InspectorWidget(QWidget* parent)
    : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(16, 12, 16, 12);
    auto* title = new QLabel(tr("Inspect a domain"), this);
    QFont titleFont = title->font();
    titleFont.setPointSize(titleFont.pointSize() + 4);
    titleFont.setBold(true);
    title->setFont(titleFont);
    layout->addWidget(title);
    auto* help = new QLabel(
        tr("Compare DNS answers from your network. Select resolvers, run a query, then select a response to inspect its records."), this);
    help->setWordWrap(true);
    layout->addWidget(help);
    auto* query = new QHBoxLayout;
    m_domain = new QLineEdit(this);
    m_domain->setObjectName("inspectDomain");
    m_domain->setPlaceholderText("example.com");
    m_domain->setClearButtonEnabled(true);
    m_domain->setAccessibleName(tr("Domain name"));
    m_type = new QComboBox(this);
    m_type->setObjectName("inspectType");
    m_type->setAccessibleName(tr("DNS record type"));
    for (int type : { 1, 28, 5, 15, 16, 2, 6, 12, 33, 257, 65, 64, 43, 48 })
        m_type->addItem(DnsPacket::typeName(type), type);
    m_timeout = new QSpinBox(this);
    m_timeout->setRange(100, 30000);
    m_timeout->setValue(5000);
    m_timeout->setSuffix(" ms");
    m_timeout->setAccessibleName(tr("Query timeout"));
    m_run = new QPushButton(tr("Inspect"), this);
    m_run->setObjectName("inspectRun");
    m_run->setMinimumWidth(100);
    query->addWidget(new QLabel(tr("Domain"), this));
    query->addWidget(m_domain, 1);
    query->addWidget(m_type);
    query->addWidget(new QLabel(tr("Timeout"), this));
    query->addWidget(m_timeout);
    query->addWidget(m_run);
    layout->addLayout(query);
    auto* splitter = new QSplitter(this);
    auto* left = new QWidget(splitter);
    auto* selectors = new QVBoxLayout(left);
    selectors->setContentsMargins(0, 0, 8, 0);
    selectors->addWidget(new QLabel(tr("Resolvers"), left));
    auto* search = new QLineEdit(left);
    search->setPlaceholderText(tr("Find resolver…"));
    search->setClearButtonEnabled(true);
    selectors->addWidget(search);
    m_resolvers = new QListWidget(left);
    m_resolvers->setObjectName("inspectResolvers");
    m_resolvers->setMinimumWidth(220);
    selectors->addWidget(m_resolvers, 1);
    auto* selection = new QHBoxLayout;
    auto* all = new QPushButton(tr("All visible"), left);
    auto* none = new QPushButton(tr("None"), left);
    m_add = new QPushButton(tr("Add…"), left);
    selection->addWidget(all);
    selection->addWidget(none);
    selection->addWidget(m_add);
    selectors->addLayout(selection);
    auto* right = new QSplitter(Qt::Vertical, splitter);
    m_results = new QTableWidget(0, 6, right);
    m_results->setObjectName("inspectResults");
    m_results->setHorizontalHeaderLabels(
        { tr("Resolver"), tr("Transport"), tr("Outcome"), tr("Total ms"), tr("Answers"), tr("Comparison") });
    m_results->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_results->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_results->setSelectionMode(QAbstractItemView::SingleSelection);
    m_results->verticalHeader()->hide();
    m_results->setAlternatingRowColors(true);
    m_results->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_results->horizontalHeader()->setStretchLastSection(true);
    auto* details = new QWidget(right);
    auto* detailLayout = new QVBoxLayout(details);
    detailLayout->setContentsMargins(0, 6, 0, 0);
    m_responseInfo = new QLabel(tr("Select a response to see its DNS records and flags."), details);
    m_responseInfo->setWordWrap(true);
    m_responseInfo->setTextFormat(Qt::PlainText);
    m_responseInfo->setTextInteractionFlags(Qt::TextSelectableByMouse);
    detailLayout->addWidget(m_responseInfo);
    m_records = new QTreeWidget(details);
    m_records->setObjectName("inspectRecords");
    m_records->setColumnCount(5);
    m_records->setHeaderLabels({ tr("Section"), tr("Name"), tr("Type"), tr("TTL (s)"), tr("Value") });
    m_records->setRootIsDecorated(false);
    m_records->setAlternatingRowColors(true);
    m_records->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_records->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_records->header()->setStretchLastSection(true);
    detailLayout->addWidget(m_records, 1);
    auto* copyRecords = new QAction(tr("Copy selected records"), m_records);
    copyRecords->setShortcut(QKeySequence::Copy);
    copyRecords->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    m_records->addAction(copyRecords);
    m_records->setContextMenuPolicy(Qt::ActionsContextMenu);
    connect(copyRecords, &QAction::triggered, this, [this]() {
        QStringList lines;
        for (const auto* item : m_records->selectedItems()) {
            QStringList cells;
            for (int i = 0; i < 5; ++i)
                cells << item->text(i);
            lines << cells.join('\t');
        }
        if (!lines.isEmpty())
            QApplication::clipboard()->setText(lines.join('\n'));
    });
    right->setStretchFactor(0, 1);
    right->setStretchFactor(1, 2);
    splitter->setStretchFactor(0, 0);
    splitter->setStretchFactor(1, 1);
    splitter->setSizes({ 260, 900 });
    layout->addWidget(splitter, 1);
    m_status = new QLabel(tr("Sessions are saved locally in History. Total time includes connection setup and any TCP fallback."), this);
    m_status->setWordWrap(true);
    m_status->setTextFormat(Qt::PlainText);
    layout->addWidget(m_status);
    connect(m_run, &QPushButton::clicked, this, [this] {
        if (m_running)
            stop();
        else
            start();
    });
    connect(m_domain, &QLineEdit::returnPressed, this, [this] {
        if (!m_running)
            start();
    });
    connect(m_add, &QPushButton::clicked, this, &InspectorWidget::addResolverRequested);
    connect(m_results, &QTableWidget::itemSelectionChanged, this, &InspectorWidget::showResponse);
    connect(search, &QLineEdit::textChanged, this, [this](const QString& text) {
        for (int i = 0; i < m_resolvers->count(); ++i)
            m_resolvers->item(i)->setHidden(!m_resolvers->item(i)->text().contains(text, Qt::CaseInsensitive));
    });
    connect(all, &QPushButton::clicked, this, [this] {
        if (!m_running)
            for (int i = 0; i < m_resolvers->count(); ++i)
                if (!m_resolvers->item(i)->isHidden())
                    m_resolvers->item(i)->setCheckState(Qt::Checked);
    });
    connect(none, &QPushButton::clicked, this, [this] {
        if (!m_running)
            for (int i = 0; i < m_resolvers->count(); ++i)
                m_resolvers->item(i)->setCheckState(Qt::Unchecked);
    });
}
InspectorWidget::~InspectorWidget() { shutdown(); }
void InspectorWidget::shutdown()
{
    if (m_closing)
        return;
    m_closing = true;
    if (m_active) {
        m_active->cancel();
        auto results = m_session["results"].toArray();
        results.append(QJsonObject { { "resolver", SessionStore::resolverToJson(m_queue[m_next - 1], false) },
            { "elapsedMs", m_elapsed.nsecsElapsed() / 1'000'000.0 }, { "outcome", "cancelled" },
            { "timestamp", QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs) }, { "error", "Application closed during query" } });
        m_session["results"] = results;
        delete m_active;
        m_active = nullptr;
    }
    if (m_running) {
        m_running = false;
        m_session["complete"] = false;
        m_session["finishedAt"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
        QString error;
        if (!SessionStore::save(m_session, &error))
            qWarning("Could not save partial inspection: %s", qPrintable(error));
    }
}
void InspectorWidget::setBenchmarkRunning(bool running)
{
    m_benchmarkRunning = running;
    m_run->setEnabled(!running);
    if (running)
        m_status->setText(tr("Benchmark running. Inspection is available when it finishes."));
    else if (!m_running)
        m_status->setText(tr("Ready. Sessions are saved locally in History."));
}
void InspectorWidget::setResolvers(const QList<ResolverEntry>& entries)
{
    if (m_running)
        return;
    QSet<QString> checked;
    bool fresh = m_entries.isEmpty();
    for (int i = 0; i < m_resolvers->count(); ++i)
        if (m_resolvers->item(i)->checkState() == Qt::Checked)
            checked.insert(m_resolvers->item(i)->data(Qt::UserRole).toString());
    m_entries = entries;
    m_resolvers->clear();
    int defaults = 0;
    for (const auto& e : entries) {
        auto* item = new QListWidgetItem(
            QStringLiteral("%1\n%2 · %3:%4").arg(e.effectiveName(), protocolToString(e.protocol), e.address).arg(e.port), m_resolvers);
        item->setData(Qt::UserRole, e.id);
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        bool selected = fresh ? (e.systemResolver || (e.protocol == ResolverProtocol::IPv4 && defaults++ < 2)) : checked.contains(e.id);
        item->setCheckState(selected ? Qt::Checked : Qt::Unchecked);
    }
}
void InspectorWidget::start()
{
    if (m_running || m_benchmarkRunning || m_closing)
        return;
    QString domain = m_domain->text().trimmed();
    if (domain.endsWith('.'))
        domain.chop(1);
    domain = QString::fromLatin1(QUrl::toAce(domain)).toLower();
    const int type = m_type->currentData().toInt();
    if (DnsPacket::buildQuery(domain, 1, type).isEmpty()) {
        m_status->setText(tr("Enter a valid DNS name. For PTR, enter an in-addr.arpa or ip6.arpa name."));
        m_domain->setFocus();
        return;
    }
    m_queue.clear();
    for (int i = 0; i < m_resolvers->count(); ++i)
        if (m_resolvers->item(i)->checkState() == Qt::Checked) {
            const auto id = m_resolvers->item(i)->data(Qt::UserRole).toString();
            for (const auto& e : m_entries)
                if (e.id == id) {
                    m_queue << e;
                    break;
                }
        }
    if (m_queue.isEmpty()) {
        m_status->setText(tr("Select at least one resolver."));
        return;
    }
    QJsonArray requested;
    for (const auto& e : m_queue)
        requested.append(SessionStore::resolverToJson(e, false));
    m_session = SessionStore::create("inspect", domain + " · " + DnsPacket::typeName(type),
        { { "domain", domain }, { "queryType", type }, { "timeoutMs", m_timeout->value() }, { "tcpFallback", true },
            { "resolvers", requested } });
    m_running = true;
    m_stopping = false;
    m_next = 0;
    m_run->setText(tr("Stop"));
    m_domain->setEnabled(false);
    m_type->setEnabled(false);
    m_timeout->setEnabled(false);
    m_resolvers->setEnabled(false);
    m_add->setEnabled(false);
    m_results->setRowCount(0);
    m_records->clear();
    emit runningChanged(true);
    queryNext();
}
void InspectorWidget::stop()
{
    if (!m_running)
        return;
    m_stopping = true;
    if (m_active)
        m_active->cancel();
    else
        finish();
}
void InspectorWidget::queryNext()
{
    if (!m_running || m_closing)
        return;
    if (m_stopping || m_next >= m_queue.size()) {
        finish();
        return;
    }
    const auto entry = m_queue[m_next++];
    const auto config = m_session["config"].toObject();
    switch (entry.protocol) {
    case ResolverProtocol::IPv4:
    case ResolverProtocol::IPv6:
        m_active = new UdpResolver(entry, config["timeoutMs"].toInt(), this);
        break;
    case ResolverProtocol::DoT:
        m_active = new DotResolver(entry, config["timeoutMs"].toInt(), this);
        break;
    case ResolverProtocol::DoH:
        m_active = new DohResolver(entry, config["timeoutMs"].toInt(), this);
        break;
    }
    m_active->setQueryType(config["queryType"].toInt());
    m_status->setText(tr("Querying %1 (%2/%3)…").arg(entry.effectiveName()).arg(m_next).arg(m_queue.size()));
    m_elapsed.start();
    m_active->query(config["domain"].toString(), [this, entry](double, bool) {
        if (m_closing)
            return;
        QJsonObject result { { "resolver", SessionStore::resolverToJson(entry, false) },
            { "elapsedMs", m_elapsed.nsecsElapsed() / 1'000'000.0 },
            { "timestamp", QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs) }, { "outcome", m_active->lastOutcome() },
            { "error", m_active->lastErrorString() }, { "packet", QString::fromLatin1(m_active->lastResponsePacket().toBase64()) },
            { "transport", m_active->lastQueryTransport().isEmpty() ? protocolToString(entry.protocol) : m_active->lastQueryTransport() } };
        auto results = m_session["results"].toArray();
        results.append(result);
        m_session["results"] = results;
        m_active->deleteLater();
        m_active = nullptr;
        render();
        QTimer::singleShot(0, this, &InspectorWidget::queryNext);
    });
}
void InspectorWidget::finish()
{
    if (!m_running)
        return;
    m_running = false;
    m_session["complete"] = !m_stopping;
    m_session["finishedAt"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);

    m_run->setText(tr("Inspect"));
    m_domain->setEnabled(true);
    m_type->setEnabled(true);
    m_timeout->setEnabled(true);
    m_resolvers->setEnabled(true);
    m_add->setEnabled(true);
    QString error;
    const bool saved = SessionStore::save(m_session, &error);
    emit runningChanged(false);
    m_status->setText(saved
            ? tr("%1 Saved in History. Answer differences can be expected; they do not establish which resolver is correct.")
                  .arg(m_stopping ? tr("Stopped.") : tr("Complete."))
            : tr("Could not save session: %1").arg(error));
    if (saved)
        emit sessionSaved();
}
void InspectorWidget::render()
{
    const int selected = m_results->currentRow();
    const auto rows = m_session["results"].toArray();
    const auto config = m_session["config"].toObject();
    m_results->setRowCount(rows.size());
    QString baseline;
    bool hasBaseline = false;
    for (int i = 0; i < rows.size(); ++i) {
        const auto row = rows[i].toObject();
        const auto response = parsed(row, config);
        const auto entry = SessionStore::resolverFromJson(row["resolver"].toObject());
        int answers = 0;
        for (const auto& r : response.records)
            if (r.section == "Answer")
                ++answers;
        QString comparison = "—";
        if (response.valid && !(response.flags & 0x0200)) {
            if (!hasBaseline) {
                baseline = response.answerKey();
                hasBaseline = true;
                comparison = tr("Reference answer");
            } else
                comparison = response.answerKey() == baseline ? tr("Same as reference") : tr("Different answer");
        }
        const QStringList cells { entry.effectiveName(), row["transport"].toString(), outcomeText(row, response),
            QString::number(row["elapsedMs"].toDouble(), 'f', 3), response.valid ? QString::number(answers) : "—", comparison };
        for (int col = 0; col < cells.size(); ++col) {
            auto* item = new QTableWidgetItem(cells[col]);
            item->setToolTip(col == 0 ? QStringLiteral("%1:%2").arg(entry.address).arg(entry.port) : cells[col]);
            m_results->setItem(i, col, item);
        }
    }
    if (!rows.isEmpty())
        m_results->selectRow(selected >= 0 && selected < rows.size() ? selected : 0);
    showResponse();
}
void InspectorWidget::showResponse()
{
    m_records->clear();
    const int index = m_results->currentRow();
    const auto rows = m_session["results"].toArray();
    if (index < 0 || index >= rows.size())
        return;
    const auto row = rows[index].toObject();
    const auto r = parsed(row, m_session["config"].toObject());
    const auto size = QByteArray::fromBase64(row["packet"].toString().toLatin1()).size();
    QString info = QStringLiteral("%1 · %2 bytes · Flags: %3\n%4")
                       .arg(outcomeText(row, r))
                       .arg(size)
                       .arg(r.flagText().isEmpty() ? "none" : r.flagText(), row["error"].toString());
    if (r.flags & 0x0020)
        info += tr("\nAD was asserted by this resolver; this is not independent DNSSEC validation.");
    if (!r.extendedErrors.isEmpty())
        info += '\n' + r.extendedErrors.join('\n');
    m_responseInfo->setText(info.trimmed());
    if (!r.valid)
        return;
    for (const auto& record : r.records) {
        auto* item = new QTreeWidgetItem(m_records,
            { record.section, record.name, DnsPacket::typeName(record.type), record.type == 41 ? "—" : QString::number(record.ttl),
                record.value });
        item->setToolTip(4, record.value);
    }
}
void InspectorWidget::openSession(const QJsonObject& session)
{
    if (m_running)
        return;
    m_session = session;
    const auto config = session["config"].toObject();
    m_domain->setText(config["domain"].toString());
    const int type = config["queryType"].toInt();
    if (m_type->findData(type) < 0)
        m_type->addItem(DnsPacket::typeName(type), type);
    m_type->setCurrentIndex(m_type->findData(type));
    m_timeout->setValue(config["timeoutMs"].toInt(5000));
    QList<ResolverEntry> entries;
    for (const auto& v : config["resolvers"].toArray())
        entries << SessionStore::resolverFromJson(v.toObject());
    if (entries.isEmpty())
        for (const auto& v : session["results"].toArray())
            entries << SessionStore::resolverFromJson(v.toObject()["resolver"].toObject());
    setResolvers(entries);
    for (int i = 0; i < m_resolvers->count(); ++i)
        m_resolvers->item(i)->setCheckState(Qt::Checked);
    render();
    m_status->setText(tr("Saved session: %1 · %2. Inspect repeats these settings as a new session.")
            .arg(session["label"].toString(), session["startedAt"].toString()));
}
