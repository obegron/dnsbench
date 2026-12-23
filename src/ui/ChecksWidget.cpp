#include "ui/ChecksWidget.h"
#include "benchmark/DohResolver.h"
#include "benchmark/DotResolver.h"
#include "benchmark/UdpResolver.h"
#include "checks/ResolverChecks.h"
#include "model/ResolverImport.h"
#include "session/SessionStore.h"
#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QHeaderView>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRandomGenerator>
#include <QSet>
#include <QSpinBox>
#include <QSplitter>
#include <QTableWidget>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>

ChecksWidget::ChecksWidget(QWidget* parent)
    : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(16, 12, 16, 12);
    auto* title = new QLabel(tr("Check resolver behavior"), this);
    auto font = title->font();
    font.setPointSize(font.pointSize() + 4);
    font.setBold(true);
    title->setFont(font);
    layout->addWidget(title);
    auto* help
        = new QLabel(tr("See how each resolver treats forged, missing and private answers. Select a row for the explanation and evidence. "
                        "Inconclusive means there was not enough evidence, for example after a timeout."),
            this);
    help->setWordWrap(true);
    layout->addWidget(help);
    m_options = new QWidget(this);
    auto* options = new QVBoxLayout(m_options);
    options->setContentsMargins(0, 0, 0, 0);
    auto* checks = new QHBoxLayout;
    m_dnssec = new QCheckBox(tr("DNSSEC validation"), this);
    m_dnssec->setObjectName("checkDnssec");
    m_dnssec->setChecked(true);
    m_nxdomain = new QCheckBox(tr("NXDOMAIN handling"), this);
    m_nxdomain->setObjectName("checkNxdomain");
    m_nxdomain->setChecked(true);
    m_rebinding = new QCheckBox(tr("Private-address filtering"), this);
    m_rebinding->setObjectName("checkRebinding");
    m_rebinding->setChecked(true);
    m_rebinding->setToolTip(tr("Checks private and loopback DNS answers over A and AAAA. This measures one layer of rebinding protection, "
                               "not browser vulnerability."));
    checks->addWidget(m_dnssec);
    checks->addWidget(m_nxdomain);
    checks->addWidget(m_rebinding);
    checks->addStretch();
    checks->addWidget(new QLabel(tr("Timeout / query"), this));
    m_timeout = new QSpinBox(this);
    m_timeout->setRange(100, 30000);
    m_timeout->setValue(3000);
    m_timeout->setSuffix(" ms");
    m_timeout->setAccessibleName(tr("Timeout per query"));
    checks->addWidget(m_timeout);
    options->addLayout(checks);
    auto* filter = new QHBoxLayout;
    m_filtering = new QCheckBox(tr("Filtering expectation"), this);
    m_filtering->setObjectName("checkFiltering");
    m_filterDomain = new QLineEdit("malware.testcategory.com", this);
    m_filterDomain->setObjectName("checkFilterDomain");
    m_filterDomain->setAccessibleName(tr("Filtering test domain"));
    m_filterDomain->setToolTip(tr(
        "Harmless Cloudflare category test domain, or enter a known existing domain from your own policy. Lists vary between providers."));
    m_expectation = new QComboBox(this);
    m_expectation->setObjectName("checkFilterExpectation");
    m_expectation->setAccessibleName(tr("Expected filtering result"));
    m_expectation->addItem(tr("Expect blocked"), "block");
    m_expectation->addItem(tr("Expect allowed"), "allow");
    m_filterDomain->setEnabled(false);
    m_expectation->setEnabled(false);
    connect(m_filtering, &QCheckBox::toggled, m_filterDomain, &QWidget::setEnabled);
    connect(m_filtering, &QCheckBox::toggled, m_expectation, &QWidget::setEnabled);
    filter->addWidget(m_filtering);
    filter->addWidget(m_filterDomain, 1);
    filter->addWidget(m_expectation);
    options->addLayout(filter);
    layout->addWidget(m_options);
    auto* actions = new QHBoxLayout;
    m_run = new QPushButton(tr("Run checks"), this);
    m_run->setObjectName("checksRun");
    m_run->setToolTip(tr("Check the ticked resolvers (F5)"));
    actions->addWidget(m_run);
    auto* all = new QPushButton(tr("Select all"), this);
    actions->addWidget(all);
    auto* none = new QPushButton(tr("Select none"), this);
    actions->addWidget(none);
    actions->addStretch();
    layout->addLayout(actions);
    auto* split = new QSplitter(Qt::Vertical, this);
    m_table = new QTableWidget(0, 5, split);
    m_table->setObjectName("checksResults");
    m_table->setHorizontalHeaderLabels({ tr("Resolver"), tr("DNSSEC"), tr("NXDOMAIN"), tr("Private addresses"), tr("Filtering") });
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->verticalHeader()->hide();
    m_table->setAlternatingRowColors(true);
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_evidence = new QPlainTextEdit(split);
    m_evidence->setReadOnly(true);
    m_evidence->setObjectName("checksEvidence");
    m_evidence->setPlainText(ResolverChecks::sources());
    split->setStretchFactor(0, 3);
    split->setStretchFactor(1, 2);
    layout->addWidget(split, 1);
    m_status = new QLabel(tr("DNS queries only. No returned addresses are contacted. Tests are saved locally in History."), this);
    m_status->setTextFormat(Qt::PlainText);
    m_status->setWordWrap(true);
    layout->addWidget(m_status);
    connect(m_run, &QPushButton::clicked, this, [this] {
        if (m_running)
            stop();
        else
            start();
    });
    connect(all, &QPushButton::clicked, this, [this] {
        if (!m_running)
            for (int i = 0; i < m_table->rowCount(); ++i)
                m_table->item(i, 0)->setCheckState(Qt::Checked);
    });
    connect(none, &QPushButton::clicked, this, [this] {
        if (!m_running)
            for (int i = 0; i < m_table->rowCount(); ++i)
                m_table->item(i, 0)->setCheckState(Qt::Unchecked);
    });
    connect(m_table, &QTableWidget::currentCellChanged, this, [this](int, int, int, int) { showEvidence(); });
}
ChecksWidget::~ChecksWidget() { shutdown(); }
void ChecksWidget::setOtherTestRunning(bool running)
{
    m_otherRunning = running;
    m_run->setEnabled(!running);
    m_status->setText(
        running ? tr("Another test is running. Checks will be available when it finishes.") : tr("Ready. Results are saved in History."));
}
void ChecksWidget::setResolvers(const QList<ResolverEntry>& entries)
{
    if (m_running)
        return;
    QSet<QString> checked;
    if (m_resolvers.isEmpty()) {
        int defaults = 0;
        for (const auto& e : entries)
            if (e.systemResolver || (e.protocol == ResolverProtocol::IPv4 && defaults++ < 2))
                checked.insert(e.id);
    }
    for (int i = 0; i < m_table->rowCount(); ++i)
        if (m_table->item(i, 0)->checkState() == Qt::Checked)
            checked.insert(m_table->item(i, 0)->data(Qt::UserRole).toString());
    populate(entries, checked);
}
void ChecksWidget::populate(const QList<ResolverEntry>& catalog, const QSet<QString>& checked)
{
    m_resolvers = catalog;
    QSet<QString> known;
    for (const auto& e : catalog)
        known.insert(e.id);
    for (const auto& e : m_sessionEntries)
        if (!known.contains(e.id)) {
            known.insert(e.id);
            m_resolvers << e;
        }
    m_table->setRowCount(0);
    for (const auto& e : m_resolvers) {
        const int row = m_table->rowCount();
        m_table->insertRow(row);
        auto* item = new QTableWidgetItem(
            QStringLiteral("%1 · %2 · %3").arg(e.effectiveName(), protocolToString(e.protocol), ResolverImport::displayEndpoint(e)));
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setData(Qt::UserRole, e.id);
        item->setCheckState(checked.contains(e.id) ? Qt::Checked : Qt::Unchecked);
        m_table->setItem(row, 0, item);
        for (int c = 1; c < 5; ++c)
            m_table->setItem(row, c, new QTableWidgetItem("—"));
    }
    render();
}
void ChecksWidget::start()
{
    if (m_running || m_otherRunning || m_closing)
        return;
    const auto nonce = QStringLiteral("%1").arg(QRandomGenerator::global()->generate(), 8, 16, QLatin1Char('0'));
    const auto domain = QString::fromLatin1(QUrl::toAce(m_filterDomain->text().trimmed())).toLower();
    QJsonObject config { { "suiteVersion", 1 }, { "dnssec", m_dnssec->isChecked() }, { "nxdomain", m_nxdomain->isChecked() },
        { "rebinding", m_rebinding->isChecked() }, { "filtering", m_filtering->isChecked() }, { "filterDomain", domain },
        { "filterExpectation", m_expectation->currentData().toString() }, { "timeoutMs", m_timeout->value() }, { "nonce", nonce } };
    QString error;
    if (!ResolverChecks::validateConfig(config, &error)) {
        m_status->setText(error);
        return;
    }
    m_queue.clear();
    QJsonArray requested, results;
    for (int i = 0; i < m_table->rowCount(); ++i) {
        if (m_table->item(i, 0)->checkState() != Qt::Checked)
            continue;
        const auto id = m_table->item(i, 0)->data(Qt::UserRole).toString();
        for (const auto& e : m_resolvers)
            if (e.id == id) {
                m_queue << e;
                const auto resolver = SessionStore::resolverToJson(e, false);
                requested.append(resolver);
                results.append(QJsonObject { { "resolver", resolver }, { "observations", QJsonArray() } });
                break;
            }
    }
    if (m_queue.isEmpty()) {
        m_status->setText(tr("Select at least one resolver."));
        return;
    }
    config["resolvers"] = requested;
    m_probes = ResolverChecks::probes(config, nonce);
    m_session = SessionStore::create("checks", tr("Resolver checks · %1 resolvers").arg(m_queue.size()), config);
    m_session["results"] = results;
    m_next = 0;
    m_running = true;
    m_stopping = false;
    m_options->setEnabled(false);
    m_run->setText(tr("Stop"));
    for (int i = 0; i < m_table->rowCount(); ++i)
        m_table->item(i, 0)->setFlags(m_table->item(i, 0)->flags() & ~Qt::ItemIsUserCheckable);
    emit runningChanged(true);
    render();
    queryNext();
}
void ChecksWidget::queryNext()
{
    if (!m_running || m_closing)
        return;
    if (m_stopping || m_next >= m_queue.size() * m_probes.size()) {
        finish();
        return;
    }
    const auto entry = m_queue[m_next / m_probes.size()];
    const auto query = m_probes[m_next % m_probes.size()].toObject();
    ++m_next;
    const int timeout = m_session["config"].toObject()["timeoutMs"].toInt();
    switch (entry.protocol) {
    case ResolverProtocol::IPv4:
    case ResolverProtocol::IPv6:
        m_active = new UdpResolver(entry, timeout, this);
        break;
    case ResolverProtocol::DoT:
        m_active = new DotResolver(entry, timeout, this);
        break;
    case ResolverProtocol::DoH:
        m_active = new DohResolver(entry, timeout, this);
        break;
    }
    m_active->setQueryType(query["queryType"].toInt());
    m_active->setCheckingDisabled(query["checkingDisabled"].toBool());
    m_status->setText(
        tr("%1/%2 · %3 · %4").arg(m_next).arg(m_queue.size() * m_probes.size()).arg(entry.effectiveName(), query["domain"].toString()));
    m_elapsed.start();
    m_active->query(query["domain"].toString(), [this](double, bool) {
        if (m_closing)
            return;
        recordResult();
        m_active->deleteLater();
        m_active = nullptr;
        render();
        const auto sessionId = m_session["id"];
        QTimer::singleShot(30, this, [this, sessionId] {
            if (m_session["id"] == sessionId)
                queryNext();
        });
    });
}
void ChecksWidget::recordResult(bool closing)
{
    auto results = m_session["results"].toArray();
    const int index = (m_next - 1) / m_probes.size();
    auto row = results[index].toObject();
    auto observations = row["observations"].toArray();
    observations.append(QJsonObject { { "probe", m_probes[(m_next - 1) % m_probes.size()] },
        { "timestamp", QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs) },
        { "elapsedMs", m_elapsed.nsecsElapsed() / 1'000'000.0 }, { "outcome", closing ? "cancelled" : m_active->lastOutcome() },
        { "error", closing ? "Application closed during query" : m_active->lastErrorString() },
        { "packet", closing ? QString() : QString::fromLatin1(m_active->lastResponsePacket().toBase64()) },
        { "transport", m_active->lastQueryTransport() } });
    row["observations"] = observations;
    results[index] = row;
    m_session["results"] = results;
}
void ChecksWidget::stop()
{
    if (!m_running)
        return;
    m_stopping = true;
    if (m_active)
        m_active->cancel();
    else
        finish();
}
void ChecksWidget::finish()
{
    if (!m_running)
        return;
    m_running = false;
    m_session["complete"] = !m_stopping;
    m_session["finishedAt"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    m_run->setText(tr("Run checks"));
    m_options->setEnabled(true);
    for (int i = 0; i < m_table->rowCount(); ++i)
        m_table->item(i, 0)->setFlags(m_table->item(i, 0)->flags() | Qt::ItemIsUserCheckable);
    QString error;
    const bool saved = SessionStore::save(m_session, &error);
    emit runningChanged(false);
    render();
    m_status->setText(saved ? tr("%1 Saved in History. Select a result for findings and the DNS evidence.")
                                  .arg(m_stopping ? tr("Stopped.") : tr("Complete."))
                            : tr("Could not save checks: %1").arg(error));
    if (saved)
        emit sessionSaved();
}
void ChecksWidget::shutdown()
{
    if (m_closing)
        return;
    m_closing = true;
    if (m_active) {
        m_active->cancel();
        recordResult(true);
        delete m_active;
        m_active = nullptr;
    }
    if (m_running) {
        m_running = false;
        m_session["complete"] = false;
        m_session["finishedAt"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
        QString error;
        if (!SessionStore::save(m_session, &error))
            qWarning("Could not save partial checks: %s", qPrintable(error));
    }
}
void ChecksWidget::render()
{
    const auto config = m_session["config"].toObject();
    const QStringList ids { "dnssec", "nxdomain", "rebinding", "filtering" };
    for (int row = 0; row < m_table->rowCount(); ++row)
        for (int col = 1; col < 5; ++col) {
            m_table->item(row, col)->setText("—");
            m_table->item(row, col)->setToolTip({ });
        }
    for (const auto& v : m_session["results"].toArray()) {
        const auto row = v.toObject();
        const auto entry = SessionStore::resolverFromJson(row["resolver"].toObject());
        for (int i = 0; i < m_table->rowCount(); ++i)
            if (m_table->item(i, 0)->data(Qt::UserRole).toString() == entry.id) {
                for (const auto& f : ResolverChecks::evaluate(config, row["observations"].toArray())) {
                    const int column = ids.indexOf(f.id) + 1;
                    auto* item = m_table->item(i, column);
                    item->setText(ResolverChecks::verdictLabel(f.id, f.verdict));
                    auto font = item->font();
                    font.setBold(f.verdict != "Inconclusive");
                    item->setFont(font);
                    item->setToolTip(f.summary);
                }
            }
    }
    if (m_table->currentRow() < 0 && m_table->rowCount())
        m_table->selectRow(0);
    showEvidence();
}
void ChecksWidget::showEvidence()
{
    const int selected = m_table->currentRow();
    if (selected < 0 || !m_table->item(selected, 0))
        return;
    const auto id = m_table->item(selected, 0)->data(Qt::UserRole).toString();
    for (const auto& v : m_session["results"].toArray()) {
        const auto row = v.toObject();
        const auto e = SessionStore::resolverFromJson(row["resolver"].toObject());
        if (e.id != id)
            continue;
        QString text = e.effectiveName() + "\n\n";
        for (const auto& finding : ResolverChecks::evaluate(m_session["config"].toObject(), row["observations"].toArray()))
            text += finding.name + " — " + ResolverChecks::verdictLabel(finding.id, finding.verdict) + "\n" + finding.summary + "\nEvidence: " + finding.evidenceIds.join(", ")
                + "\n\n";
        text += ResolverChecks::evidence(row["observations"].toArray()) + ResolverChecks::sources();
        m_evidence->setPlainText(text);
        return;
    }
    m_evidence->setPlainText(ResolverChecks::sources());
}
void ChecksWidget::openSession(const QJsonObject& session)
{
    if (m_running)
        return;
    const auto config = session["config"].toObject();
    QList<ResolverEntry> entries;
    for (const auto& r : config["resolvers"].toArray())
        entries << SessionStore::resolverFromJson(r.toObject());
    m_sessionEntries = entries;
    QSet<QString> selected;
    for (const auto& e : entries)
        selected.insert(e.id);
    m_session = session;
    populate(m_resolvers, selected);
    // Results may be far down the full resolver list; bring them into view.
    for (int i = 0; i < m_table->rowCount(); ++i)
        if (m_table->item(i, 0)->checkState() == Qt::Checked) {
            m_table->selectRow(i);
            break;
        }
    m_dnssec->setChecked(config["dnssec"].toBool());
    m_nxdomain->setChecked(config["nxdomain"].toBool());
    m_rebinding->setChecked(config["rebinding"].toBool());
    m_filtering->setChecked(config["filtering"].toBool());
    m_filterDomain->setText(config["filterDomain"].toString());
    m_expectation->setCurrentIndex(m_expectation->findData(config["filterExpectation"].toString()));
    m_timeout->setValue(config["timeoutMs"].toInt());
    render();
    m_status->setText(tr("Saved checks: %1 · %2. Run checks repeats the suite with fresh negative-test names.")
            .arg(session["label"].toString(), SessionStore::displayTime(session)));
}
