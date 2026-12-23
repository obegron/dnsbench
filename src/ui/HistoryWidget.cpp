#include "ui/HistoryWidget.h"
#include "session/SessionStore.h"
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSaveFile>
#include <QSignalBlocker>
#include <QSplitter>
#include <QTableWidget>
#include <QUuid>
#include <QVBoxLayout>

HistoryWidget::HistoryWidget(QWidget* parent)
    : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(16, 12, 16, 12);
    auto* title = new QLabel(tr("Session history"), this);
    QFont f = title->font();
    f.setPointSize(f.pointSize() + 4);
    f.setBold(true);
    title->setFont(f);
    layout->addWidget(title);
    auto* help = new QLabel(tr("Reopen an investigation, repeat its settings, or select two sessions to compare older → newer. Sessions "
                               "contain queried domains and resolver addresses."),
        this);
    help->setWordWrap(true);
    layout->addWidget(help);
    auto* controls = new QHBoxLayout;
    auto button = [&](const QString& text, auto action) {
        auto* b = new QPushButton(text, this);
        controls->addWidget(b);
        connect(b, &QPushButton::clicked, this, action);
        return b;
    };
    m_singleActions << button(tr("Open"), [this] {
        auto s = selectedSession();
        if (!s.isEmpty())
            emit openRequested(s, false);
    });
    m_singleActions << button(tr("Repeat test"), [this] {
        auto s = selectedSession();
        if (!s.isEmpty())
            emit openRequested(s, true);
    });
    m_compare = button(tr("Compare two"), [this] { compareSelected(); });
    m_compare->setToolTip(tr("Select two sessions with Ctrl or Shift, then compare older with newer."));
    m_singleActions << button(tr("Label / notes…"), [this] { editSession(); });
    m_delete = button(tr("Delete…"), [this] {
        const auto rows = m_table->selectionModel()->selectedRows();
        if (rows.isEmpty()) {
            m_status->setText(tr("Select sessions to delete."));
            return;
        }
        if (QMessageBox::question(this, tr("Delete sessions"), tr("Permanently delete %1 saved session(s)?").arg(rows.size()))
            != QMessageBox::Yes)
            return;
        int failed = 0;
        for (const auto& row : rows)
            if (!QFile::remove(m_table->item(row.row(), 0)->data(Qt::UserRole).toString()))
                ++failed;
        refresh();
        m_details->clear();
        if (failed)
            m_status->setText(tr("Could not delete %1 session(s).").arg(failed));
    });
    controls->addStretch();
    button(tr("Import…"), [this] { importSession(); });
    m_singleActions << button(tr("Export JSON…"), [this] { exportSession(false); });
    m_singleActions << button(tr("Export report…"), [this] { exportSession(true); });
    layout->addLayout(controls);
    auto* split = new QSplitter(Qt::Vertical, this);
    m_table = new QTableWidget(0, 5, split);
    m_table->setObjectName("sessionHistory");
    m_table->setHorizontalHeaderLabels({ tr("Started"), tr("Label"), tr("Kind"), tr("Status"), tr("Resolvers") });
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_table->verticalHeader()->hide();
    m_table->setAlternatingRowColors(true);
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_details = new QPlainTextEdit(split);
    m_details->setReadOnly(true);
    m_details->setPlaceholderText(tr("Select a session to view its settings and results."));
    split->setStretchFactor(0, 1);
    split->setStretchFactor(1, 1);
    layout->addWidget(split, 1);
    m_status = new QLabel(this);
    m_status->setWordWrap(true);
    m_status->setTextFormat(Qt::PlainText);
    layout->addWidget(m_status);
    connect(m_table, &QTableWidget::itemSelectionChanged, this, [this] {
        updateActions();
        if (m_table->selectionModel()->selectedRows().size() == 1)
            m_details->setPlainText(SessionStore::describe(selectedSession()));
    });
    connect(m_table, &QTableWidget::cellDoubleClicked, this, [this](int, int) {
        auto s = selectedSession();
        if (!s.isEmpty())
            emit openRequested(s, false);
    });
    refresh();
}
QStringList HistoryWidget::selectedPaths() const
{
    QStringList paths;
    for (const auto& row : m_table->selectionModel()->selectedRows())
        paths << m_table->item(row.row(), 0)->data(Qt::UserRole).toString();
    return paths;
}
void HistoryWidget::updateActions()
{
    const auto count = m_table->selectionModel()->selectedRows().size();
    for (auto* button : m_singleActions)
        button->setEnabled(count == 1);
    m_compare->setEnabled(count == 2);
    m_delete->setEnabled(count > 0);
}
void HistoryWidget::refresh()
{
    const auto selected = selectedPaths();
    QHash<QString, CachedRow> cache;
    int skipped = 0;
    {
        const QSignalBlocker blocker(m_table);
        m_table->setRowCount(0);
        const auto files = QDir(SessionStore::directory()).entryInfoList({ "*.json" }, QDir::Files, QDir::Time);
        for (const auto& file : files) {
            const auto path = file.absoluteFilePath();
            auto entry = m_cache.value(path);
            if (entry.modified != file.lastModified() || entry.size != file.size()) {
                const auto s = SessionStore::load(path);
                entry = { file.lastModified(), file.size(), { } };
                if (!s.isEmpty())
                    entry.cells = { SessionStore::displayTime(s), s["label"].toString(),
                        s["kind"] == "checks" ? tr("Checks") : (s["kind"] == "inspect" ? tr("Inspection") : tr("Benchmark")),
                        s["complete"].toBool() ? tr("Complete") : tr("Partial"), QString::number(s["results"].toArray().size()) };
            }
            cache.insert(path, entry);
            if (entry.cells.isEmpty()) {
                ++skipped;
                continue;
            }
            const int row = m_table->rowCount();
            m_table->insertRow(row);
            for (int col = 0; col < entry.cells.size(); ++col) {
                auto* item = new QTableWidgetItem(entry.cells[col]);
                item->setData(Qt::UserRole, path);
                m_table->setItem(row, col, item);
            }
            if (selected.contains(path))
                m_table->selectionModel()->select(m_table->model()->index(row, 0), QItemSelectionModel::Select | QItemSelectionModel::Rows);
        }
    }
    m_cache = cache;
    if (selectedPaths() != selected || selected.isEmpty())
        m_details->clear();
    updateActions();
    m_status->setText(m_table->rowCount() == 0 && !skipped
            ? tr("No saved sessions yet. Every benchmark, inspection and check you run appears here.")
            : tr("%1 sessions · Stored locally in %2%3")
                  .arg(m_table->rowCount())
                  .arg(SessionStore::directory(), skipped ? tr(" · %1 unreadable files skipped").arg(skipped) : QString()));
}
QJsonObject HistoryWidget::selectedSession() const
{
    const auto rows = m_table->selectionModel()->selectedRows();
    return rows.size() == 1 ? SessionStore::load(m_table->item(rows.first().row(), 0)->data(Qt::UserRole).toString()) : QJsonObject();
}
void HistoryWidget::importSession()
{
    const auto path = QFileDialog::getOpenFileName(this, tr("Import session"), { }, tr("DNS Benchmark session (*.json)"));
    if (path.isEmpty())
        return;
    QString error;
    auto session = SessionStore::load(path, &error);
    if (session.isEmpty()) {
        m_status->setText(error);
        return;
    }
    session["id"] = QUuid::createUuid().toString(QUuid::WithoutBraces);
    if (!SessionStore::save(session, &error))
        m_status->setText(error);
    else
        refresh();
}
void HistoryWidget::exportSession(bool html)
{
    const auto session = selectedSession();
    if (session.isEmpty()) {
        m_status->setText(tr("Select one session to export."));
        return;
    }
    const auto path = QFileDialog::getSaveFileName(this, tr("Export session"), html ? "dnsbench-report.html" : "dnsbench-session.json",
        html ? tr("HTML report (*.html)") : tr("DNS Benchmark session (*.json)"));
    if (path.isEmpty())
        return;
    QString error;
    if (!html) {
        if (!SessionStore::save(session, &error, path))
            m_status->setText(error);
        else
            m_status->setText(tr("Session exported."));
        return;
    }
    const auto content = SessionStore::toHtml(session).toUtf8();
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly) || file.write(content) != content.size() || !file.commit())
        m_status->setText(file.errorString());
    else
        m_status->setText(tr("Report exported."));
}
void HistoryWidget::editSession()
{
    auto session = selectedSession();
    if (session.isEmpty()) {
        m_status->setText(tr("Select one session to label."));
        return;
    }
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Session label and notes"));
    dialog.resize(540, 320);
    auto* layout = new QVBoxLayout(&dialog);
    auto* form = new QFormLayout;
    auto* label = new QLineEdit(session["label"].toString(), &dialog);
    auto* notes = new QPlainTextEdit(session["notes"].toString(), &dialog);
    form->addRow(tr("Label"), label);
    form->addRow(tr("Notes / network context"), notes);
    layout->addLayout(form);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, &dialog);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted)
        return;
    session["label"] = label->text().trimmed();
    session["notes"] = notes->toPlainText();
    QString error;
    if (!SessionStore::save(session, &error))
        m_status->setText(error);
    else
        refresh();
}
void HistoryWidget::compareSelected()
{
    const auto rows = m_table->selectionModel()->selectedRows();
    if (rows.size() != 2) {
        m_status->setText(tr("Select exactly two sessions using Ctrl or Shift."));
        return;
    }
    auto a = SessionStore::load(m_table->item(rows[0].row(), 0)->data(Qt::UserRole).toString());
    auto b = SessionStore::load(m_table->item(rows[1].row(), 0)->data(Qt::UserRole).toString());
    if (a["startedAt"].toString() > b["startedAt"].toString())
        std::swap(a, b);
    m_details->setPlainText(SessionStore::compare(a, b));
    m_status->setText(tr("Comparing older → newer. Differences are observations, not a significance test."));
}
