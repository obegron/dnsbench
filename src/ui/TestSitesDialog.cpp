#include "ui/TestSitesDialog.h"

#include "model/TestSites.h"

#include <QAction>
#include <QAbstractItemView>
#include <QApplication>
#include <QClipboard>
#include <QDesktopServices>
#include <QDialogButtonBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QPushButton>
#include <QUrl>
#include <QVBoxLayout>

TestSitesDialog::TestSitesDialog(const QStringList& sites, bool readOnly, QWidget* parent)
    : QDialog(parent)
    , m_readOnly(readOnly)
{
    setWindowTitle(QStringLiteral("Test Sites"));
    resize(560, 600);

    auto* explanation = new QLabel(readOnly
            ? QStringLiteral("These domains are being used by the current benchmark. Stop the benchmark to edit them.")
            : QStringLiteral("The benchmark rotates through these domains. Add a domain below or select one or more entries to remove them."),
        this);
    explanation->setWordWrap(true);

    m_siteList = new QListWidget(this);
    m_siteList->setObjectName(QStringLiteral("testSitesList"));
    m_siteList->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_siteList->setAlternatingRowColors(true);
    m_siteList->setContextMenuPolicy(Qt::CustomContextMenu);
    m_siteList->addItems(sites);

    m_countLabel = new QLabel(this);

    m_input = new QLineEdit(this);
    m_input->setObjectName(QStringLiteral("testSiteInput"));
    m_input->setPlaceholderText(QStringLiteral("example.com"));
    m_input->setClearButtonEnabled(true);
    m_input->setEnabled(!readOnly);

    auto* addButton = new QPushButton(QStringLiteral("Add"), this);
    addButton->setObjectName(QStringLiteral("addTestSiteButton"));
    addButton->setEnabled(!readOnly);
    m_removeButton = new QPushButton(QStringLiteral("Remove Selected"), this);
    m_removeButton->setObjectName(QStringLiteral("removeTestSitesButton"));

    m_validationLabel = new QLabel(this);
    m_validationLabel->setWordWrap(true);
    m_validationLabel->setStyleSheet(QStringLiteral("color: palette(link);"));

    connect(addButton, &QPushButton::clicked, this, [this]() { addSite(); });
    connect(m_input, &QLineEdit::returnPressed, this, [this]() { addSite(); });
    connect(m_siteList, &QListWidget::itemSelectionChanged, this, &TestSitesDialog::updateControls);
    connect(m_siteList, &QListWidget::customContextMenuRequested, this, &TestSitesDialog::showSiteContextMenu);
    connect(m_removeButton, &QPushButton::clicked, this, &TestSitesDialog::removeSelectedSites);

    auto* editControls = new QHBoxLayout();
    editControls->addWidget(m_input, 1);
    editControls->addWidget(addButton);
    editControls->addWidget(m_removeButton);

    auto* buttons = new QDialogButtonBox(readOnly
            ? QDialogButtonBox::Close
            : QDialogButtonBox::Save | QDialogButtonBox::Cancel,
        this);
    connect(buttons, &QDialogButtonBox::accepted, this, &TestSitesDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &TestSitesDialog::reject);

    auto* layout = new QVBoxLayout(this);
    layout->addWidget(explanation);
    layout->addWidget(m_countLabel);
    layout->addWidget(m_siteList, 1);
    layout->addLayout(editControls);
    layout->addWidget(m_validationLabel);
    layout->addWidget(buttons);

    updateControls();
}

QStringList TestSitesDialog::sites() const
{
    QStringList result;
    result.reserve(m_siteList->count());
    for (int row = 0; row < m_siteList->count(); ++row) {
        result.push_back(m_siteList->item(row)->text());
    }
    return result;
}

void TestSitesDialog::accept()
{
    if (m_readOnly) {
        QDialog::accept();
        return;
    }
    if (!m_input->text().trimmed().isEmpty() && !addSite()) {
        return;
    }
    if (m_siteList->count() == 0) {
        m_validationLabel->setText(QStringLiteral("Keep at least one test site."));
        return;
    }
    QDialog::accept();
}

bool TestSitesDialog::addSite()
{
    QString error;
    const QString domain = TestSites::normalize(m_input->text(), &error);
    if (domain.isEmpty()) {
        m_validationLabel->setText(error);
        return false;
    }

    const QList<QListWidgetItem*> duplicates = m_siteList->findItems(domain, Qt::MatchFixedString);
    if (!duplicates.isEmpty()) {
        m_siteList->setCurrentItem(duplicates.first());
        m_siteList->scrollToItem(duplicates.first());
        m_validationLabel->setText(QStringLiteral("That domain is already in the list."));
        return false;
    }

    auto* item = new QListWidgetItem(domain, m_siteList);
    m_siteList->setCurrentItem(item);
    m_siteList->scrollToItem(item);
    m_input->clear();
    m_validationLabel->clear();
    updateControls();
    return true;
}

void TestSitesDialog::removeSelectedSites()
{
    const QList<QListWidgetItem*> selected = m_siteList->selectedItems();
    for (QListWidgetItem* item : selected) {
        delete m_siteList->takeItem(m_siteList->row(item));
    }
    m_validationLabel->clear();
    updateControls();
}

void TestSitesDialog::showSiteContextMenu(const QPoint& position)
{
    QListWidgetItem* clickedItem = m_siteList->itemAt(position);
    if (!clickedItem) {
        return;
    }

    if (!clickedItem->isSelected()) {
        m_siteList->clearSelection();
        clickedItem->setSelected(true);
        m_siteList->setCurrentItem(clickedItem);
    }

    const QList<QListWidgetItem*> selected = m_siteList->selectedItems();
    QStringList selectedSites;
    selectedSites.reserve(selected.size());
    for (QListWidgetItem* item : selected) {
        selectedSites.push_back(item->text());
    }

    QMenu menu(this);
    QAction* copyAction = menu.addAction(selected.size() == 1
            ? QStringLiteral("Copy")
            : QStringLiteral("Copy Selected"));
    connect(copyAction, &QAction::triggered, &menu, [selectedSites]() {
        QApplication::clipboard()->setText(selectedSites.join(QLatin1Char('\n')));
    });

    QAction* openAction = menu.addAction(QStringLiteral("Open in Browser"));
    openAction->setEnabled(selected.size() == 1);
    connect(openAction, &QAction::triggered, &menu, [selectedSites]() {
        if (selectedSites.size() != 1) {
            return;
        }
        QUrl url;
        url.setScheme(QStringLiteral("https"));
        url.setHost(selectedSites.first());
        QDesktopServices::openUrl(url);
    });

    menu.addSeparator();
    QAction* removeAction = menu.addAction(selected.size() == 1
            ? QStringLiteral("Remove")
            : QStringLiteral("Remove Selected"));
    removeAction->setEnabled(!m_readOnly);
    connect(removeAction, &QAction::triggered, this, &TestSitesDialog::removeSelectedSites);

    menu.exec(m_siteList->viewport()->mapToGlobal(position));
}

void TestSitesDialog::updateControls()
{
    m_countLabel->setText(QStringLiteral("%1 test site%2")
                              .arg(m_siteList->count())
                              .arg(m_siteList->count() == 1 ? QString() : QStringLiteral("s")));
    m_removeButton->setEnabled(!m_readOnly && !m_siteList->selectedItems().isEmpty());
}
