#include "ui/AddResolverDialog.h"

#include "model/ResolverImport.h"

#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QVBoxLayout>

AddResolverDialog::AddResolverDialog(QWidget* parent)
    : QDialog(parent)
{
    setWindowTitle(QStringLiteral("Add Resolver"));

    m_addressEdit = new QLineEdit(this);
    m_addressEdit->setObjectName(QStringLiteral("resolverAddress"));
    m_addressEdit->setPlaceholderText(QStringLiteral("9.9.9.9, dns.quad9.net or https://dns.quad9.net/dns-query"));
    m_addressEdit->setMinimumWidth(380);
    m_nameEdit = new QLineEdit(this);
    m_nameEdit->setPlaceholderText(QStringLiteral("Optional"));
    m_protocolCombo = new QComboBox(this);
    m_protocolCombo->setObjectName(QStringLiteral("resolverProtocol"));
    m_portSpin = new QSpinBox(this);
    m_portSpin->setObjectName(QStringLiteral("resolverPort"));
    m_portSpin->setRange(1, 65535);
    m_message = new QLabel(this);
    m_message->setObjectName(QStringLiteral("resolverMessage"));
    m_message->setTextFormat(Qt::PlainText);
    m_message->setWordWrap(true);

    m_protocolCombo->addItem(QStringLiteral("UDP (IPv4)"), QVariant::fromValue(ResolverProtocol::IPv4));
    m_protocolCombo->addItem(QStringLiteral("UDP (IPv6)"), QVariant::fromValue(ResolverProtocol::IPv6));
    m_protocolCombo->addItem(QStringLiteral("DNS over HTTPS (DoH)"), QVariant::fromValue(ResolverProtocol::DoH));
    m_protocolCombo->addItem(QStringLiteral("DNS over TLS (DoT)"), QVariant::fromValue(ResolverProtocol::DoT));

    auto* form = new QFormLayout;
    form->addRow(QStringLiteral("&Address or URL"), m_addressEdit);
    form->addRow(QStringLiteral("P&rotocol"), m_protocolCombo);
    form->addRow(QStringLiteral("&Port"), m_portSpin);
    form->addRow(QStringLiteral("&Name"), m_nameEdit);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    m_addButton = buttons->button(QDialogButtonBox::Ok);
    m_addButton->setText(QStringLiteral("Add"));
    connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(m_protocolCombo, &QComboBox::currentIndexChanged, this, &AddResolverDialog::updateDefaultPort);
    connect(m_protocolCombo, &QComboBox::activated, this, [this]() { m_protocolChosen = true; });
    connect(m_portSpin, &QSpinBox::valueChanged, this, &AddResolverDialog::validate);
    connect(m_addressEdit, &QLineEdit::textChanged, this, &AddResolverDialog::addressEdited);

    auto* layout = new QVBoxLayout(this);
    layout->addLayout(form);
    layout->addWidget(m_message);
    layout->addWidget(buttons);

    updateDefaultPort();
    validate();
}

ResolverEntry AddResolverDialog::resolver() const
{
    ResolverEntry entry;
    normalized(&entry, nullptr);
    return entry;
}

void AddResolverDialog::addressEdited(const QString& text)
{
    ResolverProtocol protocol;
    if (!m_protocolChosen && ResolverImport::inferProtocol(text.trimmed(), &protocol)) {
        m_protocolCombo->setCurrentIndex(m_protocolCombo->findData(QVariant::fromValue(protocol)));
    }
    validate();
}

void AddResolverDialog::updateDefaultPort()
{
    m_portSpin->setValue(defaultPortForProtocol(m_protocolCombo->currentData().value<ResolverProtocol>()));
    validate();
}

bool AddResolverDialog::normalized(ResolverEntry* entry, QString* error) const
{
    entry->displayName = m_nameEdit->text().trimmed();
    entry->address = m_addressEdit->text().trimmed();
    entry->protocol = m_protocolCombo->currentData().value<ResolverProtocol>();
    entry->port = m_portSpin->value();
    QString reason;
    const bool valid = ResolverImport::normalize(entry, &reason);
    if (error) {
        *error = reason;
    }
    return valid;
}

void AddResolverDialog::validate()
{
    // Report problems while typing instead of in a dialog on top of this one.
    ResolverEntry entry;
    QString error;
    const bool empty = m_addressEdit->text().trimmed().isEmpty();
    const bool valid = !empty && normalized(&entry, &error);
    m_addButton->setEnabled(valid);
    if (!error.isEmpty()) {
        error[0] = error.at(0).toUpper();
    }
    m_message->setText(valid || empty ? QString() : error);
}
