#pragma once

#include "model/ResolverEntry.h"

#include <QDialog>

class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QSpinBox;

class AddResolverDialog : public QDialog {
    Q_OBJECT

public:
    explicit AddResolverDialog(QWidget* parent = nullptr);

    ResolverEntry resolver() const;

private:
    QLineEdit* m_nameEdit = nullptr;
    QLineEdit* m_addressEdit = nullptr;
    QComboBox* m_protocolCombo = nullptr;
    QSpinBox* m_portSpin = nullptr;
    QLabel* m_message = nullptr;
    QPushButton* m_addButton = nullptr;
    bool m_protocolChosen = false; // stop guessing once the user picks one

    void addressEdited(const QString& text);
    void updateDefaultPort();
    bool normalized(ResolverEntry* entry, QString* error) const;
    void validate();
};
