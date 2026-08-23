#pragma once

#include <QDialog>
#include <QPoint>
#include <QStringList>

class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;

class TestSitesDialog : public QDialog {
    Q_OBJECT

public:
    explicit TestSitesDialog(const QStringList& sites, bool readOnly, QWidget* parent = nullptr);

    QStringList sites() const;

public slots:
    void accept() override;

private:
    QListWidget* m_siteList = nullptr;
    QLineEdit* m_input = nullptr;
    QLabel* m_countLabel = nullptr;
    QLabel* m_validationLabel = nullptr;
    QPushButton* m_removeButton = nullptr;
    bool m_readOnly = false;

    bool addSite();
    void removeSelectedSites();
    void showSiteContextMenu(const QPoint& position);
    void updateControls();
};
