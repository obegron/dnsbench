#pragma once
#include <QDateTime>
#include <QHash>
#include <QJsonObject>
#include <QStringList>
#include <QWidget>
class QTableWidget;
class QPlainTextEdit;
class QLabel;
class QPushButton;
class HistoryWidget : public QWidget {
    Q_OBJECT
public:
    explicit HistoryWidget(QWidget* parent = nullptr);
    void refresh();
signals:
    void openRequested(const QJsonObject& session, bool repeat);

private:
    QTableWidget* m_table;
    QPlainTextEdit* m_details;
    QLabel* m_status;
    QList<QPushButton*> m_singleActions; // need exactly one selected session
    QPushButton* m_compare = nullptr;
    QPushButton* m_delete = nullptr;
    struct CachedRow {
        QDateTime modified;
        qint64 size = 0;
        QStringList cells; // empty for unreadable files
    };
    // Sessions run to megabytes; parse each file once rather than on every visit.
    QHash<QString, CachedRow> m_cache;
    QStringList selectedPaths() const;
    void updateActions();
    QJsonObject selectedSession() const;
    void importSession();
    void exportSession(bool html);
    void editSession();
    void compareSelected();
};
