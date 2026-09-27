#pragma once
#include <QJsonObject>
#include <QWidget>
class QTableWidget;
class QPlainTextEdit;
class QLabel;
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
    QJsonObject selectedSession() const;
    void importSession();
    void exportSession(bool html);
    void editSession();
    void compareSelected();
};
