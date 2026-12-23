#pragma once
#include "model/ResolverEntry.h"
#include <QElapsedTimer>
#include <QJsonObject>
#include <QPointer>
#include <QSet>
#include <QWidget>

class BaseResolver;
class QLineEdit;
class QComboBox;
class QSpinBox;
class QListWidget;
class QTableWidget;
class QTreeWidget;
class QLabel;
class QPushButton;

class InspectorWidget : public QWidget {
    Q_OBJECT
public:
    explicit InspectorWidget(QWidget* parent = nullptr);
    ~InspectorWidget() override;
    void setResolvers(const QList<ResolverEntry>& entries);
    void openSession(const QJsonObject& session);
    bool isRunning() const { return m_running; }
    void setBenchmarkRunning(bool running);
    void start();
    void stop();
    void shutdown();
signals:
    void addResolverRequested();
    void sessionSaved();
    void runningChanged(bool running);

private:
    QLineEdit* m_domain;
    QLineEdit* m_search;
    QComboBox* m_type;
    QSpinBox* m_timeout;
    QListWidget* m_resolvers;
    QTableWidget* m_results;
    QTreeWidget* m_records;
    QLabel* m_status;
    QLabel* m_responseInfo;
    QPushButton* m_run;
    QPushButton* m_add;
    QJsonObject m_session;
    QList<ResolverEntry> m_entries;
    QList<ResolverEntry> m_sessionEntries; // resolvers an opened session adds to the catalog
    QList<ResolverEntry> m_queue;
    QPointer<BaseResolver> m_active;
    QElapsedTimer m_elapsed;
    int m_next = 0;
    bool m_running = false;
    bool m_stopping = false;
    bool m_closing = false;
    bool m_benchmarkRunning = false;
    void populate(const QList<ResolverEntry>& catalog, const QSet<QString>& checked);
    void queryNext();
    void finish();
    void render();
    void showResponse();
};
