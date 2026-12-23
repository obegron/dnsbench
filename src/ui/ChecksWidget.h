#pragma once
#include "model/ResolverEntry.h"
#include <QElapsedTimer>
#include <QJsonArray>
#include <QJsonObject>
#include <QPointer>
#include <QSet>
#include <QWidget>
class BaseResolver;
class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QTableWidget;

class ChecksWidget : public QWidget {
    Q_OBJECT
public:
    explicit ChecksWidget(QWidget* parent = nullptr);
    ~ChecksWidget() override;
    void setResolvers(const QList<ResolverEntry>& resolvers);
    void setOtherTestRunning(bool running);
    bool isRunning() const { return m_running; }
    void start();
    void stop();
    void shutdown();
    void openSession(const QJsonObject& session);
signals:
    void runningChanged(bool running);
    void sessionSaved();

private:
    QWidget* m_options;
    QCheckBox *m_dnssec, *m_nxdomain, *m_rebinding, *m_filtering;
    QLineEdit* m_filterDomain;
    QComboBox* m_expectation;
    QSpinBox* m_timeout;
    QPushButton* m_run;
    QTableWidget* m_table;
    QPlainTextEdit* m_evidence;
    QLabel* m_status;
    QList<ResolverEntry> m_resolvers;
    QList<ResolverEntry> m_sessionEntries; // resolvers an opened session adds to the catalog
    QList<ResolverEntry> m_queue;
    QJsonArray m_probes;
    QJsonObject m_session;
    QPointer<BaseResolver> m_active;
    QElapsedTimer m_elapsed;
    int m_next = 0;
    bool m_running = false, m_stopping = false, m_closing = false, m_otherRunning = false;
    void populate(const QList<ResolverEntry>& catalog, const QSet<QString>& checked);
    void queryNext();
    void recordResult(bool closing = false);
    void finish();
    void render();
    void showEvidence();
};
