#pragma once

#include "benchmark/BenchmarkController.h"
#include "model/ResolverModel.h"

#include <QHash>
#include <QJsonObject>
#include <QMainWindow>
#include <QPoint>
#include <QSet>
#include <QStringList>

class QCheckBox;
class QComboBox;
class QFrame;
class QAction;
class QLabel;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;
class QSortFilterProxyModel;
class QSpinBox;
class QTableView;
class QTimer;
class ResultsTab;
class InspectorWidget;
class ChecksWidget;
class HistoryWidget;
class QTabWidget;

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;
    void prepareForExit();

protected:
    void changeEvent(QEvent* event) override;

private:
    InspectorWidget* m_inspector = nullptr;
    ChecksWidget* m_checks = nullptr;
    HistoryWidget* m_history = nullptr;
    QTabWidget* m_workspaces = nullptr;
    QJsonObject m_benchmarkSession;
    void saveBenchmarkSession();
    void openSession(const QJsonObject& session, bool repeat);
    // A saved session is shown in place of the user's own list, which is set
    // aside here and never modified or saved over by the session.
    struct RunInfo {
        QSet<QString> ids;
        bool stopped = false;
        int samples = 0;
        int passes = 1;
    };
    RunInfo m_run;
    bool m_viewingSession = false;
    QList<ResolverEntry> m_ownEntries;
    RunInfo m_ownRun;
    QFrame* m_sessionBanner = nullptr;
    QLabel* m_sessionLabel = nullptr;
    void enterSessionView(const QList<ResolverEntry>& entries, const QString& message);
    void leaveSessionView();
    QList<ResolverEntry> ownEntries() const { return m_viewingSession ? m_ownEntries : m_model.entries(); }
    QSet<QString> m_unselectedIds;
    QSet<QString> m_pinnedIds;
    QSet<QString> m_unpinnedIds;
    QTimer* m_catalogTimer = nullptr;
    QLabel* m_estimateLabel = nullptr;
    void syncCatalog();
    void updateEstimate();
    void updateProtocolFilter();
    void addShortcuts();
    void copySelectedRows();
    void showHeaderMenu(const QPoint& position);
    QList<ResolverEntry> selectedForTest() const;
    QJsonObject currentConfig() const;
    ResolverEntry entryForIndex(const QModelIndex& proxyIndex) const;
    ResolverModel m_model;
    QSortFilterProxyModel* m_proxy = nullptr;
    BenchmarkController m_controller;
    QTableView* m_table = nullptr;
    QPushButton* m_runButton = nullptr;
    QSpinBox* m_sampleSpin = nullptr;
    QSpinBox* m_passSpin = nullptr;
    QSpinBox* m_delaySpin = nullptr;
    QProgressBar* m_progress = nullptr;
    QLabel* m_etaLabel = nullptr;
    QCheckBox* m_ipv4Toggle = nullptr;
    QCheckBox* m_ipv6Toggle = nullptr;
    QCheckBox* m_dohToggle = nullptr;
    QCheckBox* m_dotToggle = nullptr;
    QCheckBox* m_uncachedToggle = nullptr;
    QCheckBox* m_verboseLogToggle = nullptr;
    QComboBox* m_benchmarkProfileCombo = nullptr;
    QComboBox* m_resultFilterCombo = nullptr;
    ResultsTab* m_resultsTab = nullptr;
    QPlainTextEdit* m_log = nullptr;
    QStringList m_testSites;
    QTimer* m_modelFlushTimer = nullptr;
    QSet<QString> m_hiddenBuiltInResolverIds;
    struct PendingResolverUpdate {
        Statistics stats;
        ResolverStatus status = ResolverStatus::Finished;
        bool dnssecAuthenticatedDataSeen = false;
        QVector<ResolverSamplePoint> samples;
        Statistics uncachedStats;
        QVector<ResolverSamplePoint> uncachedSamples;
    };
    QHash<QString, PendingResolverUpdate> m_pendingResolverUpdates;
    QHash<QString, ResolverStatus> m_pendingStatusUpdates;
    QList<ResolverEntry> m_repeatRunEntries;
    QHash<QString, QVector<Statistics>> m_repeatPassStats;
    QHash<QString, QVector<QVector<ResolverSamplePoint>>> m_repeatPassSamples;
    QHash<QString, QVector<Statistics>> m_repeatUncachedPassStats;
    QHash<QString, QVector<QVector<ResolverSamplePoint>>> m_repeatUncachedPassSamples;
    QHash<QString, QVector<ResolverStatus>> m_repeatPassStatuses;
    QHash<QString, bool> m_repeatDnssecSeen;
    int m_requestedPasses = 1;
    int m_currentPass = 0;
    bool m_preparedForExit = false;

    void buildUi();
    void connectController();
    void finishStartup();
    void detectSystemDns();
    void addBuiltInResolvers();
    void restoreBuiltInResolvers();
    void addResolver();
    void importResolvers();
    void startBenchmark();
    void startBenchmarkForResolvers(const QList<ResolverEntry>& entries);
    void beginBenchmarkRun(const QList<ResolverEntry>& runEntries, const QJsonObject& config, bool resetAllRuntimeState);
    void startBenchmarkPass(bool resetRuntimeState);
    void finishBenchmarkRun();
    void applyRepeatedPassAggregates();
    void stopBenchmark();
    void exportResults();
    void cloneResults();
    void showTestSitesDialog();
    void importSitesFromBrowser();
    void resetTestSites();
    void showResolverContextMenu(const QPoint& position);
    void removeSelectedResolvers();
    void openTimelineForIndex(const QModelIndex& proxyIndex);
    void showResolverDetailsForIndex(const QModelIndex& proxyIndex);
    void queueResolverFinished(const QString& resolverId, const Statistics& stats, ResolverStatus status, bool dnssecAuthenticatedDataSeen, const QVector<ResolverSamplePoint>& samples, const Statistics& uncachedStats, const QVector<ResolverSamplePoint>& uncachedSamples);
    void queueResolverStatus(const QString& resolverId, ResolverStatus status);
    void flushPendingModelUpdates();
    void appendLogLine(const QString& line);
    void updateProgress(int completed, int total, qint64 elapsedMs);
    void updateConclusions();
    void applyBenchmarkProfile(int profileId);
    void markBenchmarkProfileCustom();
    void applyToolbarTheme();
    void updateRunAction();
    void loadSettings();
    void saveSettings();
    QStringList defaultDomains() const;
    QStringList loadDomains() const;
};
