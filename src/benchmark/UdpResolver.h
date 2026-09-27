#pragma once

#include "benchmark/BaseResolver.h"
#include "model/ResolverEntry.h"

#include <QElapsedTimer>
#include <QHostAddress>
#include <QTimer>
#include <QUdpSocket>
#include <QTcpSocket>

class UdpResolver : public BaseResolver {
    Q_OBJECT

public:
    explicit UdpResolver(const ResolverEntry& entry, int timeoutMs = 5000, QObject* parent = nullptr);

    void query(const QString& domain, QueryCallback callback) override;
    QString id() const override;
    void setTimeoutMs(int timeoutMs) override;
    QString lastErrorString() const override;
    bool lastAuthenticatedDataBit() const override;
    void cancel() override;
    QString lastQueryTransport() const override { return m_usingTcp ? QStringLiteral("UDP → TCP") : QStringLiteral("UDP"); }
    void setTcpFallback(bool enabled) { m_tcpFallback = enabled; }

private:
    ResolverEntry m_entry;
    int m_timeoutMs = 5000;
    QUdpSocket m_socket;
    QTcpSocket m_tcp;
    QByteArray m_tcpBuffer;
    QByteArray m_request;
    bool m_usingTcp = false;
    bool m_tcpFallback = true;
    QTimer m_timeout;
    QueryCallback m_callback;
    QElapsedTimer m_elapsed;
    QString m_expectedDomain;
    QString m_lastError;
    quint16 m_transactionId = 0;
    bool m_queryInFlight = false;
    bool m_lastAuthenticatedDataBit = false;

    bool ensureBound();
    void finish(double rttMs, bool success);
};
