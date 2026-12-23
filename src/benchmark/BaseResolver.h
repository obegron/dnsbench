#pragma once

#include <QObject>
#include "benchmark/DnsPacket.h"
#include <QString>

#include <functional>

class BaseResolver : public QObject {
public:
    using QueryCallback = std::function<void(double rttMs, bool success)>;

    explicit BaseResolver(QObject* parent = nullptr)
        : QObject(parent)
    {
    }

    ~BaseResolver() override = default;

    virtual void query(const QString& domain, QueryCallback callback) = 0;
    virtual QString id() const = 0;
    virtual void setTimeoutMs(int timeoutMs) = 0;
    virtual QString lastErrorString() const { return {}; }
    virtual QString lastQueryTransport() const { return {}; }
    virtual bool lastAuthenticatedDataBit() const { return false; }
    virtual void cancel() {}
    void setQueryType(quint16 type) { m_queryType = type; }
    void setCheckingDisabled(bool disabled) { m_checkingDisabled = disabled; }
    const DnsPacket::Response& lastResponse() const { return m_response; }
    QByteArray lastResponsePacket() const { return m_responsePacket; }
    QString lastOutcome() const { return m_outcome; }

protected:
    quint16 m_queryType = 1;
    bool m_checkingDisabled = false;
    DnsPacket::Response m_response;
    QByteArray m_responsePacket;
    QString m_outcome = QStringLiteral("transport-error");
    void resetResponse() { m_response = {}; m_responsePacket.clear(); m_outcome = QStringLiteral("transport-error"); }
    bool acceptResponse(const QByteArray& packet, quint16 id, const QString& domain) {
        m_responsePacket = packet;
        m_response = DnsPacket::parseResponse(packet, id, domain, m_queryType);
        m_outcome = m_response.valid ? QStringLiteral("dns-response") : QStringLiteral("malformed");
        return m_response.valid && !(m_response.flags & 0x0200) && (m_response.rcode == 0 || m_response.rcode == 3);
    }
};
