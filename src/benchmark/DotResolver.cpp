#include "benchmark/DotResolver.h"

#include "benchmark/DnsPacket.h"

#include <QRandomGenerator>
#include <QSslError>
#include <QStringList>
#include <QtEndian>

DotResolver::DotResolver(const ResolverEntry& entry, int timeoutMs, QObject* parent)
    : BaseResolver(parent)
    , m_entry(entry)
    , m_timeoutMs(timeoutMs)
{
    m_timeout.setSingleShot(true);
    m_timeout.setInterval(m_timeoutMs);
    connect(&m_timeout, &QTimer::timeout, this, [this]() {
        m_outcome = QStringLiteral("timeout");
        m_lastError = QStringLiteral("timeout after %1 ms").arg(m_timeoutMs);
        finish(0, false);
    });

    connect(&m_socket, &QSslSocket::errorOccurred, this, [this](QAbstractSocket::SocketError) {
        if (m_queryInFlight) {
            if (retryCurrentQueryAfterClosedConnection()) {
                return;
            }
            m_lastError = m_socket.errorString();
            finish(0, false);
        }
    });

    connect(&m_socket, &QSslSocket::sslErrors, this, [this](const QList<QSslError>& errors) {
        QStringList messages;
        messages.reserve(errors.size());
        for (const QSslError& error : errors) {
            messages.push_back(error.errorString());
        }
        m_lastError = QStringLiteral("TLS error: %1").arg(messages.join(QStringLiteral("; ")));
        if (m_queryInFlight) {
            m_socket.abort();
            finish(0, false);
        }
    });

    connect(&m_socket, &QSslSocket::readyRead, this, [this]() {
        m_buffer.append(m_socket.readAll());
        while (m_buffer.size() >= 2) {
            const quint16 length = qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(m_buffer.constData()));
            if (m_buffer.size() < 2 + length) {
                return;
            }
            const QByteArray response = m_buffer.mid(2, length);
            m_buffer.remove(0, 2 + length);
            // The connection outlives a timed-out query, so its late answer may
            // still arrive. It must not be taken for the answer to this one.
            if (!m_queryInFlight || !DnsPacket::hasExpectedResponseId(response, m_transactionId)) {
                continue;
            }
            const bool valid = acceptResponse(response, m_transactionId, m_expectedDomain);
            m_lastAuthenticatedDataBit = valid && DnsPacket::authenticatedDataBit(response);
            if (!valid && m_lastError.isEmpty()) {
                m_lastError = m_response.valid ? m_response.status() : m_response.error;
            }
            finish(valid ? m_elapsed.nsecsElapsed() / 1'000'000.0 : 0.0, valid);
        }
    });
}

QString DotResolver::id() const
{
    return m_entry.id;
}

void DotResolver::setTimeoutMs(int timeoutMs)
{
    m_timeoutMs = timeoutMs;
    m_timeout.setInterval(m_timeoutMs);
}

QString DotResolver::lastErrorString() const
{
    return m_lastError;
}

bool DotResolver::lastAuthenticatedDataBit() const
{
    return m_lastAuthenticatedDataBit;
}

void DotResolver::query(const QString& domain, QueryCallback callback)
{
    if (m_queryInFlight) {
        callback(0, false);
        return;
    }

    resetResponse();
    m_lastError.clear();
    m_lastAuthenticatedDataBit = false;
    m_retryingAfterClosedConnection = false;
    m_transactionId = static_cast<quint16>(QRandomGenerator::global()->bounded(1, 0xffff));
    m_expectedDomain = domain;
    const QByteArray dnsPacket = DnsPacket::buildQuery(domain, m_transactionId, m_queryType, m_checkingDisabled);
    if (dnsPacket.isEmpty()) {
        m_lastError = QStringLiteral("could not build DNS query for %1").arg(domain);
        callback(0, false);
        return;
    }

    m_callback = std::move(callback);
    m_queryInFlight = true;
    m_currentDnsPacket = dnsPacket;

    if (m_socket.state() == QAbstractSocket::ConnectedState && m_socket.isEncrypted()) {
        sendCurrentQuery(m_currentDnsPacket);
        return;
    }

    connectAndSendCurrentQuery();
}

void DotResolver::connectAndSendCurrentQuery()
{
    disconnect(m_encryptedConnection);
    m_encryptedConnection = connect(&m_socket, &QSslSocket::encrypted, this, [this]() {
        disconnect(m_encryptedConnection);
        m_encryptedConnection = {};
        sendCurrentQuery(m_currentDnsPacket);
    });
    if (m_socket.state() != QAbstractSocket::UnconnectedState) {
        m_socket.abort();
    }
    m_buffer.clear();
    m_timeout.start(m_timeoutMs);
    m_socket.connectToHostEncrypted(m_entry.address, static_cast<quint16>(m_entry.port));
}

void DotResolver::cancel()
{
    m_outcome = QStringLiteral("cancelled");
    m_lastError = QStringLiteral("cancelled");
    finish(0, false);
}

void DotResolver::sendCurrentQuery(const QByteArray& dnsPacket)
{
    if (!m_queryInFlight) {
        return;
    }

    QByteArray framed;
    const quint16 beLength = qToBigEndian(static_cast<quint16>(dnsPacket.size()));
    framed.append(reinterpret_cast<const char*>(&beLength), sizeof(beLength));
    framed.append(dnsPacket);

    m_elapsed.restart();
    m_timeout.start(m_timeoutMs);
    if (m_socket.write(framed) != framed.size()) {
        m_lastError = m_socket.errorString();
        if (retryCurrentQueryAfterClosedConnection()) {
            return;
        }
        finish(0, false);
    }
}

bool DotResolver::retryCurrentQueryAfterClosedConnection()
{
    if (m_retryingAfterClosedConnection || m_currentDnsPacket.isEmpty()) {
        return false;
    }

    if (m_socket.error() != QAbstractSocket::RemoteHostClosedError) {
        return false;
    }

    m_retryingAfterClosedConnection = true;
    m_lastError.clear();
    m_buffer.clear();
    disconnect(m_encryptedConnection);
    m_encryptedConnection = {};
    m_socket.abort();
    connectAndSendCurrentQuery();
    return true;
}

void DotResolver::finish(double rttMs, bool success)
{
    if (!m_queryInFlight) {
        return;
    }

    m_timeout.stop();
    disconnect(m_encryptedConnection);
    m_encryptedConnection = {};
    m_queryInFlight = false;
    m_currentDnsPacket.clear();
    QueryCallback callback = std::move(m_callback);
    m_callback = {};
    if (callback) {
        callback(rttMs, success);
    }
}
