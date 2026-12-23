#include "benchmark/UdpResolver.h"

#include "benchmark/DnsPacket.h"

#include <QElapsedTimer>
#include <QRandomGenerator>
#include <QTimer>
#include <QUdpSocket>
#include <QtEndian>

UdpResolver::UdpResolver(const ResolverEntry& entry, int timeoutMs, QObject* parent)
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

    connect(&m_socket, &QUdpSocket::errorOccurred, this, [this](QAbstractSocket::SocketError) {
        if (m_queryInFlight) {
            m_lastError = m_socket.errorString();
            finish(0, false);
        }
    });

    connect(&m_tcp, &QTcpSocket::connected, this, [this]() {
        if (!m_queryInFlight) return;
        QByteArray frame(2, '\0');
        qToBigEndian<quint16>(m_request.size(), reinterpret_cast<uchar*>(frame.data()));
        frame += m_request;
        m_tcp.write(frame);
    });
    connect(&m_tcp, &QTcpSocket::errorOccurred, this, [this](QAbstractSocket::SocketError) {
        if (!m_queryInFlight) return;
        m_outcome = QStringLiteral("transport-error");
        m_lastError = QStringLiteral("TCP fallback: %1").arg(m_tcp.errorString());
        finish(0, false);
    });
    connect(&m_tcp, &QTcpSocket::readyRead, this, [this]() {
        if (!m_queryInFlight) return;
        m_tcpBuffer += m_tcp.readAll();
        if (m_tcpBuffer.size() < 2) return;
        const int length = qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(m_tcpBuffer.constData()));
        if (m_tcpBuffer.size() < length + 2) return;
        const bool valid = acceptResponse(m_tcpBuffer.mid(2, length), m_transactionId, m_expectedDomain);
        m_lastAuthenticatedDataBit = m_response.valid && (m_response.flags & 0x0020);
        if (!valid) m_lastError = m_response.valid ? m_response.status() : m_response.error;
        finish(m_elapsed.nsecsElapsed() / 1'000'000.0, valid);
    });
    connect(&m_socket, &QUdpSocket::readyRead, this, [this]() {
        while (m_socket.hasPendingDatagrams()) {
            QByteArray datagram(m_socket.pendingDatagramSize(), '\0');
            QHostAddress sender;
            quint16 port;
            m_socket.readDatagram(datagram.data(), datagram.size(), &sender, &port);
            if (!m_queryInFlight || m_usingTcp || sender != QHostAddress(m_entry.address) || port != m_entry.port
                || !DnsPacket::hasExpectedResponseId(datagram, m_transactionId)) continue;
            const bool valid = acceptResponse(datagram, m_transactionId, m_expectedDomain);
            if (m_response.valid && (m_response.flags & 0x0200) && m_tcpFallback) {
                m_usingTcp = true;
                resetResponse();
                m_tcp.connectToHost(m_entry.address, static_cast<quint16>(m_entry.port));
                continue;
            }
            if (!valid) m_lastError = m_response.valid
                ? ((m_response.flags & 0x0200) ? QStringLiteral("Truncated UDP response") : m_response.status())
                : m_response.error;
            m_lastAuthenticatedDataBit = m_response.valid && (m_response.flags & 0x0020);
            finish(m_elapsed.nsecsElapsed() / 1'000'000.0, valid);
        }
    });
}

QString UdpResolver::id() const
{
    return m_entry.id;
}

void UdpResolver::setTimeoutMs(int timeoutMs)
{
    m_timeoutMs = timeoutMs;
    m_timeout.setInterval(m_timeoutMs);
}

QString UdpResolver::lastErrorString() const
{
    return m_lastError;
}

bool UdpResolver::lastAuthenticatedDataBit() const
{
    return m_lastAuthenticatedDataBit;
}

void UdpResolver::query(const QString& domain, QueryCallback callback)
{
    if (m_queryInFlight) {
        callback(0, false);
        return;
    }

    resetResponse();
    m_usingTcp = false;
    m_tcpBuffer.clear();
    m_lastError.clear();
    m_lastAuthenticatedDataBit = false;
    m_transactionId = static_cast<quint16>(QRandomGenerator::global()->bounded(1, 0xffff));
    m_expectedDomain = domain;
    const QByteArray queryPacket = DnsPacket::buildQuery(domain, m_transactionId, m_queryType, m_checkingDisabled);
    const QHostAddress remote(m_entry.address);

    if (queryPacket.isEmpty()) {
        m_lastError = QStringLiteral("could not build DNS query for %1").arg(domain);
        callback(0, false);
        return;
    }
    if (remote.isNull()) {
        m_lastError = QStringLiteral("invalid UDP resolver address: %1").arg(m_entry.address);
        callback(0, false);
        return;
    }
    if (!ensureBound()) {
        callback(0, false);
        return;
    }

    while (m_socket.hasPendingDatagrams()) {
        QByteArray staleDatagram;
        staleDatagram.resize(static_cast<int>(m_socket.pendingDatagramSize()));
        m_socket.readDatagram(staleDatagram.data(), staleDatagram.size());
    }

    m_request = queryPacket;
    m_callback = std::move(callback);
    m_queryInFlight = true;
    m_elapsed.restart();
    m_timeout.start(m_timeoutMs);
    const qint64 written = m_socket.writeDatagram(queryPacket, remote, static_cast<quint16>(m_entry.port));
    if (written != queryPacket.size()) {
        m_lastError = m_socket.errorString().isEmpty()
            ? QStringLiteral("short UDP write to %1").arg(m_entry.address)
            : m_socket.errorString();
        finish(0, false);
    }
}

void UdpResolver::cancel()
{
    m_outcome = QStringLiteral("cancelled");
    m_lastError = QStringLiteral("cancelled");
    finish(0, false);
}

bool UdpResolver::ensureBound()
{
    if (m_socket.state() == QAbstractSocket::BoundState) {
        return true;
    }

    const QHostAddress bindAddress = m_entry.protocol == ResolverProtocol::IPv6
        ? QHostAddress::AnyIPv6
        : QHostAddress::AnyIPv4;
    if (!m_socket.bind(bindAddress, 0)) {
        m_lastError = QStringLiteral("could not bind UDP socket: %1").arg(m_socket.errorString());
        return false;
    }
    return true;
}

void UdpResolver::finish(double rttMs, bool success)
{
    if (!m_queryInFlight) {
        return;
    }

    m_timeout.stop();
    m_queryInFlight = false;
    m_tcp.abort();
    QueryCallback callback = std::move(m_callback);
    m_callback = {};
    if (callback) {
        callback(rttMs, success);
    }
}
