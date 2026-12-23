#include "benchmark/DotResolver.h"

#include <QEventLoop>
#include <QHostAddress>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslKey>
#include <QSslServer>
#include <QTcpSocket>
#include <QTest>
#include <QTimer>
#include <QtEndian>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509v3.h>

#include <memory>

namespace {

// A throwaway certificate for 127.0.0.1, so no key or expiry date is committed.
bool makeCertificate(QSslCertificate* certificate, QSslKey* key)
{
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(EVP_RSA_gen(2048), EVP_PKEY_free);
    const std::unique_ptr<X509, decltype(&X509_free)> x509(X509_new(), X509_free);
    if (!pkey || !x509) {
        return false;
    }
    X509_set_version(x509.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x509.get()), 1);
    X509_gmtime_adj(X509_getm_notBefore(x509.get()), -3600);
    X509_gmtime_adj(X509_getm_notAfter(x509.get()), 3600);
    X509_set_pubkey(x509.get(), pkey.get());
    const std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> name(X509_NAME_new(), X509_NAME_free);
    X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("127.0.0.1"), -1, -1, 0);
    X509_set_subject_name(x509.get(), name.get());
    X509_set_issuer_name(x509.get(), name.get());
    X509V3_CTX context;
    X509V3_set_ctx_nodb(&context);
    X509V3_set_ctx(&context, x509.get(), x509.get(), nullptr, nullptr, 0);
    for (const auto& [nid, value] : {std::pair {NID_subject_alt_name, "IP:127.0.0.1"}, std::pair {NID_basic_constraints, "critical,CA:TRUE"}}) {
        X509_EXTENSION* extension = X509V3_EXT_conf_nid(nullptr, &context, nid, value);
        if (!extension) {
            return false;
        }
        X509_add_ext(x509.get(), extension, -1);
        X509_EXTENSION_free(extension);
    }
    if (!X509_sign(x509.get(), pkey.get(), EVP_sha256())) {
        return false;
    }
    const auto toPem = [](auto write) {
        BIO* bio = BIO_new(BIO_s_mem());
        write(bio);
        char* data = nullptr;
        const long size = BIO_get_mem_data(bio, &data);
        const QByteArray pem(data, size);
        BIO_free(bio);
        return pem;
    };
    *certificate = QSslCertificate(toPem([&](BIO* bio) { PEM_write_bio_X509(bio, x509.get()); }));
    *key = QSslKey(toPem([&](BIO* bio) { PEM_write_bio_PrivateKey(bio, pkey.get(), nullptr, nullptr, 0, nullptr, nullptr); }), QSsl::Rsa);
    return !certificate->isNull() && !key->isNull();
}

}

class DotResolverTest : public QObject {
    Q_OBJECT

private slots:
    void lateReplyDoesNotPoisonTheConnection()
    {
        if (QSslSocket::activeBackend() != QLatin1String("openssl")) {
            QSKIP("Needs Qt's OpenSSL backend for the local TLS server.");
        }
        QSslCertificate certificate;
        QSslKey key;
        QVERIFY(makeCertificate(&certificate, &key));
        const QSslConfiguration original = QSslConfiguration::defaultConfiguration();
        QSslConfiguration client = original;
        client.setCaCertificates({certificate});
        QSslConfiguration::setDefaultConfiguration(client);

        QSslServer server;
        QSslConfiguration serverConfiguration = original;
        serverConfiguration.setLocalCertificate(certificate);
        serverConfiguration.setPrivateKey(key);
        server.setSslConfiguration(serverConfiguration);
        QVERIFY(server.listen(QHostAddress::LocalHost));
        int queries = 0;
        int connections = 0;
        connect(&server, &QTcpServer::pendingConnectionAvailable, this, [&]() {
            while (QTcpSocket* socket = server.nextPendingConnection()) {
                ++connections;
                auto buffer = std::make_shared<QByteArray>();
                connect(socket, &QTcpSocket::readyRead, socket, [&queries, socket, buffer]() {
                    buffer->append(socket->readAll());
                    while (buffer->size() >= 2) {
                        const int length = qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(buffer->constData()));
                        if (buffer->size() < length + 2) {
                            return;
                        }
                        QByteArray reply = buffer->mid(2, length);
                        buffer->remove(0, length + 2);
                        reply[2] = char(0x81);
                        reply[3] = char(0x80);
                        reply[11] = 0;
                        reply.chop(11); // The query's OPT record.
                        QByteArray frame(2, '\0');
                        qToBigEndian<quint16>(reply.size(), reinterpret_cast<uchar*>(frame.data()));
                        frame += reply;
                        // The client gives up on query 2 after 500 ms. Its answer
                        // arrives at 700 ms, while query 3 is still waiting.
                        ++queries;
                        const int delayMs = queries == 2 ? 700 : (queries == 3 ? 400 : 0);
                        QTimer::singleShot(delayMs, socket, [socket, frame]() { socket->write(frame); });
                    }
                });
            }
        });

        ResolverEntry entry;
        entry.address = QStringLiteral("127.0.0.1");
        entry.port = server.serverPort();
        entry.protocol = ResolverProtocol::DoT;
        DotResolver resolver(entry, 500);
        QList<bool> outcomes;
        for (int i = 0; i < 6; ++i) {
            QEventLoop loop;
            resolver.query(QStringLiteral("n%1.example.com").arg(i), [&](double, bool success) {
                outcomes << success;
                loop.quit();
            });
            loop.exec();
        }
        QSslConfiguration::setDefaultConfiguration(original);
        QCOMPARE(outcomes, QList<bool>({true, false, true, true, true, true}));
        QCOMPARE(connections, 1);
    }
};

QTEST_GUILESS_MAIN(DotResolverTest)
#include "test_dot_resolver.moc"
