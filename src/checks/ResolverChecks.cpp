#include "checks/ResolverChecks.h"
#include <QHash>
#include <QHostAddress>
#include <QRegularExpression>
#include <QSet>
#include <QtEndian>

namespace {
QJsonObject probe(const QString& id, const QString& domain, int type = 1, bool cd = false, const QString& expected = { })
{
    return { { "id", id }, { "domain", domain }, { "queryType", type }, { "checkingDisabled", cd }, { "expectedAddress", expected } };
}
bool complete(const DnsPacket::Response& r) { return r.valid && !(r.flags & 0x0200); }
QStringList addresses(const DnsPacket::Response& r)
{
    QStringList values;
    if (!complete(r) || r.rcode != 0)
        return values;
    for (const auto& rr : r.records)
        if (rr.section == "Answer" && (rr.type == 1 || rr.type == 28) && rr.recordClass == 1)
            values << rr.value;
    return values;
}
bool usable(const DnsPacket::Response& r)
{
    const auto values = addresses(r);
    if (values.isEmpty())
        return false;
    for (const auto& v : values) {
        QHostAddress ip(v);
        if (ip.isNull() || ip.isLoopback() || ip == QHostAddress("0.0.0.0") || ip == QHostAddress("::"))
            return false;
    }
    return true;
}
bool blockingShape(const DnsPacket::Response& r)
{
    if (!complete(r))
        return false;
    if (r.rcode == 3 || r.rcode == 5)
        return true;
    if (r.rcode != 0)
        return false;
    const auto values = addresses(r);
    if (values.isEmpty()) {
        // A bare empty packet is not sufficient evidence of NODATA.
        for (const auto& rr : r.records)
            if (rr.section == "Authority" && rr.type == 6)
                return true;
        return false;
    }
    for (const auto& value : values)
        if (value != "0.0.0.0" && value != "::")
            return false;
    return true;
}
}
QJsonArray ResolverChecks::probes(const QJsonObject& config, const QString& nonce)
{
    QJsonArray out { probe("control", "example.com") };
    if (config["dnssec"].toBool()) {
        out.append(probe("dnssec-valid", "dnssec.works"));
        out.append(probe("dnssec-bogus", "fail01.dnssec.works"));
        out.append(probe("dnssec-cd", "fail01.dnssec.works", 1, true));
    }
    if (config["nxdomain"].toBool()) {
        out.append(probe("nx-reserved", nonce + ".invalid"));
        out.append(probe("nx-live", nonce + ".dnssec.works"));
    }
    if (config["rebinding"].toBool()) {
        out.append(probe("rebind-control4", "64-176-22-9.sslip.io", 1, false, "64.176.22.9"));
        out.append(probe("rebind-control6", "2a01-4f8-c17-b8f--2.sslip.io", 28, false, "2a01:4f8:c17:b8f::2"));
        for (auto pair : { qMakePair("127-0-0-1", "127.0.0.1"), qMakePair("10-0-0-1", "10.0.0.1"), qMakePair("172-16-0-1", "172.16.0.1"),
                 qMakePair("192-168-0-1", "192.168.0.1") })
            out.append(probe("rebind-" + QString(pair.first), QString(pair.first) + ".sslip.io", 1, false, pair.second));
        for (auto pair : { qMakePair("--1", "::1"), qMakePair("fc00--1", "fc00::1"), qMakePair("fe80--1", "fe80::1") })
            out.append(probe("rebind-" + QString(pair.first), QString(pair.first) + ".sslip.io", 28, false, pair.second));
    }
    if (config["filtering"].toBool()) {
        out.append(probe("filter-a", config["filterDomain"].toString()));
        out.append(probe("filter-aaaa", config["filterDomain"].toString(), 28));
    }
    return out;
}
bool ResolverChecks::validateConfig(const QJsonObject& config, QString* error)
{
    auto fail = [&](const QString& why) {
        if (error)
            *error = why;
        return false;
    };
    if (config["suiteVersion"].toInt() != 1)
        return fail("Unsupported resolver check suite version.");
    if (!config["dnssec"].toBool() && !config["nxdomain"].toBool() && !config["rebinding"].toBool() && !config["filtering"].toBool())
        return fail("Select at least one check.");
    if (config["timeoutMs"].toInt() < 100 || config["timeoutMs"].toInt() > 30000)
        return fail("Invalid check timeout.");
    if (config["filtering"].toBool()
        && (DnsPacket::buildQuery(config["filterDomain"].toString(), 1).isEmpty()
            || (config["filterExpectation"] != "block" && config["filterExpectation"] != "allow")))
        return fail("Enter a filtering test domain and choose whether it should be blocked or allowed.");
    if (!QRegularExpression("^[a-f0-9]{8}$").match(config["nonce"].toString()).hasMatch())
        return fail("Invalid check run identifier.");
    return true;
}
DnsPacket::Response ResolverChecks::response(const QJsonObject& observation)
{
    const auto p = QByteArray::fromBase64(observation["packet"].toString().toLatin1());
    const auto query = observation["probe"].toObject();
    return DnsPacket::parseResponse(p, p.size() >= 2 ? qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(p.constData())) : 0,
        query["domain"].toString(), query["queryType"].toInt());
}
QList<ResolverChecks::Finding> ResolverChecks::evaluate(const QJsonObject& config, const QJsonArray& observations)
{
    // Only evaluate observations matching the saved plan; imported metadata cannot change a probe's meaning.
    QHash<QString, DnsPacket::Response> replies;
    QSet<QString> duplicateIds;
    const auto plan = probes(config, config["nonce"].toString());
    for (const auto& value : observations) {
        const auto o = value.toObject(), query = o["probe"].toObject();
        if (!plan.contains(query))
            continue;
        const auto id = query["id"].toString();
        if (replies.contains(id)) {
            duplicateIds.insert(id);
            continue;
        }
        if (o["outcome"] == "dns-response")
            replies.insert(id, response(o));
        else
            replies.insert(id, { });
    }
    for (const auto& id : duplicateIds)
        replies[id] = { };
    const auto control = replies.value("control");
    const bool reachable = usable(control);
    QList<Finding> findings;
    auto finding = [&](const QString& id, const QString& name, const QStringList& evidence) {
        return Finding { id, name, "Inconclusive",
            reachable ? "Required probe responses are missing or do not establish the expected behavior."
                      : "The positive control did not resolve. Check connectivity or filtering and repeat.",
            QStringList { "control" } + evidence };
    };
    if (config["dnssec"].toBool()) {
        auto f = finding("dnssec", "DNSSEC validation", { "dnssec-valid", "dnssec-bogus", "dnssec-cd" });
        auto valid = replies.value("dnssec-valid"), bogus = replies.value("dnssec-bogus"), cd = replies.value("dnssec-cd");
        if (reachable && usable(valid) && complete(bogus) && usable(cd)) {
            if (bogus.rcode == 2 && (valid.flags & 0x0020) && !(cd.flags & 0x0020)) {
                f.verdict = "Pass";
                f.summary = "Signed control authenticated; invalid signature rejected with SERVFAIL; checking-disabled retry returned "
                            "data. Validation behavior observed on this path.";
            } else if (usable(bogus) && bogus.answerKey() == cd.answerKey()) {
                f.verdict = "Fail";
                f.summary = "The deliberately invalid signature returned the same data with checking enabled and disabled. Expected "
                            "rejection was not observed.";
            } else
                f.summary = "Responses do not establish DNSSEC validation. SERVFAIL alone, a missing AD assertion, or a blocked "
                            "checking-disabled retry is insufficient evidence.";
        }
        findings << f;
    }
    if (config["nxdomain"].toBool()) {
        auto f = finding("nxdomain", "NXDOMAIN handling", { "nx-reserved", "nx-live" });
        auto reserved = replies.value("nx-reserved"), live = replies.value("nx-live");
        if (reachable) {
            bool rewritten = false;
            for (const auto& r : { reserved, live })
                if (complete(r) && r.rcode == 0)
                    for (const auto& rr : r.records)
                        if (rr.section == "Answer" && (rr.type == 1 || rr.type == 28 || rr.type == 5))
                            rewritten = true;
            if (rewritten) {
                f.verdict = "Fail";
                f.summary = "A name expected not to exist returned answer data. This is consistent with rewriting, synthesis, or "
                            "interception; inspect the returned records.";
            } else if (complete(reserved) && complete(live) && reserved.rcode == 3 && live.rcode == 3) {
                f.verdict = "Pass";
                f.summary
                    = "Both the reserved .invalid name and random name under dnssec.works returned NXDOMAIN. No rewriting observed for "
                      "these probes.";
            }
        }
        findings << f;
    }
    if (config["rebinding"].toBool()) {
        QStringList ids { "rebind-control4", "rebind-control6" };
        int blocked = 0, exposed = 0, uncertain = 0;
        for (const auto& p : plan) {
            const auto q = p.toObject();
            const auto id = q["id"].toString();
            if (!id.startsWith("rebind-") || id.startsWith("rebind-control"))
                continue;
            ids << id;
            const auto r = replies.value(id);
            const auto expected = q["expectedAddress"].toString();
            const bool ipv6 = q["queryType"].toInt() == 28;
            const bool fixtureAvailable = addresses(replies.value(ipv6 ? "rebind-control6" : "rebind-control4"))
                                              .contains(ipv6 ? "2a01:4f8:c17:b8f::2" : "64.176.22.9");
            if (addresses(r).contains(expected))
                ++exposed;
            else if (fixtureAvailable && blockingShape(r))
                ++blocked;
            else
                ++uncertain;
        }
        auto f = finding("rebinding", "Private-address filtering", ids);
        if (reachable) {
            if (exposed) {
                f.verdict = "Fail";
                f.summary
                    = QStringLiteral("%1 probe(s) returned their private or loopback address; %2 blocked, %3 inconclusive. Private-address "
                                     "filtering was not observed for all tested ranges. This is common for public resolvers and is only a concern if you "
                                     "rely on your resolver to block DNS rebinding. This is not a browser exploit test.")
                          .arg(exposed)
                          .arg(blocked)
                          .arg(uncertain);
            } else if (!uncertain && blocked) {
                f.verdict = "Pass";
                f.summary
                    = QStringLiteral("All %1 private/loopback probes matched blocking responses while public controls resolved. Filtering "
                                     "observed for these fixtures; this does not prove protection against every rebinding technique.")
                          .arg(blocked);
            } else
                f.summary = QStringLiteral("%1 probe(s) matched blocking responses; %2 remain inconclusive. Timeouts, SERVFAIL, and "
                                           "unavailable controls do not prove filtering.")
                                .arg(blocked)
                                .arg(uncertain);
        }
        findings << f;
    }
    if (config["filtering"].toBool()) {
        auto f = finding("filtering", "Filtering expectation", { "filter-a", "filter-aaaa" });
        const auto a = replies.value("filter-a"), aaaa = replies.value("filter-aaaa");
        if (reachable) {
            const bool returned = usable(a) || usable(aaaa), blocked = blockingShape(a) && blockingShape(aaaa);
            if (config["filterExpectation"] == "block") {
                if (returned) {
                    f.verdict = "Fail";
                    f.summary = "At least one address query returned data instead of the expected blocking response. A provider-specific "
                                "block-page address may need manual interpretation.";
                } else if (blocked) {
                    f.verdict = "Pass";
                    f.summary = "A and AAAA matched blocking responses (NXDOMAIN, REFUSED, NODATA with SOA, or all-zero addresses). The "
                                "selected expectation was met; this is not a general malware-protection rating.";
                }
            } else {
                if (returned) {
                    f.verdict = "Pass";
                    f.summary
                        = "At least one usable A or AAAA answer matched the allow expectation. This does not test website reachability.";
                } else if (blocked) {
                    f.verdict = "Fail";
                    f.summary = "Both address queries matched blocking responses despite the allow expectation. A missing domain can also "
                                "produce NXDOMAIN; verify the test name.";
                }
            }
        }
        findings << f;
    }
    return findings;
}
QString ResolverChecks::verdictLabel(const QString& checkId, const QString& verdict)
{
    const bool pass = verdict == "Pass";
    if (!pass && verdict != "Fail")
        return verdict;
    if (checkId == "dnssec")
        return pass ? "Validates" : "Does not validate";
    if (checkId == "nxdomain")
        return pass ? "Not rewritten" : "Rewritten";
    if (checkId == "rebinding")
        return pass ? "Filtered" : "Not filtered";
    if (checkId == "filtering")
        return pass ? "As expected" : "Not as expected";
    return verdict;
}
QString ResolverChecks::evidence(const QJsonArray& observations)
{
    QString text;
    for (const auto& v : observations) {
        auto o = v.toObject(), q = o["probe"].toObject();
        auto r = response(o);
        text += QStringLiteral("%1\n  %2 %3 · CD=%4 · %5 · %6 ms\n  Flags: %7\n")
                    .arg(q["id"].toString(), q["domain"].toString(), DnsPacket::typeName(q["queryType"].toInt()))
                    .arg(q["checkingDisabled"].toBool() ? 1 : 0)
                    .arg(complete(r) ? r.status() : o["outcome"].toString())
                    .arg(o["elapsedMs"].toDouble(), 0, 'f', 3)
                    .arg(r.flagText());
        if (!o["error"].toString().isEmpty())
            text += "  " + o["error"].toString() + '\n';
        for (const auto& e : r.extendedErrors)
            text += "  " + e + '\n';
        if (complete(r))
            for (const auto& rr : r.records)
                text += QStringLiteral("  %1 | %2 | %3 | TTL %4 | %5\n")
                            .arg(rr.section, rr.name, DnsPacket::typeName(rr.type))
                            .arg(rr.ttl)
                            .arg(rr.value);
        text += '\n';
    }
    return text;
}
QString ResolverChecks::sources()
{
    return "Test fixtures and methodology:\nDNSSEC: https://dnssec.works/\nLive NXDOMAIN: random name under dnssec.works (expected "
           "absent)\nPrivate-address "
           "fixtures: https://sslip.io/\nFiltering preset: https://developers.cloudflare.com/1.1.1.1/setup/\n\n"
           "Tests query DNS only. Returned addresses are never contacted. Results describe the observed resolver path, including possible "
           "upstream filtering or interception. External fixture outages can make a check inconclusive.";
}
