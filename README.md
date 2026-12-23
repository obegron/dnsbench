# DNS Benchmark

Qt6 desktop workbench for benchmarking DNS resolvers, inspecting DNS answers, and comparing saved testing sessions across UDP IPv4/IPv6, DNS-over-HTTPS, and DNS-over-TLS.

![DNS Benchmark desktop interface showing measured resolver latency, sparklines, and the benchmark result summary](docs/dnsbench-results.png)

## Quick Start

1. Tick the resolvers to test. The resolver your system uses now is detected and kept at the top.
2. Press **Start**. The toolbar shows how long the run will take; you can stop early and still get an answer.
3. Read the answer below the table. It compares your current DNS with the fastest resolver and says whether switching would be noticeable.

More samples separate close results. Untick a protocol to hide its resolvers and leave them out. Right-click the table header to show more statistics, or a row to keep it at the top.

| Shortcut | Action |
| --- | --- |
| F5 / Esc | Start / stop the test in the current workspace |
| Ctrl+1 … Ctrl+4 | Benchmark, Inspect, Checks, History |
| Ctrl+N, Ctrl+E | Add a resolver, export results |
| Enter, Ctrl+C, Delete | Details for the selected row, copy rows, remove rows |

## Features

- **Benchmark, Inspect, Checks, and History** workspaces, with separate benchmark action and configuration rows.
- Guided DNSSEC, NXDOMAIN rewriting, private-address filtering, and custom filtering expectation checks with per-resolver findings and DNS evidence.
- Domain inspector for A, AAAA, CNAME, MX, TXT, NS, SOA, PTR, SRV, CAA, HTTPS/SVCB, DS, and DNSKEY queries.
- Side-by-side resolver outcomes, answer comparison, record sections, TTLs, response flags, and Extended DNS Error diagnostics.
- Automatic UDP-to-TCP fallback for truncated responses; inspection timing includes connection setup and fallback.
- Local session history for inspections, checks, and benchmarks, with reopening, repeating, labels, notes, and before/after comparisons.
- Portable JSON sessions and standalone HTML reports, including preserved inspection wire responses and benchmark sample outcomes.
- Resolver table with per-resolver selection, protocol filters, a run-time estimate, progress, logs, and a plain-language result.
- Built-in public resolver candidates from Cloudflare, Google, Quad9, OpenDNS, AdGuard, and Control D.
- System DNS detection on Linux, macOS, and Windows.
- UDP and DoT backends plus DoH over persistent libcurl HTTP/2 connections for comparable cross-protocol timings.
- Encrypted resolver connection warm-up and resolver sidelining before full benchmark runs.
- Cached and random-name measurements in the same run. Random-name queries use unique labels under the configured site list, and completed `NXDOMAIN` replies count as valid DNS responses. Random names do not guarantee cache misses; resolvers can synthesize negative answers from cached DNSSEC records.
- Statistics: median, p90, mean, population stddev, min, max, and failed-query percent. Failures include DNS errors, timeouts, malformed responses, and transport errors; the legacy CSV/CLI term `loss` is retained for compatibility.
- Transparent recommendations: cached runs rank by median with p90 as the tie-break; runs with random names use a 50/50 median score and a 50/50 p90 tie-break.
- Near-equal leaders are reported as indistinguishable within measurement variation using observed pass-to-pass spread, with sampling uncertainty used for single-pass runs.
- Per-resolver timeline sparklines with expandable charts.
- Bulk resolver import from CSV, TSV, Markdown, JSON, and plain text.
- Test site import from Chromium-family browser history databases, including Chrome, Chromium, Brave, Edge, Vivaldi, and Opera profiles.
- CSV and Markdown export/copy.
- QSettings persistence for user resolvers, UI settings, and edited test site lists.

## Inspect a Domain

Open **Inspect**, enter a DNS name, choose a record type, and check the resolvers to query. The resolver list is shared with the benchmark catalog; **Add…** adds a custom endpoint. Queries run sequentially, and inspection cannot run concurrently with a benchmark.

Select a result to view the answer, authority, and additional sections. The first complete DNS response is the comparison reference. Comparison ignores TTLs, record order, and DNS-name case; differing answers are observations, not correctness verdicts. Right-click records or press Ctrl+C to copy selected rows. PTR queries accept an IP address or a reverse DNS name. A pasted URL is reduced to its host name.

The inspector distinguishes DNS responses such as `SERVFAIL`, `REFUSED`, and `NXDOMAIN` from timeouts, malformed messages, cancellation, and transport errors. AD means the resolver asserted authenticated data; the application does not independently validate DNSSEC signatures. Extended DNS Errors are shown as resolver-reported diagnostics.

Common record values are decoded. HTTPS/SVCB records display their priority and target, with service parameters preserved as hexadecimal values; DS, DNSKEY, and other unsupported RDATA formats are preserved as generic hexadecimal DNS record data.

## Check Resolver Behavior

Open **Checks**, select resolvers and checks, then choose **Run checks**. Each resolver gets a finding for each selected check, such as **Validates** / **Does not validate** or **Filtered** / **Not filtered**, or **Inconclusive** when there was not enough evidence. A finding describes behavior and is not necessarily a fault: most public resolvers do not filter private addresses. Select its row to read the explanation and underlying queries, response codes, flags, records, and timings. Checks use UDP (with TCP fallback), DoH, or DoT according to the selected endpoint. Only one testing workspace runs at a time.

- **DNSSEC validation** compares a signed control, an intentionally broken signature, and a checking-disabled retry. A pass requires authenticated control data, rejection of the broken signature, and data when validation is disabled. The application observes resolver behavior; it does not independently validate signatures.
- **NXDOMAIN handling** queries both a fresh `.invalid` name and a random name expected to be absent under `dnssec.works`. Unexpected answer data is flagged for inspection.
- **Private-address filtering** checks loopback, RFC1918, IPv6 unique-local, and link-local answers against public controls. This measures DNS filtering relevant to rebinding; it is not a browser exploit test or a comprehensive protection rating. Returning private addresses can be intentional on your network.
- **Filtering expectation** is optional. Enter a known test domain and choose whether it should be blocked or allowed. The preset `malware.testcategory.com` is a harmless Cloudflare category test; providers use different lists, so choose a name appropriate to your policy. Both A and AAAA are checked. Provider-specific block-page addresses need manual interpretation.

Tests only issue DNS queries; they never connect to returned addresses. Timeouts, unavailable controls, and ambiguous responses are inconclusive. Findings describe the observed network path and may include upstream filtering or interception. Results and wire evidence are saved in **History**, where they can be reopened, repeated, compared, or exported. Repeats generate fresh negative-test names.

Public fixtures are documented by [dnssec.works](https://dnssec.works/), [sslip.io](https://sslip.io/), and [Cloudflare](https://developers.cloudflare.com/1.1.1.1/setup/). Their availability can affect results. The saved suite version and query plan keep evidence tied to its original methodology.

## Save and Compare Sessions

Completed GUI benchmarks, checks, and inspections are saved automatically in **History**. Stopped tests are marked partial; closing the application also preserves available partial results. Benchmark snapshots retain the settings used at the beginning of the run, resolver endpoints, aggregate statistics, pass samples, queried names, timestamps, and classified outcomes. Inspection snapshots also retain the DNS response packets. Repeating creates a new session with the saved settings; benchmark query order and random names are generated afresh.

- **Open** shows a saved inspection, checks, or benchmark without issuing queries. A saved benchmark never changes your own resolver list or settings; **Back to my setup** returns to them.
- **Repeat test** runs the saved workload and resolver selection again.
- **Compare two** compares the chronologically older session against the newer one. Benchmark comparisons show latency and failure-rate changes; inspection comparisons show answer and response-code changes; checks compare the observed verdicts. Different settings and partial runs are called out. These comparisons do not perform statistical significance tests.
- **Label / notes…** records context such as “VPN enabled” or “after router update”. Network/VPN state is not automatically detected or changed on replay.
- **Export JSON…** and **Import…** transfer complete sessions. Imports create a separate local copy and do not run queries.
- **Export report…** creates a standalone HTML report. **Delete…** removes selected local sessions after confirmation.

History shows the local storage directory. Sessions use versioned JSON and atomic writes, with a 64 MiB limit per file. They include queried names, resolver addresses, and any notes, so review their contents before sharing. Existing CSV/Markdown summary exports and the headless interface remain available.

## Build

Requirements:

- CMake 3.24+
- C++20 compiler
- Qt6 Core, Network, Concurrent, Gui, Widgets, Charts, Sql, Test
- libcurl 7.68+
- OpenSSL

```sh
cmake -S . -B build
cmake --build build -j4
ctest --test-dir build --output-on-failure
```

Packagers can pass `-DBUILD_TESTING=OFF` to skip the tests and the Qt Test dependency.

Run the app:

```sh
./build/dnsbench
```

## Headless Usage

Use `--headless` for terminal output and automation. Resolver specifications use `address[,protocol[,port[,name]]]` and may be repeated:

```sh
./build/dnsbench --headless \
  --resolver 1.1.1.1,IPv4,53,Cloudflare \
  --resolver https://cloudflare-dns.com/dns-query,DoH,443,Cloudflare-DoH \
  --samples 25 --delay 50 --domain-limit 20
```

Add `--uncached` to measure unique random names after the cached pass, `--csv` for machine-readable output, or `--system-dns` to include detected system resolvers. Headless tables and CSV include the ranking score and its basis. `--verbose` prints sub-millisecond per-query timings and the negotiated HTTP version for DoH queries. Queries are intentionally scheduled one at a time across resolvers to avoid benchmark traffic affecting competing measurements.

`--headless` may be omitted when another benchmark option is given. On Windows, use `dnsbench-cli.exe`, because `dnsbench.exe` is a window-only program that cannot print to a console.

Exit statuses are `0` when at least one resolver produced a measured result, `1` when the benchmark completed without any measured result, and `2` for invalid command-line input, including an invalid `--resolver`.

## Test Sites

The `Sites` menu controls the domains used for cached and uncached benchmark queries. Choose `Manage Test Sites...` to open a dedicated window where domains can be added or removed. Right-click a site to copy, remove, or open it in a browser; existing multi-selection is preserved for copying and removal. Changes are validated and saved when you choose `Save`.

- `Import from Browser` reads recent Chromium-family browser history and replaces the site list with the top normalized domains.
- Browser import defaults to the top 100 domains from the last 30 days, ranked by visit and typed counts.
- `Reset Test Sites` restores the bundled list.

Browser history is copied to a temporary SQLite file before reading, so normal locked browser profiles are handled without modifying the source database.

## Import Resolvers

Use `Resolvers` > `Import from File...` to add many resolvers at once. Imported resolvers are treated like normal user-added resolvers and are saved in settings.

Supported file types:

- CSV: `.csv`
- TSV: `.tsv`
- Markdown tables: `.md`
- JSON: `.json`
- Plain text lists: `.txt`

CSV and TSV can use a header row:

```csv
name,address,protocol,port,pinned,enabled
Cloudflare,1.1.1.1,IPv4,53,false,true
Quad9 DoT,9.9.9.9,DoT,853,false,true
Google DoH,https://dns.google/dns-query,DoH,443,false,true
```

The importer also accepts exports from this app, including Markdown tables copied with `Copy as Table...`.

For quick lists, one resolver per line is enough. The protocol is inferred from the address when possible:

```text
1.1.1.1
2606:4700:4700::1111
https://cloudflare-dns.com/dns-query
dns.quad9.net
```

Loose rows with names and protocol are also accepted:

```text
Cloudflare IPv4,1.1.1.1,IPv4
Cloudflare DoH,https://cloudflare-dns.com/dns-query,DoH
Quad9 DoT,9.9.9.9,DoT,853
```

JSON can be either an array or an object with a `resolvers` array:

```json
{
  "resolvers": [
    {
      "name": "Cloudflare",
      "address": "1.1.1.1",
      "protocol": "IPv4"
    },
    {
      "name": "Quad9 DoT",
      "address": "9.9.9.9",
      "protocol": "DoT",
      "port": 853
    }
  ]
}
```

## Platform Builds

### Linux

Ubuntu packages needed for a local build include Qt Charts, Qt SQL SQLite support, OpenSSL, libcurl, Ninja, and CMake:

```sh
sudo apt install build-essential cmake ninja-build qt6-base-dev qt6-base-dev-tools qt6-tools-dev qt6-tools-dev-tools libqt6charts6-dev libqt6sql6-sqlite libssl-dev libcurl4-openssl-dev nlohmann-json3-dev
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

Container build:

```sh
docker buildx bake linux
```

### Windows

Windows builds require Windows-targeted Qt6, OpenSSL, and libcurl packages that match the compiler/toolchain used for CMake. The Linux packages installed on a build host are not enough for cross-compiling.

Example with MinGW and an existing Windows dependency prefix:

```sh
cmake -S . -B build-windows -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/mingw64.cmake \
  -DDNSBENCH_WINDOWS_PREFIX=/path/to/windows-prefix \
  -DQT_HOST_PATH=/usr \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build-windows
```

`/path/to/windows-prefix` must contain Windows-targeted Qt6 Charts, Qt6 Sql, OpenSSL, and libcurl CMake package files for the same MinGW triplet. `QT_HOST_PATH` should point at a native Qt6 install when the target Qt package needs host tools such as `moc` and `rcc`.

Container cross-build:

```sh
docker buildx bake windows
```

### macOS

Build macOS on a Mac with Xcode command line tools, the system libcurl, and Homebrew-provided Qt and OpenSSL. Cross-compiling a usable macOS app bundle from Linux is not supported because it needs Apple's SDK, frameworks, and deployment tooling.

```sh
xcode-select --install
brew install cmake ninja qt openssl@3 nlohmann-json
cmake -S . -B build-macos -G Ninja \
  "-DCMAKE_PREFIX_PATH=$(brew --prefix qt);$(brew --prefix openssl@3)" \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build-macos
ctest --test-dir build-macos --output-on-failure
```

The build produces `build-macos/dnsbench.app`.

## Releases

The GitHub release workflow runs for tags matching `v*` and can also be started manually to build without publishing. To release, set the version in `CMakeLists.txt`, then push the matching tag; the workflow stops if they differ.

Release artifacts:

- `dnsbench-macos-x86_64.zip`: macOS Intel `.app` bundle packaged with `macdeployqt`.
- `dnsbench-macos-arm64.zip`: macOS Apple Silicon `.app` bundle packaged with `macdeployqt`.
- `dnsbench-linux-amd64.tar.gz`, `dnsbench-linux-arm64.tar.gz`: Linux executable with Qt and other runtime libraries.
- `dnsbench-windows-amd64.zip`: Portable Windows amd64 version with `dnsbench.exe`, `dnsbench-cli.exe` and the required DLLs.
- `dnsbench-setup.exe`: Windows per-user installer.
- `SHA256SUMS`: checksums; verify downloads with `sha256sum -c --ignore-missing SHA256SUMS`.

The macOS artifacts are ad-hoc signed only, not Developer ID signed or notarized. Users may need to allow them through Gatekeeper manually.

To run the Linux build, unpack it and start `dnsbench/dnsbench`. It needs glibc 2.39 or later (Ubuntu 24.04, Fedora 40, Debian 13 or newer) and uses the graphics, X11 and font libraries of the system. Desktop installations have these; for headless use on a server, install them first, for example `sudo apt install libegl1 libopengl0 libglx0 libfontconfig1 libx11-6 libharfbuzz0b libp11-kit0`.
