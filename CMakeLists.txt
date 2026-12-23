cmake_minimum_required(VERSION 3.24)

project(DnsBenchmark
    VERSION 0.1.6
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)

include(GNUInstallDirs)
include(CTest) # Defines BUILD_TESTING, on by default.

find_package(Qt6 REQUIRED COMPONENTS Core Network Concurrent Gui Widgets Charts Sql)
find_package(CURL 7.68 REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(nlohmann_json CONFIG QUIET)

qt_standard_project_setup()

set(DNSBENCH_CORE_SOURCES
    src/model/ResolverImport.cpp
    src/model/ResolverModel.cpp
    src/model/TestSites.cpp
    src/benchmark/DnsPacket.cpp
    src/benchmark/DnsMessage.cpp
    src/benchmark/PassAggregation.cpp
    src/benchmark/ResultRanking.cpp
    src/benchmark/ResultSummary.cpp
    src/benchmark/Statistics.cpp
    src/export/ResultExporter.cpp
    src/session/SessionStore.cpp
    src/checks/ResolverChecks.cpp
)

add_library(dnsbench_core STATIC ${DNSBENCH_CORE_SOURCES})
target_include_directories(dnsbench_core PUBLIC src)
target_link_libraries(dnsbench_core
    PUBLIC
        Qt6::Core
        Qt6::Network
        Qt6::Gui
        OpenSSL::SSL
        OpenSSL::Crypto
)

if(nlohmann_json_FOUND)
    target_link_libraries(dnsbench_core PUBLIC nlohmann_json::nlohmann_json)
    target_compile_definitions(dnsbench_core PUBLIC DNSBENCH_HAS_NLOHMANN_JSON=1)
endif()

set(DNSBENCH_APP_SOURCES
    src/main.cpp
    resources/resources.qrc
    src/cli/HeadlessBenchmark.cpp
    src/ui/AddResolverDialog.cpp
    src/ui/MainWindow.cpp
    src/ui/ResultsTab.cpp
    src/ui/InspectorWidget.cpp
    src/ui/HistoryWidget.cpp
    src/ui/ChecksWidget.cpp
    src/ui/TestSitesDialog.cpp
    src/ui/TimelineChart.cpp
    src/benchmark/BenchmarkController.cpp
    src/benchmark/DohResolver.cpp
    src/benchmark/DotResolver.cpp
    src/benchmark/UdpResolver.cpp
    src/detection/SystemDnsDetector.cpp
)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    list(APPEND DNSBENCH_APP_SOURCES src/detection/LinuxDnsDetector.cpp)
endif()

if(APPLE)
    list(APPEND DNSBENCH_APP_SOURCES src/detection/MacDnsDetector.cpp)
endif()

if(WIN32)
    list(APPEND DNSBENCH_APP_SOURCES src/detection/WindowsDnsDetector.cpp)
endif()

qt_add_executable(dnsbench ${DNSBENCH_APP_SOURCES})
target_include_directories(dnsbench PRIVATE src)
target_compile_definitions(dnsbench PRIVATE DNSBENCH_VERSION="${PROJECT_VERSION}")
target_link_libraries(dnsbench
    PRIVATE
        dnsbench_core
        Qt6::Core
        Qt6::Network
        Qt6::Concurrent
        Qt6::Widgets
        Qt6::Charts
        Qt6::Sql
        CURL::libcurl
        OpenSSL::SSL
        OpenSSL::Crypto
)

if(WIN32)
    target_link_libraries(dnsbench PRIVATE iphlpapi)
    # Without this, Windows opens a console behind the main window.
    set_target_properties(dnsbench PROPERTIES WIN32_EXECUTABLE TRUE)

    # A GUI program cannot print to the console that started it, so the command
    # line gets its own executable.
    qt_add_executable(dnsbench-cli
        src/cli/main.cpp
        src/cli/HeadlessBenchmark.cpp
        src/benchmark/BenchmarkController.cpp
        src/benchmark/DohResolver.cpp
        src/benchmark/DotResolver.cpp
        src/benchmark/UdpResolver.cpp
        src/detection/SystemDnsDetector.cpp
        src/detection/WindowsDnsDetector.cpp
        resources/resources.qrc
    )
    target_include_directories(dnsbench-cli PRIVATE src)
    target_compile_definitions(dnsbench-cli PRIVATE DNSBENCH_VERSION="${PROJECT_VERSION}")
    target_link_libraries(dnsbench-cli PRIVATE dnsbench_core Qt6::Core Qt6::Network Qt6::Concurrent CURL::libcurl iphlpapi)

    enable_language(RC)
    foreach(target dnsbench dnsbench-cli)
        set(DNSBENCH_RC_NAME ${target})
        configure_file(packaging/windows/dnsbench.rc.in ${CMAKE_CURRENT_BINARY_DIR}/${target}.rc @ONLY)
        target_sources(${target} PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/${target}.rc)
    endforeach()
    install(TARGETS dnsbench-cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(APPLE)
    target_sources(dnsbench PRIVATE resources/icons/dnsbench.icns)
    set_source_files_properties(resources/icons/dnsbench.icns PROPERTIES MACOSX_PACKAGE_LOCATION Resources)
    set_target_properties(dnsbench PROPERTIES
        MACOSX_BUNDLE TRUE
        MACOSX_BUNDLE_ICON_FILE dnsbench.icns
        MACOSX_BUNDLE_BUNDLE_NAME "DNS Benchmark"
        MACOSX_BUNDLE_BUNDLE_VERSION ${PROJECT_VERSION}
        MACOSX_BUNDLE_SHORT_VERSION_STRING ${PROJECT_VERSION}
        MACOSX_BUNDLE_GUI_IDENTIFIER "dev.dnsbench.app"
    )
endif()

install(TARGETS dnsbench
    BUNDLE DESTINATION .
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    install(FILES packaging/linux/dnsbench.desktop
        DESTINATION ${CMAKE_INSTALL_DATADIR}/applications
    )
    install(FILES packaging/linux/io.github.obegron.dnsbench.metainfo.xml
        DESTINATION ${CMAKE_INSTALL_DATADIR}/metainfo
    )
    install(FILES LICENSE
        DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/dnsbench
    )
    foreach(size 16 32 48 64 128 256)
        install(FILES resources/icons/dnsbench-${size}.png
            DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/${size}x${size}/apps
            RENAME dnsbench.png
        )
    endforeach()

    install(FILES resources/dnsbench.svg
        DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps
    )
endif()

if(NOT BUILD_TESTING)
    return()
endif()

find_package(Qt6 REQUIRED COMPONENTS Test)

qt_add_executable(test_statistics tests/test_statistics.cpp)
target_link_libraries(test_statistics PRIVATE dnsbench_core Qt6::Test)
add_test(NAME test_statistics COMMAND test_statistics)

qt_add_executable(test_dns_packet tests/test_dns_packet.cpp)
target_link_libraries(test_dns_packet PRIVATE dnsbench_core Qt6::Test)
add_test(NAME test_dns_packet COMMAND test_dns_packet)

qt_add_executable(test_pass_aggregation tests/test_pass_aggregation.cpp)
target_link_libraries(test_pass_aggregation PRIVATE dnsbench_core Qt6::Test)
add_test(NAME test_pass_aggregation COMMAND test_pass_aggregation)

qt_add_executable(test_result_exporter tests/test_result_exporter.cpp)
target_link_libraries(test_result_exporter PRIVATE dnsbench_core Qt6::Test)
add_test(NAME test_result_exporter COMMAND test_result_exporter)

qt_add_executable(test_result_ranking tests/test_result_ranking.cpp)
target_link_libraries(test_result_ranking PRIVATE dnsbench_core Qt6::Test)
add_test(NAME test_result_ranking COMMAND test_result_ranking)

qt_add_executable(test_test_sites tests/test_test_sites.cpp)
target_link_libraries(test_test_sites PRIVATE dnsbench_core Qt6::Test)
add_test(NAME test_test_sites COMMAND test_test_sites)

qt_add_executable(test_test_sites_dialog
    tests/test_test_sites_dialog.cpp
    src/ui/TestSitesDialog.cpp
)
target_include_directories(test_test_sites_dialog PRIVATE src)
target_link_libraries(test_test_sites_dialog PRIVATE dnsbench_core Qt6::Widgets Qt6::Test)
add_test(NAME test_test_sites_dialog COMMAND test_test_sites_dialog)
set_tests_properties(test_test_sites_dialog PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    qt_add_executable(test_dns_detection
        tests/test_dns_detection.cpp
        src/detection/LinuxDnsDetector.cpp
    )
    target_include_directories(test_dns_detection PRIVATE src)
    target_link_libraries(test_dns_detection PRIVATE dnsbench_core Qt6::Test)
    add_test(NAME test_dns_detection COMMAND test_dns_detection)
endif()

qt_add_executable(test_udp_benchmark
    tests/test_udp_benchmark.cpp
    src/benchmark/BenchmarkController.cpp
    src/benchmark/UdpResolver.cpp
    src/benchmark/DohResolver.cpp
    src/benchmark/DotResolver.cpp
)
target_include_directories(test_udp_benchmark PRIVATE src)
target_link_libraries(test_udp_benchmark PRIVATE dnsbench_core Qt6::Concurrent Qt6::Test CURL::libcurl)
add_test(NAME test_udp_benchmark COMMAND test_udp_benchmark)

qt_add_executable(test_doh_resolver
    tests/test_doh_resolver.cpp
    src/benchmark/DohResolver.cpp
)
target_include_directories(test_doh_resolver PRIVATE src)
target_link_libraries(test_doh_resolver PRIVATE dnsbench_core Qt6::Concurrent Qt6::Test CURL::libcurl)
add_test(NAME test_doh_resolver COMMAND test_doh_resolver)

qt_add_executable(test_dot_resolver
    tests/test_dot_resolver.cpp
    src/benchmark/DotResolver.cpp
)
target_include_directories(test_dot_resolver PRIVATE src)
target_link_libraries(test_dot_resolver PRIVATE dnsbench_core Qt6::Test)
add_test(NAME test_dot_resolver COMMAND test_dot_resolver)

qt_add_executable(test_resolver_import tests/test_resolver_import.cpp)
target_link_libraries(test_resolver_import PRIVATE dnsbench_core Qt6::Test)
add_test(NAME test_resolver_import COMMAND test_resolver_import)

qt_add_executable(test_result_summary tests/test_result_summary.cpp)
target_link_libraries(test_result_summary PRIVATE dnsbench_core Qt6::Test)
add_test(NAME test_result_summary COMMAND test_result_summary)

qt_add_executable(test_headless_cli tests/test_headless_cli.cpp)
target_link_libraries(test_headless_cli PRIVATE Qt6::Core Qt6::Test)
set(DNSBENCH_CLI_TARGET dnsbench)
if(WIN32)
    set(DNSBENCH_CLI_TARGET dnsbench-cli)
endif()
target_compile_definitions(test_headless_cli PRIVATE DNSBENCH_EXECUTABLE="$<TARGET_FILE:${DNSBENCH_CLI_TARGET}>")
add_dependencies(test_headless_cli ${DNSBENCH_CLI_TARGET})
add_test(NAME test_headless_cli COMMAND test_headless_cli)

qt_add_executable(test_dns_message tests/test_dns_message.cpp)
target_link_libraries(test_dns_message PRIVATE dnsbench_core Qt6::Test)
add_test(NAME test_dns_message COMMAND test_dns_message)

qt_add_executable(test_session_store tests/test_session_store.cpp)
target_link_libraries(test_session_store PRIVATE dnsbench_core Qt6::Test)
add_test(NAME test_session_store COMMAND test_session_store)

set(DNSBENCH_WORKBENCH_TEST_SOURCES ${DNSBENCH_APP_SOURCES})
list(REMOVE_ITEM DNSBENCH_WORKBENCH_TEST_SOURCES src/main.cpp)
qt_add_executable(test_workbench tests/test_workbench.cpp ${DNSBENCH_WORKBENCH_TEST_SOURCES})
target_include_directories(test_workbench PRIVATE src)
target_link_libraries(test_workbench PRIVATE dnsbench_core Qt6::Concurrent Qt6::Widgets Qt6::Charts Qt6::Sql Qt6::Test CURL::libcurl)
if(WIN32)
    target_link_libraries(test_workbench PRIVATE iphlpapi)
endif()
add_test(NAME test_workbench COMMAND test_workbench)
set_tests_properties(test_workbench PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")

qt_add_executable(test_resolver_checks tests/test_resolver_checks.cpp)
target_link_libraries(test_resolver_checks PRIVATE dnsbench_core Qt6::Test)
add_test(NAME test_resolver_checks COMMAND test_resolver_checks)
