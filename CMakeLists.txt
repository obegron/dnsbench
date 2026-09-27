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

find_package(Qt6 REQUIRED COMPONENTS Core Network Concurrent Gui Widgets Charts Sql Test)
find_package(CURL 7.68 REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(nlohmann_json CONFIG QUIET)

qt_standard_project_setup()

set(DNSBENCH_CORE_SOURCES
    src/model/ResolverModel.cpp
    src/model/TestSites.cpp
    src/benchmark/DnsPacket.cpp
    src/benchmark/DnsMessage.cpp
    src/benchmark/PassAggregation.cpp
    src/benchmark/ResultRanking.cpp
    src/benchmark/Statistics.cpp
    src/export/ResultExporter.cpp
    src/session/SessionStore.cpp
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
endif()

if(APPLE)
    set_target_properties(dnsbench PROPERTIES
        MACOSX_BUNDLE TRUE
        MACOSX_BUNDLE_BUNDLE_NAME "DNS Benchmark"
        MACOSX_BUNDLE_BUNDLE_VERSION ${PROJECT_VERSION}
        MACOSX_BUNDLE_SHORT_VERSION_STRING ${PROJECT_VERSION}
        MACOSX_BUNDLE_GUI_IDENTIFIER "dev.dnsbench.app"
    )
endif()

install(TARGETS dnsbench
    BUNDLE DESTINATION .
    RUNTIME DESTINATION bin
)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    install(FILES packaging/linux/dnsbench.desktop
        DESTINATION share/applications
    )

    install(FILES resources/dnsbench.svg
        DESTINATION share/icons/hicolor/scalable/apps
    )
endif()

enable_testing()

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

qt_add_executable(test_headless_cli tests/test_headless_cli.cpp)
target_link_libraries(test_headless_cli PRIVATE Qt6::Core Qt6::Test)
target_compile_definitions(test_headless_cli PRIVATE DNSBENCH_EXECUTABLE="$<TARGET_FILE:dnsbench>")
add_dependencies(test_headless_cli dnsbench)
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
