cmake_minimum_required(VERSION 3.20...3.31)

file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/src/version.h" MQTTVSCPD_VERSION_MAJOR REGEX "^#define MQTTVSCPD_VERSION_MAJOR[ \\t]+([0-9]+)$")
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/src/version.h" MQTTVSCPD_VERSION_MINOR REGEX "^#define MQTTVSCPD_VERSION_MINOR[ \\t]+([0-9]+)$")
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/src/version.h" MQTTVSCPD_VERSION_PATCH REGEX "^#define MQTTVSCPD_VERSION_PATCH[ \\t]+([0-9]+)$")
string(REGEX REPLACE "^#define MQTTVSCPD_VERSION_(MAJOR|MINOR|PATCH)[ \\t]+" "" MQTTVSCPD_VERSION_MAJOR "${MQTTVSCPD_VERSION_MAJOR}")
string(REGEX REPLACE "^#define MQTTVSCPD_VERSION_(MAJOR|MINOR|PATCH)[ \\t]+" "" MQTTVSCPD_VERSION_MINOR "${MQTTVSCPD_VERSION_MINOR}")
string(REGEX REPLACE "^#define MQTTVSCPD_VERSION_(MAJOR|MINOR|PATCH)[ \\t]+" "" MQTTVSCPD_VERSION_PATCH "${MQTTVSCPD_VERSION_PATCH}")

project(mqttvscpd
    VERSION ${MQTTVSCPD_VERSION_MAJOR}.${MQTTVSCPD_VERSION_MINOR}.${MQTTVSCPD_VERSION_PATCH}
    DESCRIPTION "VSCP MQTT daemon"
    LANGUAGES C CXX)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(GNUInstallDirs)

if(UNIX AND NOT APPLE)
    set(CMAKE_INSTALL_PREFIX "/usr" CACHE PATH "Installation prefix" FORCE)
    set(CMAKE_INSTALL_SYSCONFDIR "/etc" CACHE PATH "System configuration directory" FORCE)
    set(CMAKE_INSTALL_LOCALSTATEDIR "/var" CACHE PATH "State directory" FORCE)
endif()

option(MQTTVSCPD_BUILD_MANPAGES "Build and install man pages" ON)
set(VSCPD_PACKAGE_GENERATORS "" CACHE STRING "Semicolon-separated list of CPack generators to enable")

if(DEFINED MQTTVSCPD_PACKAGE_GENERATORS AND NOT VSCPD_PACKAGE_GENERATORS)
    set(VSCPD_PACKAGE_GENERATORS "${MQTTVSCPD_PACKAGE_GENERATORS}")
endif()

set(VSCP_BUILD_TESTS OFF CACHE BOOL "Build VSCP library tests" FORCE)
set(VSCP_INSTALL OFF CACHE BOOL "Install VSCP helper libraries" FORCE)

find_package(SQLite3 REQUIRED)

include(FetchContent)

set(VSCP_FETCH_CONTENT_OPTIONS)
if(NOT CMAKE_VERSION VERSION_LESS "3.24")
    list(APPEND VSCP_FETCH_CONTENT_OPTIONS DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
endif()

# The VSCP common libraries are fetched as a pinned source tarball. The VSCP
# build fetches its own third-party dependencies (nlohmann/json, Mustache,
# spdlog, maddy) and exposes their include directories on its library targets.
# A tarball avoids cloning ~1.2GB of git history that this project never uses.
# Get URL_HASH with:
#   curl -sL https://codeload.github.com/grodansparadis/vscp/tar.gz/<commit> | sha256sum
FetchContent_Declare(
    vscp
    URL https://codeload.github.com/grodansparadis/vscp/tar.gz/b77097bc44cb4b210497d453f82ad177edae2f62
    URL_HASH SHA256=c01641ab0b1507a8631e4251d1d88369169508de71dc08311d5e6dd86d3d7b02
    ${VSCP_FETCH_CONTENT_OPTIONS}
)
FetchContent_MakeAvailable(vscp)

if(WIN32)
    set(MQTTVSCPD_WINDOWS_PCH_CONSUMER_TARGETS
        vscp_guid
        vscp_mdf
        vscp_core
        vscp_client_base
        vscp_client_canal
        vscp_client_tcp
        vscp_client_udp
        vscp_client_ws1
        vscp_client_ws2
        vscp_client_multicast
        vscp_client_mqtt
        vscp_common)
    foreach(vscp_target IN LISTS MQTTVSCPD_WINDOWS_PCH_CONSUMER_TARGETS)
        if(TARGET ${vscp_target})
            target_include_directories(${vscp_target}
                PRIVATE
                    ${CMAKE_CURRENT_SOURCE_DIR}/src)
        endif()
    endforeach()
endif()

set(MQTTVSCPD_SOURCES
    src/controlobject.cpp
    src/vscp_database.cpp
    src/devicelist.cpp
    src/devicethread.cpp
    src/mqttvscpd.cpp)

# The internal MQTT broker (optional at run time, "broker" in the configuration)
set(MQTTVSCPD_BROKER_SOURCES
    src/broker/mqtt_packet.cpp
    src/broker/mqtt_topic.cpp
    src/broker/mqtt_auth.cpp
    src/broker/mqtt_crypto.cpp
    src/broker/mqtt_scram.cpp
    src/broker/mqtt_dynsec.cpp
    src/broker/mqtt_plugin.cpp
    src/broker/mqtt_template.cpp
    src/broker/mqtt_rewrite.cpp
    src/broker/mqtt_mosquitto_plugin.cpp
    src/broker/mqtt_broker.cpp
    src/broker/mqtt_server.cpp
    src/broker/mqtt_bridge.cpp
    src/broker/mqtt_service.cpp)

if(WIN32)
    list(APPEND MQTTVSCPD_SOURCES src/pch.cpp)
endif()

find_package(OpenSSL REQUIRED)

# libsodium checks the argon2 password hashes made by vscp-mkpasswd
find_package(unofficial-sodium CONFIG QUIET)
if(TARGET unofficial-sodium::sodium)
    set(MQTTVSCPD_SODIUM_TARGET unofficial-sodium::sodium)
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
    set(MQTTVSCPD_SODIUM_TARGET PkgConfig::SODIUM)
endif()

# libmosquitto is used by the broker's bridges
find_path(MQTTVSCPD_MOSQUITTO_INCLUDE_DIR mosquitto.h)
find_library(MQTTVSCPD_MOSQUITTO_LIBRARY NAMES mosquitto libmosquitto)
if(NOT MQTTVSCPD_MOSQUITTO_INCLUDE_DIR OR NOT MQTTVSCPD_MOSQUITTO_LIBRARY)
    message(FATAL_ERROR "libmosquitto headers and library are required to build mqttvscpd.")
endif()

add_library(mqttvscpd_broker STATIC ${MQTTVSCPD_BROKER_SOURCES})

# Mosquitto plugins find the functions of mosquitto_broker.h in the program
# that loads them: export those (Linux; macOS exports them anyway)
set(MQTTVSCPD_PLUGIN_LINK_OPTIONS "")
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(MQTTVSCPD_PLUGIN_LINK_OPTIONS
        "-Wl,--dynamic-list=${CMAKE_CURRENT_SOURCE_DIR}/src/broker/mosquitto_plugin_api.list")
endif()
# std::optional; also raises the daemon and the tests to C++17
target_compile_features(mqttvscpd_broker PUBLIC cxx_std_17)
target_include_directories(mqttvscpd_broker
    PUBLIC
        src/broker
        ${MQTTVSCPD_MOSQUITTO_INCLUDE_DIR}
    PRIVATE
        ${vscp_SOURCE_DIR}/src/vscp/common)
target_link_libraries(mqttvscpd_broker
    PUBLIC
        vscp_common
        OpenSSL::SSL
        OpenSSL::Crypto
        ${MQTTVSCPD_SODIUM_TARGET}
        ${MQTTVSCPD_MOSQUITTO_LIBRARY})
if(WIN32)
    target_link_libraries(mqttvscpd_broker PUBLIC ws2_32)
    # PRIVATE: the daemon's own Windows code uses the min/max macros
    target_compile_definitions(mqttvscpd_broker
        PRIVATE
            _CRT_SECURE_NO_WARNINGS
            _WINSOCK_DEPRECATED_NO_WARNINGS
            WIN32_LEAN_AND_MEAN
            NOMINMAX)
    if(MSVC)
        target_compile_options(mqttvscpd_broker PRIVATE /utf-8)
    endif()
else()
    find_package(Threads REQUIRED)
    target_link_libraries(mqttvscpd_broker PUBLIC Threads::Threads ${CMAKE_DL_LIBS})
endif()

add_executable(mqttvscpd ${MQTTVSCPD_SOURCES})
target_link_options(mqttvscpd PRIVATE ${MQTTVSCPD_PLUGIN_LINK_OPTIONS})

target_include_directories(mqttvscpd
    PRIVATE
        src
        ${vscp_SOURCE_DIR}/src/vscp/common)

target_link_libraries(mqttvscpd
    PRIVATE
        mqttvscpd_broker
        vscp_common
        SQLite::SQLite3)

option(MQTTVSCPD_BUILD_TESTS "Build the tests of the internal MQTT broker" OFF)
if(MQTTVSCPD_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

if(WIN32)
    find_package(Threads REQUIRED)
    find_package(PThreads4W CONFIG QUIET)
    if(NOT TARGET PThreads4W::PThreads4W_CXXEXC AND NOT TARGET PThreads4W::PThreads4W)
        find_package(pthread CONFIG QUIET)
    endif()

    if(TARGET PThreads4W::PThreads4W_CXXEXC)
        target_link_libraries(mqttvscpd PRIVATE PThreads4W::PThreads4W_CXXEXC)
    elseif(TARGET PThreads4W::PThreads4W)
        target_link_libraries(mqttvscpd PRIVATE PThreads4W::PThreads4W)
    elseif(TARGET Threads::Threads)
        target_link_libraries(mqttvscpd PRIVATE Threads::Threads)
    elseif(MSVC)
        message(FATAL_ERROR "No usable pthreads target found for MSVC. Install the PThreads4W/pthread dependency (for example via vcpkg) before building.")
    endif()

    target_link_libraries(mqttvscpd PRIVATE netapi32)

    if(MSVC)
        target_compile_options(mqttvscpd PRIVATE /utf-8)
    endif()

    target_compile_definitions(mqttvscpd
        PRIVATE
            _CRT_SECURE_NO_WARNINGS
            _WINSOCK_DEPRECATED_NO_WARNINGS
            WIN32_LEAN_AND_MEAN)
endif()

if(UNIX AND NOT APPLE)
    find_path(SYSTEMD_INCLUDE_DIR systemd/sd-daemon.h)
    find_library(SYSTEMD_LIBRARY NAMES systemd)
    if(NOT SYSTEMD_INCLUDE_DIR OR NOT SYSTEMD_LIBRARY)
        message(FATAL_ERROR "libsystemd headers and library are required to build mqttvscpd on Linux.")
    endif()

    target_include_directories(mqttvscpd PRIVATE ${SYSTEMD_INCLUDE_DIR})
    target_link_libraries(mqttvscpd PRIVATE ${SYSTEMD_LIBRARY})
endif()

if(MQTTVSCPD_BUILD_MANPAGES AND UNIX)
    add_subdirectory(man)
endif()

if(WIN32)
    set(MQTTVSCPD_RUNTIME_DESTINATION ${CMAKE_INSTALL_BINDIR})
    set(MQTTVSCPD_CONFIG_DIR config)
    set(MQTTVSCPD_CERTS_DIR certs)
    set(MQTTVSCPD_DATA_ROOT share/mqttvscp)
    set(MQTTVSCPD_STATE_DIR data)
elseif(APPLE)
    set(MQTTVSCPD_RUNTIME_DESTINATION ${CMAKE_INSTALL_SBINDIR})
    set(MQTTVSCPD_CONFIG_DIR ${CMAKE_INSTALL_SYSCONFDIR}/vscp)
    set(MQTTVSCPD_CERTS_DIR ${MQTTVSCPD_CONFIG_DIR}/certs)
    set(MQTTVSCPD_DATA_ROOT ${CMAKE_INSTALL_DATADIR}/mqttvscp)
    set(MQTTVSCPD_STATE_DIR ${CMAKE_INSTALL_LOCALSTATEDIR}/lib/vscp/mqttvscpd)
else()
    set(MQTTVSCPD_RUNTIME_DESTINATION ${CMAKE_INSTALL_SBINDIR})
    set(MQTTVSCPD_CONFIG_DIR ${CMAKE_INSTALL_SYSCONFDIR}/vscp)
    set(MQTTVSCPD_CERTS_DIR ${MQTTVSCPD_CONFIG_DIR}/certs)
    set(MQTTVSCPD_DATA_ROOT ${CMAKE_INSTALL_DATADIR}/mqttvscp)
    set(MQTTVSCPD_STATE_DIR ${CMAKE_INSTALL_LOCALSTATEDIR}/lib/vscp/mqttvscpd)
endif()

if(NOT WIN32)
    install(PROGRAMS
        resources/linux/download-event-db
        resources/linux/vscp_eth_to_guid
        resources/linux/vscp_ip_to_guid
        DESTINATION ${CMAKE_INSTALL_BINDIR})
    install(PROGRAMS
        resources/linux/mqttvscpd-move-databases
        DESTINATION ${CMAKE_INSTALL_SBINDIR})
endif()

install(TARGETS mqttvscpd
    RUNTIME DESTINATION ${MQTTVSCPD_RUNTIME_DESTINATION})

set(MQTTVSCPD_VSCP_RUNTIME_TARGETS
    vscp_common
    vscp_core
    vscp_guid
    vscp_guidparser
    vscp_mdf
    vscp_client_base
    vscp_client_canal
    vscp_client_tcp
    vscp_client_udp
    vscp_client_ws1
    vscp_client_ws2
    vscp_client_multicast
    vscp_client_mqtt
    vscp_util)

if(TARGET vscp_client_socketcan)
    list(APPEND MQTTVSCPD_VSCP_RUNTIME_TARGETS vscp_client_socketcan)
endif()

install(TARGETS ${MQTTVSCPD_VSCP_RUNTIME_TARGETS}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

install(FILES
    LICENSE
    README.md
    DESTINATION ${CMAKE_INSTALL_DOCDIR})

install(FILES
    resources/linux/mqttvscpd.json
    resources/linux/mqttvscpd.json.min-example
    DESTINATION ${MQTTVSCPD_CONFIG_DIR})

if(WIN32)
    install(FILES resources/vscp.key DESTINATION ${MQTTVSCPD_CONFIG_DIR})
else()
    install(FILES resources/vscp.key
        DESTINATION ${MQTTVSCPD_CONFIG_DIR}
        PERMISSIONS OWNER_READ OWNER_WRITE GROUP_READ)
endif()

install(FILES
    resources/README-ca-certificates
    resources/README-certs
    DESTINATION ${MQTTVSCPD_DATA_ROOT})

# The package scripts copy the class and type database to /var/lib/vscp,
# where mqttvscpd and vscpd share it (a file there owned by two packages
# would make them conflict).
install(DIRECTORY resources/database/
    DESTINATION ${MQTTVSCPD_DATA_ROOT}/database)

install(DIRECTORY resources/certs/
    DESTINATION ${MQTTVSCPD_CERTS_DIR})

if(NOT WIN32)
    install(DIRECTORY DESTINATION ${CMAKE_INSTALL_LOCALSTATEDIR}/lib/vscp/drivers/level1)
    install(DIRECTORY DESTINATION ${CMAKE_INSTALL_LOCALSTATEDIR}/lib/vscp/drivers/level2)
    install(DIRECTORY DESTINATION ${CMAKE_INSTALL_LOCALSTATEDIR}/lib/vscp/web/html/css)
    install(DIRECTORY DESTINATION ${CMAKE_INSTALL_LOCALSTATEDIR}/lib/vscp/web/html/images)
    install(DIRECTORY DESTINATION ${CMAKE_INSTALL_LOCALSTATEDIR}/lib/vscp/web/html/js)
    install(DIRECTORY DESTINATION ${CMAKE_INSTALL_LOCALSTATEDIR}/log/vscp)
endif()

if(UNIX AND NOT APPLE)
    install(FILES
        resources/linux/mqttvscpd.service
        DESTINATION lib/systemd/system
        RENAME mqttvscpd.service)
    install(FILES
        service/systemd/mqttvscpd.service.simple
        service/systemd/mqttvscpd.service.notify
        DESTINATION ${MQTTVSCPD_DATA_ROOT}/systemd)
    install(FILES
        resources/debpkg/logrotate
        DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/logrotate.d
        RENAME mqttvscpd)
endif()

set(CPACK_MONOLITHIC_INSTALL ON)
if(WIN32)
    set(CPACK_SET_DESTDIR OFF)
else()
    set(CPACK_SET_DESTDIR ON)
endif()
set(CPACK_PACKAGE_NAME mqttvscpd)
set(CPACK_PACKAGE_VENDOR "Ake Hedman,  contributors,, the VSCP project")
set(CPACK_PACKAGE_CONTACT "info@vscp.org")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "The VSCP MQTT daemon")
set(CPACK_PACKAGE_HOMEPAGE_URL "https://www.vscp.org")
set(MQTTVSCPD_PACKAGE_VERSION ${PROJECT_VERSION})
set(CPACK_PACKAGE_VERSION ${MQTTVSCPD_PACKAGE_VERSION})

# Normalize architecture names for package naming
set(MQTTVSCPD_ARCHITECTURE ${CMAKE_SYSTEM_PROCESSOR})
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
    set(MQTTVSCPD_ARCHITECTURE "x64")
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(i[3-6]86|i386)$")
    set(MQTTVSCPD_ARCHITECTURE "i386")
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
    set(MQTTVSCPD_ARCHITECTURE "arm64")
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^armv7l?$")
    set(MQTTVSCPD_ARCHITECTURE "armhf")
endif()

set(CPACK_PACKAGE_FILE_NAME "mqttvscpd-${MQTTVSCPD_PACKAGE_VERSION}-${CMAKE_SYSTEM_NAME}-${MQTTVSCPD_ARCHITECTURE}")
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
set(CPACK_PACKAGE_INSTALL_DIRECTORY "vscp")

# Write a .sha256 digest file next to each generated package
set(CPACK_PACKAGE_CHECKSUM SHA256)

if(VSCPD_PACKAGE_GENERATORS)
    set(CPACK_GENERATOR "${VSCPD_PACKAGE_GENERATORS}")
elseif(WIN32)
    find_program(MQTTVSCPD_MAKENSIS_EXECUTABLE makensis)
    if(MQTTVSCPD_MAKENSIS_EXECUTABLE)
        set(CPACK_GENERATOR "ZIP;NSIS")
    else()
        set(CPACK_GENERATOR "ZIP")
    endif()
elseif(APPLE)
    set(CPACK_GENERATOR "TGZ;ZIP")
else()
    set(CPACK_GENERATOR "TGZ;DEB;RPM;ZIP")
endif()

if(WIN32)
    set(CPACK_NSIS_DISPLAY_NAME "VSCP MQTT Daemon")
    set(CPACK_NSIS_PACKAGE_NAME "VSCP MQTT Daemon")
    set(CPACK_NSIS_ENABLE_UNINSTALL_BEFORE_INSTALL ON)
    set(CPACK_NSIS_MODIFY_PATH OFF)     
    set(CPACK_PACKAGE_EXECUTABLES "mqttvscpd;VSCP MQTT Daemon")
endif()

if(UNIX AND NOT APPLE)
    set(CPACK_DEBIAN_PACKAGE_MAINTAINER "Ake Hedman,  contributors, <akhe@vscp.org>")
    set(CPACK_DEBIAN_PACKAGE_SECTION net)
    set(CPACK_DEBIAN_PACKAGE_PRIORITY optional)
    # Use normalized architecture (x64 etc.) instead of Debian's amd64 naming
    set(CPACK_DEBIAN_FILE_NAME "${CPACK_PACKAGE_FILE_NAME}.deb")
    set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
    set(CPACK_DEBIAN_PACKAGE_DEPENDS adduser)
    set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
        "${CMAKE_CURRENT_SOURCE_DIR}/resources/debpkg/postinst;${CMAKE_CURRENT_SOURCE_DIR}/resources/debpkg/prerm;${CMAKE_CURRENT_SOURCE_DIR}/resources/debpkg/postrm;${CMAKE_CURRENT_SOURCE_DIR}/resources/debpkg/conffiles")
endif()

include(CPack)