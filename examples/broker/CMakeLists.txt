# Example plugins of the internal MQTT broker. Built with the tests
# (-DMQTTVSCPD_BUILD_TESTS=ON), which load each of them; see README.md.

set(MQTTVSCPD_EXAMPLE_PLUGINS
    example_auth
    example_presence
    example_subscribe
    example_message_in
    example_message_out
    example_tick_reload
    example_vscp)

foreach(name ${MQTTVSCPD_EXAMPLE_PLUGINS})
    add_library(${name} MODULE plugins/${name}.c)
    target_include_directories(${name} PRIVATE ${CMAKE_SOURCE_DIR}/src/broker)
    set_target_properties(${name} PROPERTIES PREFIX "" C_STANDARD 99 C_VISIBILITY_PRESET hidden)
    if(WIN32)
        target_compile_definitions(${name} PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()
endforeach()

# The Mosquitto plugin needs Mosquitto's plugin headers (mosquitto-dev,
# Homebrew's mosquitto). Not on Windows.
set(MQTTVSCPD_EXAMPLE_MOSQUITTO OFF)
if(NOT WIN32)
    find_path(MOSQUITTO_PLUGIN_INCLUDE_DIR mosquitto_plugin.h
        HINTS /opt/homebrew/include /usr/local/include)
    find_path(MOSQUITTO_CLIENT_INCLUDE_DIR mosquitto.h
        HINTS /opt/homebrew/include /usr/local/include)
    # Only Mosquitto 2.0 headers: the broker loads plugins made for 2.0, and
    # 2.1's headers need more (cJSON) and describe broker functions it lacks
    set(_mosq_minor "")
    if(MOSQUITTO_CLIENT_INCLUDE_DIR AND EXISTS "${MOSQUITTO_CLIENT_INCLUDE_DIR}/mosquitto.h")
        file(STRINGS "${MOSQUITTO_CLIENT_INCLUDE_DIR}/mosquitto.h" _mosq_lines
             REGEX "^#define LIBMOSQUITTO_(MAJOR|MINOR) ")
        string(REGEX MATCH "MAJOR ([0-9]+)" _m "${_mosq_lines}")
        set(_mosq_major "${CMAKE_MATCH_1}")
        string(REGEX MATCH "MINOR ([0-9]+)" _m "${_mosq_lines}")
        set(_mosq_minor "${CMAKE_MATCH_1}")
    endif()
    if(MOSQUITTO_PLUGIN_INCLUDE_DIR AND MOSQUITTO_CLIENT_INCLUDE_DIR AND NOT (_mosq_major STREQUAL "2" AND _mosq_minor STREQUAL "0"))
        message(STATUS "Mosquitto headers are not version 2.0 (${_mosq_major}.${_mosq_minor}): example_mosquitto is not built")
    elseif(MOSQUITTO_PLUGIN_INCLUDE_DIR AND MOSQUITTO_CLIENT_INCLUDE_DIR)
        add_library(example_mosquitto MODULE plugins/example_mosquitto.c)
        target_include_directories(example_mosquitto PRIVATE ${MOSQUITTO_PLUGIN_INCLUDE_DIR} ${MOSQUITTO_CLIENT_INCLUDE_DIR})
        set_target_properties(example_mosquitto PROPERTIES PREFIX "" C_STANDARD 99)
        if(APPLE)
            target_link_options(example_mosquitto PRIVATE -undefined dynamic_lookup)
        endif()
        set(MQTTVSCPD_EXAMPLE_MOSQUITTO ON)
    else()
        message(STATUS "Mosquitto plugin headers not found: example_mosquitto is not built")
    endif()
endif()
set(MQTTVSCPD_EXAMPLE_PLUGINS ${MQTTVSCPD_EXAMPLE_PLUGINS} PARENT_SCOPE)
set(MQTTVSCPD_EXAMPLE_MOSQUITTO ${MQTTVSCPD_EXAMPLE_MOSQUITTO} PARENT_SCOPE)
