# Tests of the internal MQTT broker
#
#   cmake -S . -B build -DMQTTVSCPD_BUILD_TESTS=ON
#   cmake --build build -j4
#   ctest --test-dir build --output-on-failure

find_package(GTest REQUIRED)

add_executable(broker-tests
    test_topic.cpp
    test_packet.cpp
    test_auth.cpp
    test_broker.cpp
    test_server.cpp
    test_extensions.cpp
    test_hooks.cpp
    test_examples.cpp)

target_include_directories(broker-tests
    PRIVATE
        ${CMAKE_SOURCE_DIR}/src/broker
        ${vscp_SOURCE_DIR}/src/vscp/common)

target_link_libraries(broker-tests
    PRIVATE
        mqttvscpd_broker
        GTest::gtest
        GTest::gtest_main)

if(WIN32)
    target_compile_definitions(broker-tests PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
    # The DLLs of the vscp library (built in _deps) and the vcpkg DLLs next to
    # the test program: it does not start without them
    add_custom_command(TARGET broker-tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:broker-tests> $<TARGET_FILE_DIR:broker-tests>
        COMMAND_EXPAND_LISTS)
    if(DEFINED VCPKG_INSTALLED_DIR AND DEFINED VCPKG_TARGET_TRIPLET)
        file(GLOB MQTTVSCPD_TEST_DLLS "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/bin/*.dll")
        if(MQTTVSCPD_TEST_DLLS)
            add_custom_command(TARGET broker-tests POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different ${MQTTVSCPD_TEST_DLLS} $<TARGET_FILE_DIR:broker-tests>)
        endif()
    endif()
endif()

# A plugin for the plugin tests
add_library(test-broker-plugin MODULE test_plugin.c)
target_include_directories(test-broker-plugin PRIVATE ${CMAKE_SOURCE_DIR}/src/broker)
set_target_properties(test-broker-plugin PROPERTIES PREFIX "" C_VISIBILITY_PRESET hidden)
add_dependencies(broker-tests test-broker-plugin)
target_compile_definitions(broker-tests PRIVATE TEST_PLUGIN_PATH="$<TARGET_FILE:test-broker-plugin>")

# A version 2 plugin for the hook tests
add_library(test-broker-plugin-v2 MODULE test_plugin_v2.c)
target_include_directories(test-broker-plugin-v2 PRIVATE ${CMAKE_SOURCE_DIR}/src/broker)
set_target_properties(test-broker-plugin-v2 PROPERTIES PREFIX "" C_VISIBILITY_PRESET hidden)
add_dependencies(broker-tests test-broker-plugin-v2)
target_compile_definitions(broker-tests PRIVATE TEST_PLUGIN_V2_PATH="$<TARGET_FILE:test-broker-plugin-v2>")

# A plugin with Mosquitto's interface (not on Windows). The test program
# exports the functions of mosquitto_broker.h, as the daemon does.
if(NOT WIN32)
    target_link_options(broker-tests PRIVATE ${MQTTVSCPD_PLUGIN_LINK_OPTIONS})
    add_library(test-mosquitto-plugin MODULE test_mosquitto_plugin.c)
    set_target_properties(test-mosquitto-plugin PROPERTIES PREFIX "" C_VISIBILITY_PRESET hidden)
    if(APPLE)
        target_link_options(test-mosquitto-plugin PRIVATE -undefined dynamic_lookup)
    endif()
    add_dependencies(broker-tests test-mosquitto-plugin)
    target_compile_definitions(broker-tests PRIVATE TEST_MOSQ_PLUGIN_PATH="$<TARGET_FILE:test-mosquitto-plugin>")
    # Mosquitto's own dynamic security plugin, when it is installed
    find_file(MOSQUITTO_DYNSEC_PLUGIN mosquitto_dynamic_security.so
        PATHS /usr/lib/x86_64-linux-gnu /usr/lib/aarch64-linux-gnu /usr/lib/arm-linux-gnueabihf /usr/lib
              /usr/local/lib /opt/homebrew/lib /usr/local/opt/mosquitto/lib
        NO_DEFAULT_PATH)
    if(MOSQUITTO_DYNSEC_PLUGIN)
        target_compile_definitions(broker-tests PRIVATE MOSQUITTO_DYNSEC_PLUGIN="${MOSQUITTO_DYNSEC_PLUGIN}")
    endif()
endif()

target_compile_definitions(broker-tests PRIVATE EXAMPLES_CONFIG_DIR="${CMAKE_SOURCE_DIR}/examples/broker/config")

# The example plugins of examples/broker, loaded by test_examples.cpp
add_subdirectory(${CMAKE_SOURCE_DIR}/examples/broker ${CMAKE_BINARY_DIR}/examples-broker)
foreach(name ${MQTTVSCPD_EXAMPLE_PLUGINS})
    add_dependencies(broker-tests ${name})
    string(TOUPPER ${name} upper)
    target_compile_definitions(broker-tests PRIVATE ${upper}_PATH="$<TARGET_FILE:${name}>")
endforeach()
if(MQTTVSCPD_EXAMPLE_MOSQUITTO)
    add_dependencies(broker-tests example_mosquitto)
    target_compile_definitions(broker-tests PRIVATE EXAMPLE_MOSQUITTO_PATH="$<TARGET_FILE:example_mosquitto>")
endif()

include(GoogleTest)
# PRE_TEST: the list is made when ctest runs, not at build time (slow under emulation)
gtest_discover_tests(broker-tests DISCOVERY_TIMEOUT 120 DISCOVERY_MODE PRE_TEST)

# Tests against the running daemon's listeners with the Mosquitto clients
find_program(MOSQUITTO_PUB mosquitto_pub)
find_program(MOSQUITTO_SUB mosquitto_sub)
find_package(Python3 COMPONENTS Interpreter)
if(MOSQUITTO_PUB AND MOSQUITTO_SUB AND Python3_Interpreter_FOUND)
    add_test(NAME broker-interop
        COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/interop.py $<TARGET_FILE:mqttvscpd>)
    set_tests_properties(broker-interop PROPERTIES TIMEOUT 300)
endif()

# mqtt-bench: a load test tool (not run by ctest), POSIX only
if(NOT WIN32)
    find_package(Threads REQUIRED)
    add_executable(mqtt-bench bench/mqtt_bench.c)
    target_include_directories(mqtt-bench PRIVATE ${MQTTVSCPD_MOSQUITTO_INCLUDE_DIR})
    # Mosquitto 2.1's mosquitto.h includes cjson/cJSON.h
    find_path(MQTTBENCH_CJSON_INCLUDE_DIR cjson/cJSON.h)
    if(MQTTBENCH_CJSON_INCLUDE_DIR)
        target_include_directories(mqtt-bench PRIVATE ${MQTTBENCH_CJSON_INCLUDE_DIR})
    endif()
    target_link_libraries(mqtt-bench PRIVATE ${MQTTVSCPD_MOSQUITTO_LIBRARY} Threads::Threads m)
endif()
