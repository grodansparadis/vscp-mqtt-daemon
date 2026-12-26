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
    test_extensions.cpp)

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
