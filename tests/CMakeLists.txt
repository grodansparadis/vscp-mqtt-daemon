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
    test_server.cpp)

target_include_directories(broker-tests
    PRIVATE
        ${CMAKE_SOURCE_DIR}/src/broker
        ${vscp_SOURCE_DIR}/src/vscp/common)

target_link_libraries(broker-tests
    PRIVATE
        mqttvscpd_broker
        GTest::gtest
        GTest::gtest_main)

include(GoogleTest)
gtest_discover_tests(broker-tests DISCOVERY_TIMEOUT 60)

# Tests against the running daemon's listeners with the Mosquitto clients
find_program(MOSQUITTO_PUB mosquitto_pub)
find_program(MOSQUITTO_SUB mosquitto_sub)
find_package(Python3 COMPONENTS Interpreter)
if(MOSQUITTO_PUB AND MOSQUITTO_SUB AND Python3_Interpreter_FOUND)
    add_test(NAME broker-interop
        COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/interop.py $<TARGET_FILE:mqttvscpd>)
    set_tests_properties(broker-interop PROPERTIES TIMEOUT 300)
endif()
