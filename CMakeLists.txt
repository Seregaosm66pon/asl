cmake_minimum_required(VERSION 3.16)
project(asl_native LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(asl_native STATIC
    cpp/src/asl_prop_parser.cpp
    cpp/src/asl_spoof_engine.cpp
    cpp/src/asl_sensor_sim.cpp
    cpp/src/asl_linux_container.cpp
)

target_include_directories(asl_native PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/cpp/include
)

if(MSVC)
    target_compile_options(asl_native PRIVATE /W4 /EHsc)
else()
    target_compile_options(asl_native PRIVATE -Wall -Wextra -Wpedantic)
endif()

enable_testing()

add_executable(asl_native_tests
    cpp/tests/asl_native_tests.cpp
)
target_link_libraries(asl_native_tests PRIVATE asl_native)
add_test(NAME asl_native_unit_tests COMMAND asl_native_tests)
