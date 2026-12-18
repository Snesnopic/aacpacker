cmake_minimum_required(VERSION 3.15...4.10)
project(aacpacker VERSION 0.1.0 LANGUAGES CXX)

if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
    set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS
                 Debug Release RelWithDebInfo MinSizeRel)
endif()

find_package(Threads REQUIRED)

set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
    set(_aacpacker_top_level ON)
else()
    set(_aacpacker_top_level OFF)
endif()

option(AACPACKER_BUILD_CLI "Build the aacpacker CLI executable" ${_aacpacker_top_level})
option(AACPACKER_BUILD_TESTS "Build the aacpacker unit tests" ${_aacpacker_top_level})
option(AACPACKER_BUILD_FUZZER "Build the libFuzzer target" OFF)

add_library(aacpacker_lib STATIC
    src/messages.cpp
    src/aac_frame.cpp
    src/adts.cpp
    src/isobmff.cpp
    src/aacpacker.cpp
)

target_include_directories(aacpacker_lib
    PUBLIC  ${CMAKE_CURRENT_SOURCE_DIR}/include
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(aacpacker_lib PRIVATE Threads::Threads)

if(MSVC)
    target_compile_options(aacpacker_lib PRIVATE /W4 /permissive-)
else()
    target_compile_options(aacpacker_lib PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow)
endif()

if(AACPACKER_BUILD_CLI)
    add_executable(aacpacker src/main.cpp)
    target_link_libraries(aacpacker PRIVATE aacpacker_lib)
    target_compile_definitions(aacpacker PRIVATE AACPACKER_VERSION="${PROJECT_VERSION}")
    if(MSVC)
        target_compile_options(aacpacker PRIVATE /W4 /permissive-)
    else()
        target_compile_options(aacpacker PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow)
    endif()
    install(TARGETS aacpacker DESTINATION bin)
endif()

if(AACPACKER_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

if(AACPACKER_BUILD_FUZZER)
    add_executable(fuzz_process tests/fuzz_process.cpp)
    target_link_libraries(fuzz_process PRIVATE aacpacker_lib)
    target_compile_options(fuzz_process PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
    target_link_options(fuzz_process PRIVATE -fsanitize=fuzzer,address,undefined)
endif()
