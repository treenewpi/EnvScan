cmake_minimum_required(VERSION 3.22.1)
project(envscan LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

file(GLOB_RECURSE ALL_CHECK_C_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/checks/*/*.c"
)
list(SORT ALL_CHECK_C_SOURCES)

add_library(envscan SHARED
    ${ALL_CHECK_C_SOURCES}
    "${CMAKE_CURRENT_SOURCE_DIR}/support/core_probe_state.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/jni/risk_jni_bridge.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/jni/envscan_jni.c"
)

target_include_directories(envscan PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

find_library(ANDROID_LOG_LIB log)
target_link_libraries(envscan PRIVATE ${ANDROID_LOG_LIB} ${CMAKE_DL_LIBS} m)
target_compile_options(envscan PRIVATE -Wall -Wextra -Werror -fvisibility=hidden)
target_link_options(envscan PRIVATE "-Wl,-z,max-page-size=16384")
