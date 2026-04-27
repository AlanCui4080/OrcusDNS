cmake_minimum_required(VERSION 3.31)

project(OrcusDNS
    VERSION 0.0.1
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_compile_options(-Wall -Wextra)

find_package(Boost REQUIRED)
find_package(spdlog REQUIRED)

set(ORCUSDNS_SOURCES
    src/main.cpp
    src/resolver.cpp
    src/server.cpp
)

add_executable(orcusdnsd ${ORCUSDNS_SOURCES})
target_include_directories(orcusdnsd PRIVATE include)
target_link_libraries(orcusdnsd PRIVATE spdlog::spdlog Boost::headers)