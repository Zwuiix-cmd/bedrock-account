cmake_minimum_required(VERSION 3.24)
project(bedrock-account VERSION 1.0.0 LANGUAGES CXX)

if(NOT TARGET nlohmann_json::nlohmann_json)
    find_package(nlohmann_json 3.11 CONFIG REQUIRED)
endif()

file(GLOB_RECURSE SOURCE_FILES CONFIGURE_DEPENDS "src/*.hpp" "src/*.cpp")
add_library(bedrock-account STATIC ${SOURCE_FILES})
add_library(bedrock-account::bedrock-account ALIAS bedrock-account)
target_compile_features(bedrock-account PUBLIC cxx_std_23)
target_include_directories(bedrock-account PUBLIC include)
target_compile_definitions(bedrock-account PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_link_libraries(bedrock-account PRIVATE nlohmann_json::nlohmann_json bcrypt crypt32 ole32 winhttp)

option(BEDROCK_ACCOUNT_WINDOW "Build the WebView2 sign-in window" OFF)
if(BEDROCK_ACCOUNT_WINDOW)
    include(FetchContent)
    FetchContent_Declare(
            webview2
            URL https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/1.0.4402.50/microsoft.web.webview2.1.0.4402.50.nupkg
            URL_HASH SHA256=ce932a5fc2e49a050839434eec3d31f8ff0b7cb8e2ffcc79cb541b256f4b1f2b
            DOWNLOAD_NAME webview2.zip
    )
    FetchContent_MakeAvailable(webview2)

    add_library(bedrock-account-window STATIC include/bedrock-account/window.hpp window/window.cpp)
    add_library(bedrock-account::window ALIAS bedrock-account-window)
    target_compile_definitions(bedrock-account-window PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
    target_include_directories(bedrock-account-window PRIVATE "${webview2_SOURCE_DIR}/build/native/include")
    target_link_libraries(bedrock-account-window
            PUBLIC bedrock-account
            PRIVATE nlohmann_json::nlohmann_json advapi32 ole32 user32
    )
endif()

if(PROJECT_IS_TOP_LEVEL)
    include(CTest)
    if(BUILD_TESTING)
        add_executable(login_tests tests/login.cpp)
        target_link_libraries(login_tests PRIVATE bedrock-account nlohmann_json::nlohmann_json bcrypt)
        add_test(NAME login_tests COMMAND login_tests)
    endif()
endif()
