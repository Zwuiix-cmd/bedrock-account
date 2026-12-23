#pragma once

#include <bedrock-account/login.hpp>

#include <string>

namespace bedrock::account {
    // Microsoft sign-in page in a WebView2 window. Only available with the BEDROCK_ACCOUNT_WINDOW CMake option. The
    // session is private: nothing is kept once the window closes. The "window" error means that WebView2 is missing.
    [[nodiscard]] SignInWindow makeSignInWindow(std::string title);
}
