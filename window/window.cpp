#include "../src/internal.hpp"

#include <bedrock-account/window.hpp>

#include <Windows.h>
#include <objbase.h>

#include <WebView2.h>
#include <wrl/client.h>
#include <wrl/event.h>

#include <chrono>
#include <filesystem>
#include <optional>
#include <system_error>
#include <thread>

namespace bedrock::account {
    namespace {
        using Microsoft::WRL::Callback;
        using Microsoft::WRL::ComPtr;

        std::wstring widen(const std::string& text) {
            const auto size = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
            std::wstring wide(size, L'\0');
            MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), wide.data(), size);
            return wide;
        }

        std::string narrow(const std::wstring& text) {
            const auto length = static_cast<int>(text.size());
            const auto size = WideCharToMultiByte(CP_UTF8, 0, text.data(), length, nullptr, 0, nullptr, nullptr);
            std::string result(size, '\0');
            WideCharToMultiByte(CP_UTF8, 0, text.data(), length, result.data(), size, nullptr, nullptr);
            return result;
        }

        std::filesystem::path findRuntime() {
            const auto key = widen(BEDROCK_STR(
                    "Software\\Microsoft\\EdgeUpdate\\ClientState\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"));
            const auto value = widen(BEDROCK_STR("EBWebView"));
            for (const auto root : {HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER}) {
                wchar_t folder[MAX_PATH]{};
                DWORD size = sizeof(folder);
                if (RegGetValueW(root, key.c_str(), value.c_str(), RRF_RT_REG_SZ | RRF_SUBKEY_WOW6432KEY, nullptr,
                                 folder, &size)
                    != ERROR_SUCCESS)
                    continue;

                std::error_code error;
                const auto library = std::filesystem::path(folder)
                                     / widen(BEDROCK_STR("EBWebView\\x64\\EmbeddedBrowserWebView.dll"));
                if (std::filesystem::exists(library, error))
                    return library;
            }
            return {};
        }

        // Replaces the SDK loader, whose static library relies on compiler TLS and breaks manually mapped modules. The
        // runtime stays loaded because it owns threads that outlive the window.
        HRESULT createEnvironment(const std::filesystem::path& data,
                                  ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler* handler) {
            const auto path = findRuntime();
            if (path.empty())
                return E_FAIL;

            const auto library = LoadLibraryExW(path.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
            if (!library)
                return E_FAIL;

            using Create =
                    HRESULT(STDMETHODCALLTYPE*)(bool checkRunning, int runtimeType, PCWSTR data, IUnknown* options,
                                                ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler*);
            const std::string name = BEDROCK_STR("CreateWebViewEnvironmentWithOptionsInternal");
            const auto create = reinterpret_cast<Create>(GetProcAddress(library, name.c_str()));
            if (!create)
                return E_FAIL;

            return create(true, 0, data.c_str(), nullptr, handler);
        }

        class Window {
        private:
            HWND handle = nullptr;
            ComPtr<ICoreWebView2Controller> controller;
            ComPtr<ICoreWebView2> view;
            std::wstring url;
            std::wstring redirect;
            std::optional<std::string> answer;
            bool failed = false;
            bool closed = false;

            static LRESULT CALLBACK procedure(HWND handle, UINT message, WPARAM wParam, LPARAM lParam) {
                auto* self = reinterpret_cast<Window*>(GetWindowLongPtrW(handle, GWLP_USERDATA));
                if (message == WM_SIZE && self)
                    self->resize();

                if (message == WM_DESTROY)
                    PostQuitMessage(0);

                return DefWindowProcW(handle, message, wParam, lParam);
            }

            void resize() {
                if (!this->controller)
                    return;

                RECT bounds{};
                GetClientRect(this->handle, &bounds);
                this->controller->put_Bounds(bounds);
            }

            void fail() {
                this->failed = true;
                PostMessageW(this->handle, WM_CLOSE, 0, 0);
            }

            HRESULT onNavigation(ICoreWebView2NavigationStartingEventArgs* args) {
                LPWSTR uri = nullptr;
                if (FAILED(args->get_Uri(&uri)))
                    return S_OK;

                const std::wstring target = uri;
                CoTaskMemFree(uri);
                if (!target.starts_with(this->redirect))
                    return S_OK;

                args->put_Cancel(TRUE);
                this->answer = narrow(target);
                PostMessageW(this->handle, WM_CLOSE, 0, 0);
                return S_OK;
            }

            HRESULT onController(HRESULT result, ICoreWebView2Controller* created) {
                if (this->closed) {
                    if (created)
                        created->Close();

                    return S_OK;
                }

                if (FAILED(result) || !created) {
                    this->fail();
                    return S_OK;
                }

                this->controller = created;
                if (FAILED(created->get_CoreWebView2(&this->view))) {
                    this->fail();
                    return S_OK;
                }

                ComPtr<ICoreWebView2Settings> settings;
                if (SUCCEEDED(this->view->get_Settings(&settings)))
                    settings->put_AreDevToolsEnabled(FALSE);

                EventRegistrationToken token{};
                const auto starting = Callback<ICoreWebView2NavigationStartingEventHandler>(
                        [this](ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs* args) {
                            return this->onNavigation(args);
                        });
                if (FAILED(this->view->add_NavigationStarting(starting.Get(), &token))) {
                    this->fail();
                    return S_OK;
                }

                this->resize();
                if (FAILED(this->view->Navigate(this->url.c_str())))
                    this->fail();

                return S_OK;
            }

            HRESULT onEnvironment(HRESULT result, ICoreWebView2Environment* environment) {
                if (this->closed)
                    return S_OK;

                ComPtr<ICoreWebView2Environment10> factory;
                ComPtr<ICoreWebView2ControllerOptions> options;
                if (FAILED(result) || !environment || FAILED(environment->QueryInterface(IID_PPV_ARGS(&factory)))
                    || FAILED(factory->CreateCoreWebView2ControllerOptions(&options))
                    || FAILED(options->put_IsInPrivateModeEnabled(TRUE))) {
                    this->fail();
                    return S_OK;
                }

                const auto created = Callback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler>(
                        [this](HRESULT status, ICoreWebView2Controller* view) {
                            return this->onController(status, view);
                        });
                if (FAILED(factory->CreateCoreWebView2ControllerWithOptions(this->handle, options.Get(),
                                                                            created.Get())))
                    this->fail();

                return S_OK;
            }

        public:
            Window(const std::string& url, const std::string& redirect) : url(widen(url)), redirect(widen(redirect)) {}

            Window(const Window&) = delete;
            Window& operator=(const Window&) = delete;

            Result<std::string> run(const std::string& title, const std::filesystem::path& data, std::stop_token stop) {
                const auto instance = GetModuleHandleW(nullptr);
                const auto name = widen(BEDROCK_STR("BedrockAccount") + detail::uuid());
                WNDCLASSEXW type{.cbSize = sizeof(type)};
                type.lpfnWndProc = procedure;
                type.hInstance = instance;
                type.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
                type.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
                type.lpszClassName = name.c_str();
                if (!RegisterClassExW(&type))
                    return std::unexpected(BEDROCK_STR("window"));

                const auto dpi = static_cast<int>(GetDpiForSystem());
                const auto width = MulDiv(500, dpi, USER_DEFAULT_SCREEN_DPI);
                const auto height = MulDiv(650, dpi, USER_DEFAULT_SCREEN_DPI);
                const auto x = (GetSystemMetrics(SM_CXSCREEN) - width) / 2;
                const auto y = (GetSystemMetrics(SM_CYSCREEN) - height) / 2;
                this->handle = CreateWindowExW(0, name.c_str(), widen(title).c_str(), WS_OVERLAPPEDWINDOW, x, y, width,
                                               height, nullptr, nullptr, instance, nullptr);
                if (!this->handle) {
                    UnregisterClassW(name.c_str(), instance);
                    return std::unexpected(BEDROCK_STR("window"));
                }

                SetWindowLongPtrW(this->handle, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(this));
                ShowWindow(this->handle, SW_SHOW);
                SetForegroundWindow(this->handle);

                const auto created = Callback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler>(
                        [this](HRESULT status, ICoreWebView2Environment* environment) {
                            return this->onEnvironment(status, environment);
                        });
                if (FAILED(createEnvironment(data, created.Get())))
                    this->fail();

                {
                    const std::stop_callback cancel(stop, [handle = this->handle] {
                        PostMessageW(handle, WM_CLOSE, 0, 0);
                    });

                    MSG message{};
                    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
                        TranslateMessage(&message);
                        DispatchMessageW(&message);
                    }
                }

                this->closed = true;
                if (this->controller)
                    this->controller->Close();

                this->view.Reset();
                this->controller.Reset();
                UnregisterClassW(name.c_str(), instance);
                if (this->answer)
                    return *this->answer;

                if (this->failed)
                    return std::unexpected(BEDROCK_STR("window"));

                return std::unexpected(BEDROCK_STR("cancelled"));
            }
        };

        // The browser process releases its files shortly after the window closes.
        void removeData(const std::filesystem::path& data) {
            std::error_code error;
            for (int attempt = 0; attempt < 50; ++attempt) {
                std::filesystem::remove_all(data, error);
                if (!error)
                    return;

                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }
    }

    SignInWindow makeSignInWindow(std::string title) {
        return [title = std::move(title)](std::string url, std::string redirect,
                                          std::stop_token stop) -> Result<std::string> {
            Result<std::string> result = std::unexpected(BEDROCK_STR("window"));
            // WebView2 needs a single-threaded apartment, which the calling thread may not be.
            std::thread worker([&] {
                // Outlives CoUninitialize, which can still deliver pending callbacks.
                Window window(url, redirect);
                if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)))
                    return;

                std::error_code error;
                const auto id = detail::uuid();
                const auto directory = std::filesystem::temp_directory_path(error);
                if (!error && !id.empty()) {
                    const auto data = directory / widen(BEDROCK_STR("bedrock-account-") + id);
                    result = window.run(title, data, stop);
                    removeData(data);
                }
                CoUninitialize();
            });
            worker.join();
            return result;
        };
    }
}
