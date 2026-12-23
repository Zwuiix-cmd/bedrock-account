#include "internal.hpp"

#include <Windows.h>
#include <winhttp.h>

#include <atomic>
#include <memory>

namespace bedrock::account::detail {
    namespace {
        struct HandleCloser {
            void operator()(HINTERNET handle) const {
                WinHttpCloseHandle(handle);
            }
        };

        using Handle = std::unique_ptr<void, HandleCloser>;

        // Every URL and header of the library is ASCII.
        std::wstring widen(const std::string& text) {
            return std::wstring(text.begin(), text.end());
        }

        // Closing the handle is the documented way to abort a blocking WinHTTP call from another thread.
        class ActiveRequest {
        private:
            std::atomic<HINTERNET> handle;

        public:
            explicit ActiveRequest(HINTERNET handle) : handle(handle) {}

            ActiveRequest(const ActiveRequest&) = delete;
            ActiveRequest& operator=(const ActiveRequest&) = delete;

            ~ActiveRequest() {
                this->close();
            }

            void close() {
                if (const auto active = this->handle.exchange(nullptr))
                    WinHttpCloseHandle(active);
            }
        };

        bool readBody(HINTERNET request, std::string& body) {
            for (;;) {
                DWORD available = 0;
                if (!WinHttpQueryDataAvailable(request, &available))
                    return false;

                if (available == 0)
                    return true;

                const auto offset = body.size();
                if (offset + available > 8 * 1024 * 1024)
                    return false;

                body.resize(offset + available);
                DWORD read = 0;
                if (!WinHttpReadData(request, body.data() + offset, available, &read))
                    return false;

                body.resize(offset + read);
                if (read == 0)
                    return true;
            }
        }
    }

    Response sendHttps(const Request& input, std::stop_token stop) {
        const auto url = widen(input.url);
        wchar_t host[256]{};
        URL_COMPONENTS parts{.dwStructSize = sizeof(parts)};
        parts.dwSchemeLength = static_cast<DWORD>(-1);
        parts.lpszHostName = host;
        parts.dwHostNameLength = static_cast<DWORD>(std::size(host));
        parts.dwUrlPathLength = static_cast<DWORD>(-1);
        if (!WinHttpCrackUrl(url.c_str(), 0, 0, &parts) || parts.nScheme != INTERNET_SCHEME_HTTPS)
            return {};

        const Handle session(WinHttpOpen(nullptr, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
                                         WINHTTP_NO_PROXY_BYPASS, 0));
        if (!session)
            return {};

        if (!WinHttpSetTimeouts(session.get(), 5000, 5000, 5000, 10000))
            return {};

        const Handle connection(WinHttpConnect(session.get(), host, parts.nPort, 0));
        if (!connection)
            return {};

        std::string method = BEDROCK_STR("GET");
        if (!input.body.empty())
            method = BEDROCK_STR("POST");

        const auto request = WinHttpOpenRequest(connection.get(), widen(method).c_str(), parts.lpszUrlPath, nullptr,
                                                WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
        if (!request)
            return {};

        ActiveRequest active(request);
        const std::stop_callback cancel(stop, [&active] {
            active.close();
        });

        DWORD redirects = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        if (!WinHttpSetOption(request, WINHTTP_OPTION_REDIRECT_POLICY, &redirects, sizeof(redirects)))
            return {};

        std::string headers;
        const auto addHeader = [&headers](const std::string& name, const std::string& value) {
            headers += name + BEDROCK_STR(": ") + value + BEDROCK_STR("\r\n");
        };
        if (!input.contentType.empty())
            addHeader(BEDROCK_STR("Content-Type"), input.contentType);

        for (const auto& [name, value] : input.headers)
            addHeader(name, value);

        const auto wideHeaders = widen(headers);
        const wchar_t* headerData = WINHTTP_NO_ADDITIONAL_HEADERS;
        if (!wideHeaders.empty())
            headerData = wideHeaders.c_str();

        const auto size = static_cast<DWORD>(input.body.size());
        if (!WinHttpSendRequest(request, headerData, static_cast<DWORD>(wideHeaders.size()),
                                const_cast<char*>(input.body.data()), size, size, 0))
            return {};

        if (!WinHttpReceiveResponse(request, nullptr))
            return {};

        DWORD status = 0;
        DWORD statusSize = sizeof(status);
        if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                 WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX))
            return {};

        Response response{status, {}};
        if (!readBody(request, response.body))
            return {};

        return response;
    }
}
