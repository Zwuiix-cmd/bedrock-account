#include "internal.hpp"

#include <Windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <thread>

namespace bedrock::account::detail {
    namespace {
        using namespace std::chrono;

        std::string escape(std::string_view value) {
            const std::string hex = BEDROCK_STR("0123456789ABCDEF");
            std::string encoded;
            for (const unsigned char c : value) {
                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
                    || c == '.') {
                    encoded.push_back(c);
                    continue;
                }

                encoded.push_back('%');
                encoded.push_back(hex[c >> 4]);
                encoded.push_back(hex[c & 15]);
            }
            return encoded;
        }

        std::string unescape(std::string_view value) {
            std::string decoded;
            for (std::size_t i = 0; i < value.size(); ++i) {
                unsigned byte = 0;
                const auto* digits = value.data() + i + 1;
                if (value[i] != '%' || i + 2 >= value.size()
                    || std::from_chars(digits, digits + 2, byte, 16).ptr != digits + 2) {
                    decoded.push_back(value[i]);
                    continue;
                }

                decoded.push_back(static_cast<char>(byte));
                i += 2;
            }
            return decoded;
        }

        std::string queryValue(std::string_view url, const std::string& name) {
            auto query = url.substr(std::min(url.find('?'), url.size()));
            query = query.substr(0, query.find('#'));
            while (!query.empty()) {
                query.remove_prefix(1);
                const auto part = query.substr(0, query.find('&'));
                if (part.starts_with(name) && part.size() > name.size() && part[name.size()] == '=')
                    return unescape(part.substr(name.size() + 1));

                query.remove_prefix(part.size());
            }
            return {};
        }

        std::string randomText() {
            std::array<char, 32> bytes{};
            if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(bytes.data()), static_cast<ULONG>(bytes.size()),
                                BCRYPT_USE_SYSTEM_PREFERRED_RNG)
                < 0)
                return {};

            return encode(std::string_view(bytes.data(), bytes.size()), true);
        }

        std::string challenge(std::string verifier) {
            std::array<char, 32> hash{};
            if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, reinterpret_cast<PUCHAR>(verifier.data()),
                           static_cast<ULONG>(verifier.size()), reinterpret_cast<PUCHAR>(hash.data()),
                           static_cast<ULONG>(hash.size()))
                < 0)
                return {};

            return encode(std::string_view(hash.data(), hash.size()), true);
        }

        struct LiveTokens {
            std::string access;
            std::string refresh;
        };

        using SignIn = std::function<Result<LiveTokens>()>;

        std::string tokenUrl() {
            return BEDROCK_STR("https://login.live.com/oauth20_token.srf");
        }

        std::string formType() {
            return BEDROCK_STR("application/x-www-form-urlencoded");
        }

        std::string clientParams(const Config& config) {
            return BEDROCK_STR("client_id=") + escape(config.clientId)
                   + BEDROCK_STR("&scope=service%3A%3Auser.auth.xboxlive.com%3A%3AMBI_SSL");
        }

        Result<LiveTokens> parseTokens(const Json& data) {
            LiveTokens tokens{
                    data.at(BEDROCK_STR("access_token")).get<std::string>(),
                    data.value(BEDROCK_STR("refresh_token"), std::string{}),
            };
            if (tokens.access.empty())
                return std::unexpected(BEDROCK_STR("microsoft"));

            return tokens;
        }

        Result<LiveTokens> renew(const Transport& send, const std::string& refreshToken, const Config& config,
                                 std::stop_token stop) {
            const auto params = clientParams(config) + BEDROCK_STR("&grant_type=refresh_token&refresh_token=")
                                + escape(refreshToken);
            const auto response = send({tokenUrl(), params, {}, formType()}, stop);
            if (response.status == 0)
                return std::unexpected(BEDROCK_STR("transport"));

            const auto data = Json::parse(response.body);
            if (response.status != 200) {
                if (data.value(BEDROCK_STR("error"), std::string{}) == BEDROCK_STR("invalid_grant"))
                    return std::unexpected(BEDROCK_STR("expired"));

                return std::unexpected(BEDROCK_STR("microsoft"));
            }

            auto tokens = parseTokens(data);
            if (tokens && tokens->refresh.empty())
                tokens->refresh = refreshToken;

            return tokens;
        }

        Result<LiveTokens> openWindow(const Transport& send, const SignInWindow& window, const Config& config,
                                      std::stop_token stop) {
            const auto state = randomText();
            const auto verifier = randomText();
            const auto hashed = challenge(verifier);
            if (state.empty() || verifier.empty() || hashed.empty())
                return std::unexpected(BEDROCK_STR("window"));

            std::string url = BEDROCK_STR("https://login.live.com/oauth20_authorize.srf?");
            url += clientParams(config);
            url += BEDROCK_STR("&response_type=code&display=touch&prompt=select_account&redirect_uri=");
            url += escape(config.redirectUri);
            url += BEDROCK_STR("&state=");
            url += escape(state);
            url += BEDROCK_STR("&code_challenge_method=S256&code_challenge=");
            url += escape(hashed);

            const auto answer = window(url, config.redirectUri, stop);
            if (stop.stop_requested())
                return std::unexpected(BEDROCK_STR("cancelled"));

            if (!answer)
                return std::unexpected(answer.error());

            if (!answer->starts_with(config.redirectUri) || queryValue(*answer, BEDROCK_STR("state")) != state)
                return std::unexpected(BEDROCK_STR("protocol"));

            const auto error = queryValue(*answer, BEDROCK_STR("error"));
            if (error == BEDROCK_STR("access_denied"))
                return std::unexpected(BEDROCK_STR("denied"));

            const auto code = queryValue(*answer, BEDROCK_STR("code"));
            if (!error.empty() || code.empty())
                return std::unexpected(BEDROCK_STR("microsoft"));

            auto params = clientParams(config);
            params += BEDROCK_STR("&grant_type=authorization_code&code=");
            params += escape(code);
            params += BEDROCK_STR("&redirect_uri=");
            params += escape(config.redirectUri);
            params += BEDROCK_STR("&code_verifier=");
            params += escape(verifier);
            const auto response = send({tokenUrl(), params, {}, formType()}, stop);
            if (response.status == 0)
                return std::unexpected(BEDROCK_STR("transport"));

            if (response.status != 200)
                return std::unexpected(BEDROCK_STR("microsoft"));

            return parseTokens(Json::parse(response.body));
        }

        Result<LiveTokens> requestCode(const Transport& send, const DevicePrompt& prompt, const Config& config,
                                       std::stop_token stop) {
            const std::string codeUrl = BEDROCK_STR("https://login.live.com/oauth20_connect.srf");
            const auto params = clientParams(config);
            const auto response =
                    send({codeUrl, params + BEDROCK_STR("&response_type=device_code"), {}, formType()}, stop);
            if (response.status != 200)
                return std::unexpected(BEDROCK_STR("device"));

            const auto device = Json::parse(response.body);
            const auto uri = device.value(BEDROCK_STR("verification_uri"),
                                          device.value(BEDROCK_STR("verification_url"), std::string{}));
            const auto code = device.at(BEDROCK_STR("user_code")).get<std::string>();
            const auto secret = device.at(BEDROCK_STR("device_code")).get<std::string>();
            if (!uri.starts_with(BEDROCK_STR("https://")) || code.empty() || secret.empty())
                return std::unexpected(BEDROCK_STR("device"));

            const auto lifetime = std::clamp(device.value(BEDROCK_STR("expires_in"), 900), 0, 900);
            const auto deadline = steady_clock::now() + seconds(lifetime);
            auto interval = seconds(std::clamp(device.value(BEDROCK_STR("interval"), 5), 1, 900));
            const Request poll{
                    tokenUrl(),
                    params
                            + BEDROCK_STR(
                                    "&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=")
                            + escape(secret),
                    {},
                    formType()};
            if (stop.stop_requested())
                return std::unexpected(BEDROCK_STR("cancelled"));

            prompt(uri, code);
            while (steady_clock::now() < deadline) {
                const auto next = std::min(deadline, steady_clock::now() + interval);
                while (steady_clock::now() < next) {
                    if (stop.stop_requested())
                        return std::unexpected(BEDROCK_STR("cancelled"));

                    std::this_thread::sleep_for(milliseconds(100));
                }

                if (steady_clock::now() >= deadline)
                    break;

                const auto result = send(poll, stop);
                if (result.status == 0)
                    return std::unexpected(BEDROCK_STR("transport"));

                const auto data = Json::parse(result.body);
                if (result.status == 200)
                    return parseTokens(data);

                const auto error = data.value(BEDROCK_STR("error"), std::string{});
                if (error == BEDROCK_STR("slow_down"))
                    interval += seconds(5);
                else if (error == BEDROCK_STR("access_denied") || error == BEDROCK_STR("authorization_declined"))
                    return std::unexpected(BEDROCK_STR("denied"));
                else if (error == BEDROCK_STR("expired_token"))
                    return std::unexpected(BEDROCK_STR("expired"));
                else if (error != BEDROCK_STR("authorization_pending"))
                    return std::unexpected(BEDROCK_STR("microsoft"));
            }

            return std::unexpected(BEDROCK_STR("expired"));
        }

        Result<Tokens> complete(const Transport& send, const SignIn& signIn, void* key, const std::string& clientData,
                                const Config& config, std::stop_token stop) {
            if (stop.stop_requested())
                return std::unexpected(BEDROCK_STR("cancelled"));

            if (!send || !Json::parse(clientData, nullptr, false).is_object())
                return std::unexpected(BEDROCK_STR("arguments"));

            const auto publicKey = exportPublicKey(key);
            if (publicKey.empty())
                return std::unexpected(BEDROCK_STR("key"));

            if (config.gameVersion.empty()
                || config.gameVersion.find_first_not_of(BEDROCK_STR("0123456789.")) != std::string::npos)
                return std::unexpected(BEDROCK_STR("version"));

            if (config.clientId.empty() || config.deviceType.empty() || config.deviceVersion.empty())
                return std::unexpected(BEDROCK_STR("arguments"));

            try {
                auto live = signIn();
                if (stop.stop_requested())
                    return std::unexpected(BEDROCK_STR("cancelled"));

                if (!live)
                    return std::unexpected(live.error());

                auto xbl = xbox(send, live->access, config, stop);
                if (stop.stop_requested())
                    return std::unexpected(BEDROCK_STR("cancelled"));

                if (!xbl)
                    return std::unexpected(xbl.error());

                auto tokens = bedrock(send, *xbl, publicKey, config.gameVersion, stop);
                if (stop.stop_requested())
                    return std::unexpected(BEDROCK_STR("cancelled"));

                if (!tokens)
                    return std::unexpected(tokens.error());

                auto result = seal(key, publicKey, *tokens, clientData);
                if (!result)
                    return result;

                result->refreshToken = std::move(live->refresh);
                loadProfile(send, xbl->xbox, result->account, stop);
                result->session = {result->account.xuid,   config.gameVersion,         std::move(xbl->xbox),
                                   std::move(xbl->realms), std::move(tokens->session), std::move(tokens->entity)};
                return result;
            } catch (const Json::exception&) {
                return std::unexpected(BEDROCK_STR("protocol"));
            }
        }
    }

    Result<Tokens> authenticate(const Transport& send, const DevicePrompt& prompt, void* key,
                                const std::string& clientData, const Config& config, std::stop_token stop) {
        if (!prompt)
            return std::unexpected(BEDROCK_STR("arguments"));

        const auto signIn = [&] {
            return requestCode(send, prompt, config, stop);
        };
        return complete(send, signIn, key, clientData, config, stop);
    }

    Result<Tokens> authenticateWithWindow(const Transport& send, const SignInWindow& window, void* key,
                                          const std::string& clientData, const Config& config, std::stop_token stop) {
        if (!window)
            return std::unexpected(BEDROCK_STR("arguments"));

        if (config.redirectUri.empty())
            return std::unexpected(BEDROCK_STR("unsupported"));

        const auto signIn = [&] {
            return openWindow(send, window, config, stop);
        };
        return complete(send, signIn, key, clientData, config, stop);
    }

    Result<Tokens> refresh(const Transport& send, const std::string& refreshToken, void* key,
                           const std::string& clientData, const Config& config, std::stop_token stop) {
        if (refreshToken.empty())
            return std::unexpected(BEDROCK_STR("arguments"));

        const auto signIn = [&] {
            return renew(send, refreshToken, config, stop);
        };
        return complete(send, signIn, key, clientData, config, stop);
    }
}

namespace bedrock::account {
    Result<Tokens> authenticate(const DevicePrompt& prompt, void* key, const std::string& clientData,
                                const Config& config, std::stop_token stop) {
        return detail::authenticate(detail::sendHttps, prompt, key, clientData, config, stop);
    }

    Result<Tokens> authenticateWithWindow(const SignInWindow& window, void* key, const std::string& clientData,
                                          const Config& config, std::stop_token stop) {
        return detail::authenticateWithWindow(detail::sendHttps, window, key, clientData, config, stop);
    }

    Result<Tokens> refresh(const std::string& refreshToken, void* key, const std::string& clientData,
                           const Config& config, std::stop_token stop) {
        return detail::refresh(detail::sendHttps, refreshToken, key, clientData, config, stop);
    }
}
