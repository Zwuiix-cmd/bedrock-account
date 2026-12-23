#pragma once

#include <bedrock-account/login.hpp>
#include <bedrock-account/services.hpp>
#include <nlohmann/json.hpp>
#include <string_view>
#include <utility>
#include <vector>

// The application can define BEDROCK_STR in a force-included header to transform every string of the library.
// The replacement may yield const char* or std::string.
#ifndef BEDROCK_STR
#define BEDROCK_STR(str) str
#endif

namespace bedrock::account::detail {
    using Json = nlohmann::json;

    using Headers = std::vector<std::pair<std::string, std::string>>;

    struct Request {
        std::string url;
        std::string body;
        Headers headers;
        std::string contentType;
    };

    struct Response {
        unsigned status;
        std::string body;
    };

    using Transport = std::function<Response(const Request&, std::stop_token)>;

    struct XboxTokens {
        std::string playfab;
        std::string minecraft;
        std::string xbox;
        std::string realms;
    };

    struct BedrockTokens {
        std::string multiplayer;
        std::vector<std::string> chain;
        std::string session;
        std::string entity;
    };

    void loadProfile(const Transport& send, const std::string& authorization, Account& account, std::stop_token stop);
    Result<Json> requestJson(const Transport& send, Request request, std::stop_token stop, const std::string& stage);
    Response sendHttps(const Request& input, std::stop_token stop);
    Result<Tokens> authenticate(const Transport& send, const DevicePrompt& prompt, void* key,
                                const std::string& clientData, const Config& config, std::stop_token stop);
    Result<Tokens> authenticateWithWindow(const Transport& send, const SignInWindow& window, void* key,
                                          const std::string& clientData, const Config& config, std::stop_token stop);
    Result<Tokens> refresh(const Transport& send, const std::string& refreshToken, void* key,
                           const std::string& clientData, const Config& config, std::stop_token stop);
    Result<XboxTokens> xbox(const Transport& send, const std::string& accessToken, const Config& config,
                            std::stop_token stop);
    Result<BedrockTokens> bedrock(const Transport& send, const XboxTokens& xboxTokens, const std::string& publicKey,
                                  const std::string& version, std::stop_token stop);
    Result<std::string> multiplayerToken(const Transport& send, const std::string& authorization,
                                         const std::string& publicKey, std::stop_token stop);
    Result<std::vector<Friend>> friends(const Transport& send, const Session& session, std::stop_token stop);
    Result<Presence> presence(const Transport& send, const Session& session, std::stop_token stop);
    Result<std::vector<Game>> games(const Transport& send, const Session& session, std::stop_token stop);
    Result<std::vector<Achievement>> achievements(const Transport& send, const Session& session,
                                                  const std::string& gameId, std::stop_token stop);
    Result<Inventory> inventory(const Transport& send, const Session& session, std::stop_token stop);
    Result<std::vector<Realm>> realms(const Transport& send, const Session& session, std::stop_token stop);
    bool verify(const Transport& send, const std::string& issuer, const std::string& token,
                const std::string& publicKey, std::stop_token stop);
    // The token must have been verified first.
    Account readAccount(const std::string& token);
    std::string exportPublicKey(void* key);
    Result<Tokens> seal(void* key, const std::string& publicKey, BedrockTokens tokens, const std::string& clientData);
    std::string encode(std::string_view bytes, bool urlSafe = false);
    std::string decode(std::string_view encoded);
    std::string uuid();
}
