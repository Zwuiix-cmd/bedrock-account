#include "internal.hpp"

#include <algorithm>

namespace bedrock::account::detail {
    namespace {
        bool validAuthorization(std::string_view value, std::string_view prefix) {
            if (!value.starts_with(prefix) || value.size() == prefix.size())
                return false;

            return std::ranges::all_of(value.substr(prefix.size()), [](unsigned char ch) {
                return ch > 0x20 && ch < 0x7f;
            });
        }
    }

    Result<Json> requestJson(const Transport& send, Request request, std::stop_token stop, const std::string& stage) {
        if (stop.stop_requested())
            return std::unexpected(BEDROCK_STR("Authentication cancelled"));

        request.contentType = BEDROCK_STR("application/json");
        const auto response = send(request, stop);
        if (stop.stop_requested())
            return std::unexpected(BEDROCK_STR("Authentication cancelled"));

        if (response.status != 200)
            return std::unexpected(stage + BEDROCK_STR(" failed (HTTP ") + std::to_string(response.status)
                                   + BEDROCK_STR(")"));

        return Json::parse(response.body);
    }

    Result<std::string> multiplayerToken(const Transport& send, const std::string& authorization,
                                         const std::string& publicKey, std::stop_token stop) {
        const std::string origin = BEDROCK_STR("https://authorization.franchise.minecraft-services.net");
        const std::string stage = BEDROCK_STR("Minecraft multiplayer session");
        try {
            const auto response =
                    requestJson(send,
                                {
                                        .url = origin + BEDROCK_STR("/api/v1.0/multiplayer/session/start"),
                                        .body = Json{{BEDROCK_STR("publicKey"), publicKey}}.dump(),
                                        .headers = {{BEDROCK_STR("Accept"), BEDROCK_STR("application/json")},
                                                    {BEDROCK_STR("Authorization"), authorization}},
                                },
                                stop, stage);
            if (!response)
                return std::unexpected(response.error());

            auto token = response->at(BEDROCK_STR("result")).at(BEDROCK_STR("signedToken")).get<std::string>();
            const bool verified = !token.empty() && verify(send, origin + BEDROCK_STR("/"), token, publicKey, stop);
            if (stop.stop_requested())
                return std::unexpected(BEDROCK_STR("Authentication cancelled"));

            if (!verified)
                return std::unexpected(BEDROCK_STR("Invalid Minecraft multiplayer token"));

            return token;
        } catch (const Json::exception&) {
            return std::unexpected(stage + BEDROCK_STR(" failed"));
        }
    }

    Result<BedrockTokens> bedrock(const Transport& send, const XboxTokens& xboxTokens, const std::string& publicKey,
                                  const std::string& version, std::stop_token stop) {
        if (stop.stop_requested())
            return std::unexpected(BEDROCK_STR("Authentication cancelled"));

        if (!validAuthorization(xboxTokens.playfab, BEDROCK_STR("XBL3.0 x=")))
            return std::unexpected(BEDROCK_STR("Invalid PlayFab Xbox authorization"));

        if (!validAuthorization(xboxTokens.minecraft, BEDROCK_STR("XBL3.0 x=")))
            return std::unexpected(BEDROCK_STR("Invalid Minecraft Xbox authorization"));

        if (publicKey.empty())
            return std::unexpected(BEDROCK_STR("Missing Minecraft public key"));

        const std::string serviceOrigin = BEDROCK_STR("https://authorization.franchise.minecraft-services.net");
        const std::string issuer = serviceOrigin + BEDROCK_STR("/");
        const std::string title = BEDROCK_STR("20CA2");
        std::string stage = BEDROCK_STR("Minecraft discovery");

        try {
            const auto discovery = requestJson(
                    send,
                    {
                            .url = BEDROCK_STR(
                                           "https://client.discovery.minecraft-services.net/api/v1.0/discovery/MinecraftPE/builds/")
                                   + version,
                            .body = {},
                            .headers = {{BEDROCK_STR("User-Agent"), BEDROCK_STR("libhttpclient/1.0.0.0")}},
                    },
                    stop, stage);
            if (!discovery)
                return std::unexpected(discovery.error());

            const auto& auth = discovery->at(BEDROCK_STR("result"))
                                       .at(BEDROCK_STR("serviceEnvironments"))
                                       .at(BEDROCK_STR("auth"))
                                       .at(BEDROCK_STR("prod"));
            const auto discoveredService = auth.at(BEDROCK_STR("serviceUri")).get<std::string>();
            const auto discoveredIssuer = auth.at(BEDROCK_STR("issuer")).get<std::string>();
            if (discoveredService != serviceOrigin && discoveredService != issuer)
                return std::unexpected(BEDROCK_STR("Untrusted Minecraft authorization service"));

            if (discoveredIssuer != serviceOrigin && discoveredIssuer != issuer)
                return std::unexpected(BEDROCK_STR("Untrusted Minecraft issuer"));

            if (auth.at(BEDROCK_STR("playfabTitleId")) != title)
                return std::unexpected(BEDROCK_STR("Unexpected Minecraft PlayFab title"));

            stage = BEDROCK_STR("PlayFab Xbox login");
            const auto playfab =
                    requestJson(send,
                                {
                                        .url = BEDROCK_STR("https://20ca2.playfabapi.com/Client/LoginWithXbox"),
                                        .body =
                                                Json{
                                                        {BEDROCK_STR("TitleId"), title},
                                                        {BEDROCK_STR("CreateAccount"), true},
                                                        {BEDROCK_STR("XboxToken"), xboxTokens.playfab},
                                                }
                                                        .dump(),
                                        .headers = {},
                                },
                                stop, stage);
            if (!playfab)
                return std::unexpected(playfab.error());

            const auto ticket = playfab->at(BEDROCK_STR("data")).at(BEDROCK_STR("SessionTicket")).get<std::string>();
            if (ticket.empty())
                return std::unexpected(BEDROCK_STR("Missing PlayFab session ticket"));

            stage = BEDROCK_STR("Minecraft session");
            const auto deviceId = uuid();
            if (deviceId.empty())
                return std::unexpected(BEDROCK_STR("Missing Minecraft device ID"));

            const auto session = requestJson(
                    send,
                    {
                            .url = serviceOrigin + BEDROCK_STR("/api/v1.0/session/start"),
                            .body =
                                    Json{
                                            {BEDROCK_STR("device"),
                                             {
                                                     {BEDROCK_STR("applicationType"), BEDROCK_STR("MinecraftPE")},
                                                     {BEDROCK_STR("capabilities"), nullptr},
                                                     {BEDROCK_STR("gameVersion"), version},
                                                     {BEDROCK_STR("id"), deviceId},
                                                     {BEDROCK_STR("memory"), BEDROCK_STR("17179869184")},
                                                     {BEDROCK_STR("platform"), BEDROCK_STR("Windows10")},
                                                     {BEDROCK_STR("playFabTitleId"), title},
                                                     {BEDROCK_STR("storePlatform"), BEDROCK_STR("uwp.store")},
                                                     {BEDROCK_STR("type"), BEDROCK_STR("Windows10")},
                                             }},
                                            {BEDROCK_STR("user"),
                                             {
                                                     {BEDROCK_STR("language"), BEDROCK_STR("en")},
                                                     {BEDROCK_STR("languageCode"), BEDROCK_STR("en-US")},
                                                     {BEDROCK_STR("regionCode"), BEDROCK_STR("US")},
                                                     {BEDROCK_STR("token"), ticket},
                                                     {BEDROCK_STR("tokenType"), BEDROCK_STR("PlayFab")},
                                             }},
                                    }
                                            .dump(),
                            .headers = {{BEDROCK_STR("Accept"), BEDROCK_STR("application/json")},
                                        {BEDROCK_STR("User-Agent"), BEDROCK_STR("libhttpclient/1.0.0.0")}},
                    },
                    stop, stage);
            if (!session)
                return std::unexpected(session.error());

            const auto authorization =
                    session->at(BEDROCK_STR("result")).at(BEDROCK_STR("authorizationHeader")).get<std::string>();
            if (!validAuthorization(authorization, BEDROCK_STR("MCToken ")))
                return std::unexpected(BEDROCK_STR("Invalid Minecraft session authorization"));

            auto multiplayer = multiplayerToken(send, authorization, publicKey, stop);
            if (!multiplayer)
                return std::unexpected(multiplayer.error());

            BedrockTokens tokens;
            tokens.session = authorization;
            const Json::json_pointer entity(BEDROCK_STR("/data/EntityToken/EntityToken"));
            tokens.entity = playfab->value(entity, std::string{});
            tokens.multiplayer = std::move(*multiplayer);

            stage = BEDROCK_STR("Minecraft authentication chain");
            const auto chain =
                    requestJson(send,
                                {
                                        .url = BEDROCK_STR("https://multiplayer.minecraft.net/authentication"),
                                        .body = Json{{BEDROCK_STR("identityPublicKey"), publicKey}}.dump(),
                                        .headers =
                                                {
                                                        {BEDROCK_STR("Authorization"), xboxTokens.minecraft},
                                                        {BEDROCK_STR("User-Agent"), BEDROCK_STR("MCPE/Android")},
                                                        {BEDROCK_STR("Client-Version"), version},
                                                },
                                },
                                stop, stage);
            if (!chain)
                return std::unexpected(chain.error());

            tokens.chain = chain->at(BEDROCK_STR("chain")).get<std::vector<std::string>>();
            if (tokens.chain.empty())
                return std::unexpected(BEDROCK_STR("Empty Minecraft authentication chain"));

            if (std::ranges::any_of(tokens.chain, [](const std::string& entry) {
                    return entry.empty();
                }))
                return std::unexpected(BEDROCK_STR("Invalid Minecraft authentication chain"));

            if (stop.stop_requested())
                return std::unexpected(BEDROCK_STR("Authentication cancelled"));

            return tokens;
        } catch (const Json::exception&) {
            if (stop.stop_requested())
                return std::unexpected(BEDROCK_STR("Authentication cancelled"));

            return std::unexpected(stage + BEDROCK_STR(" failed"));
        }
    }
}
