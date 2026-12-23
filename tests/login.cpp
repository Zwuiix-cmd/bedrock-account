#include "../src/internal.hpp"

#include <Windows.h>
#include <bcrypt.h>

#include <stdexcept>

namespace {
    void check(bool valid) {
        if (!valid)
            throw std::runtime_error("login contract failed");
    }
}

int main() {
    using namespace bedrock::account;
    BCRYPT_KEY_HANDLE key = nullptr;
    check(BCryptGenerateKeyPair(BCRYPT_ECDSA_P384_ALG_HANDLE, &key, 384, 0) >= 0);
    check(BCryptFinalizeKeyPair(key, 0) >= 0);

    const auto publicKey = detail::exportPublicKey(key);
    check(detail::decode(publicKey).size() == 120);

    const auto header = detail::encode(R"({"x5u":"issuer"})", true);
    const auto identity = detail::encode(R"({"xname":"Player","xid":"2535400000000000","mid":"PLAYFAB"})", true);
    const auto multiplayer = "e30." + identity + ".sig";
    const auto sealed = detail::seal(key, publicKey, {multiplayer, {header + ".e30.sig"}}, R"({"a":1})");
    check(sealed && sealed->multiplayer == multiplayer);
    check(sealed->account.name == "Player" && sealed->account.xuid == "2535400000000000");
    check(sealed->account.uuid == "174319cc-f69f-30d8-a279-6ace57f2011e");
    check(sealed->account.playFabId == "PLAYFAB");

    const auto chain = detail::Json::parse(sealed->certificate).at("chain");
    check(chain.size() == 2 && chain.at(1) == header + ".e30.sig");
    const auto certificate = chain.at(0).get<std::string>();
    const auto claimsStart = certificate.find('.') + 1;
    const auto claims = certificate.substr(claimsStart, certificate.rfind('.') - claimsStart);
    check(detail::Json::parse(detail::decode(claims)).at("identityPublicKey") == "issuer");

    const auto split = sealed->clientDataJwt.rfind('.');
    auto signedInput = sealed->clientDataJwt.substr(0, split);
    auto signature = detail::decode(sealed->clientDataJwt.substr(split + 1));
    check(signedInput.ends_with("." + detail::encode(R"({"a":1})", true)));

    UCHAR digest[48]{};
    check(BCryptHash(BCRYPT_SHA384_ALG_HANDLE, nullptr, 0, reinterpret_cast<PUCHAR>(signedInput.data()),
                     static_cast<ULONG>(signedInput.size()), digest, sizeof(digest))
          >= 0);
    check(BCryptVerifySignature(key, nullptr, digest, sizeof(digest), reinterpret_cast<PUCHAR>(signature.data()),
                                static_cast<ULONG>(signature.size()), 0)
          >= 0);

    const auto bytes = std::string("\xfb\xff\0\x01", 4);
    check(detail::encode(bytes) == "+/8AAQ==");
    check(detail::encode(bytes, true) == "-_8AAQ");
    check(detail::decode("-_8AAQ") == bytes);

    auto config = makeConfig();
    config.gameVersion = "1.26.70";
    check(config.clientId == "0000000048183522" && config.deviceType == "Android");
    check(makeConfig(Platform::PlayStation).clientId == "000000004827c78e");

    check(detail::sendHttps({"http://example.invalid", {}, {}, {}}, {}).status == 0);

    unsigned requests = 0;
    unsigned prompts = 0;
    std::stop_source source;
    const DevicePrompt prompt = [&](std::string url, std::string code) {
        check(url == "https://example.invalid");
        check(code == "DISPLAY");
        ++prompts;
    };
    const detail::Transport send = [&](const detail::Request& request, std::stop_token) -> detail::Response {
        ++requests;
        if (requests == 1) {
            check(request.url == "https://login.live.com/oauth20_connect.srf");
            check(request.body.contains("&response_type=device_code"));
            check(request.body.starts_with("client_id=0000000048183522&"));
            return {200,
                    R"({"user_code":"DISPLAY","verification_uri":"https://example.invalid","device_code":"a+b=","interval":1})"};
        }

        check(request.url == "https://login.live.com/oauth20_token.srf");
        check(request.body.contains("device_code=a%2Bb%3D"));
        return {400, R"({"error":"access_denied","error_description":"private"})"};
    };

    auto denied = detail::authenticate(send, prompt, key, "{}", config, {});
    check(!denied && denied.error() == "denied");
    check(requests == 2 && prompts == 1);

    source.request_stop();
    auto cancelled = detail::authenticate(send, prompt, key, "{}", config, source.get_token());
    check(!cancelled && cancelled.error() == "cancelled");
    check(requests == 2 && prompts == 1);

    const detail::Transport malformed = [](const detail::Request&, std::stop_token) -> detail::Response {
        return {200, "invalid"};
    };
    auto invalid = detail::authenticate(malformed, prompt, key, "{}", config, {});
    check(!invalid && invalid.error() == "protocol");
    check(prompts == 1);

    auto unsafe = config;
    unsafe.gameVersion = "../1";
    auto unversioned = detail::authenticate(send, prompt, key, "{}", unsafe, {});
    check(!unversioned && unversioned.error() == "version");
    check(requests == 2);

    unsigned renewals = 0;
    const detail::Transport revoked = [&](const detail::Request& request, std::stop_token) -> detail::Response {
        ++renewals;
        check(request.url == "https://login.live.com/oauth20_token.srf");
        check(request.body.ends_with("&grant_type=refresh_token&refresh_token=a%2Bb"));
        return {400, R"({"error":"invalid_grant"})"};
    };
    check(detail::refresh(revoked, "a+b", key, "{}", config, {}).error() == "expired");
    check(detail::refresh(revoked, "", key, "{}", config, {}).error() == "arguments");
    check(renewals == 1);

    std::string verifierHash;
    std::string answerCode = "a%2Bb";
    const SignInWindow window = [&](std::string url, std::string redirect, std::stop_token) -> Result<std::string> {
        check(url.starts_with("https://login.live.com/oauth20_authorize.srf?client_id=0000000048183522&"));
        check(redirect == "ms-xal-0000000048183522://auth");
        const auto state =
                url.substr(url.find("&state=") + 7, url.find("&code_challenge_method") - url.find("&state=") - 7);
        verifierHash = url.substr(url.rfind('=') + 1);
        return redirect + "?code=" + answerCode + "&state=" + state;
    };
    const detail::Transport redeemed = [&](const detail::Request& request, std::stop_token) -> detail::Response {
        check(request.url == "https://login.live.com/oauth20_token.srf");
        check(request.body.contains("&grant_type=authorization_code&code=a%2Bb&"));
        auto verifier = detail::decode(request.body.substr(request.body.rfind('=') + 1));
        check(verifier.size() == 32 && verifierHash.size() >= 43);
        return {400, "{}"};
    };
    check(detail::authenticateWithWindow(redeemed, window, key, "{}", config, {}).error() == "microsoft");
    const SignInWindow forged = [](std::string, std::string redirect, std::stop_token) -> Result<std::string> {
        return redirect + "?code=stolen&state=other";
    };
    check(detail::authenticateWithWindow(redeemed, forged, key, "{}", config, {}).error() == "protocol");
    const SignInWindow closed = [](std::string, std::string, std::stop_token) -> Result<std::string> {
        return std::unexpected("cancelled");
    };
    check(detail::authenticateWithWindow(redeemed, closed, key, "{}", config, {}).error() == "cancelled");
    auto console = makeConfig(Platform::PlayStation);
    console.gameVersion = config.gameVersion;
    check(detail::authenticateWithWindow(redeemed, window, key, "{}", console, {}).error() == "unsupported");

    auto custom = config;
    custom.clientId = "custom";
    custom.deviceType = "Console";
    custom.deviceVersion = "2";
    unsigned exchanges = 0;
    const detail::Transport xbl = [&](const detail::Request& request, std::stop_token) -> detail::Response {
        ++exchanges;
        const auto body = detail::Json::parse(request.body);
        if (exchanges == 1) {
            check(body.at("Properties").at("ProofKey").at("crv") == "P-256");
            check(body.at("Properties").at("DeviceType") == "Console");
            check(body.at("Properties").at("Version") == "2");
            return {200, R"({"Token":"device"})"};
        }
        if (exchanges == 2) {
            check(body.at("DeviceToken") == "device");
            check(body.at("AppId") == custom.clientId);
            return {200,
                    R"({"UserToken":{"Token":"user"},"TitleToken":{"Token":"title"},"AuthorizationToken":{"Token":"live","DisplayClaims":{"xui":[{"uhs":"123"}]}}})"};
        }

        check(body.at("Properties").at("UserTokens").at(0) == "user");
        return {200, R"({"Token":"test","DisplayClaims":{"xui":[{"uhs":"123"}]}})"};
    };
    auto tokens = detail::xbox(xbl, "consented", custom, {});
    check(tokens && exchanges == 5);
    check(tokens->minecraft == "XBL3.0 x=123;test");
    check(tokens->xbox == "XBL3.0 x=123;live");

    Account account;
    const detail::Transport profile = [&](const detail::Request& request, std::stop_token) -> detail::Response {
        check(request.url.starts_with("https://profile.xboxlive.com/users/me/") && request.body.empty());
        check(request.headers.at(1).second == tokens->xbox);
        return {200,
                R"({"profileUsers":[{"settings":[{"id":"GameDisplayPicRaw","value":"https://example.invalid/a"},{"id":"Gamerscore","value":"42"}]}]})"};
    };
    detail::loadProfile(profile, tokens->xbox, account, {});
    check(account.avatarUrl == "https://example.invalid/a" && account.gamerscore == "42");

    Account anonymous;
    detail::loadProfile(malformed, tokens->xbox, anonymous, {});
    check(anonymous.avatarUrl.empty() && anonymous.gamerscore.empty());

    unsigned discovery = 0;
    const detail::Transport untrusted = [&](const detail::Request&, std::stop_token) -> detail::Response {
        ++discovery;
        return {200,
                R"({"result":{"serviceEnvironments":{"auth":{"prod":{"serviceUri":"https://example.invalid","issuer":"https://example.invalid"}}}}})"};
    };
    check(!detail::bedrock(untrusted, *tokens, "test", config.gameVersion, {}));
    check(discovery == 1);

    const Session session{"1", config.gameVersion, "xbox", {}, "MCToken a", "entity"};
    bool listed = true;
    const detail::Transport market = [&](const detail::Request& request, std::stop_token) -> detail::Response {
        if (request.url.starts_with("https://entitlements.mktpl.minecraft-services.net/")) {
            check(request.headers.back().second == "MCToken a");
            return {200,
                    R"({"result":{"inventory":{"entitlements":[{"id":"item","offerIds":["a"],"packId":"p"},{"id":"other","offerIds":["a"],"packId":"q"},{"id":"b"}],"virtualCurrencyBalances":[{"type":"Minecoin","currencyStack":"Paid","amount":1},{"type":"Minecoin","currencyStack":"Total","amount":320}]}}})"};
        }

        check(request.url == "https://20ca2.playfabapi.com/Catalog/GetItems" && request.body == R"({"Ids":["a","b"]})");
        check(request.headers.front().second == "entity");
        if (!listed)
            return {500, {}};

        return {200,
                R"({"data":{"Items":[{"Id":"b","ContentType":"skinpack","Title":{"NEUTRAL":"Pack"},"DisplayProperties":{"creatorName":"Studio"},"Images":[{"Type":"Screenshot","Url":"s"},{"Type":"Thumbnail","Url":"t"}]}]}})"};
    };
    auto inventory = detail::inventory(market, session, {});
    check(inventory && inventory->minecoins == 320 && inventory->purchases.size() == 2);
    check(inventory->purchases[0].packIds == std::vector<std::string>{"p", "q"}
          && inventory->purchases[0].name.empty());
    check(inventory->purchases[1].name == "Pack" && inventory->purchases[1].creator == "Studio");
    check(inventory->purchases[1].imageUrl == "t" && inventory->purchases[1].type == "skinpack");
    listed = false;
    inventory = detail::inventory(market, session, {});
    check(inventory && inventory->purchases.size() == 2 && inventory->purchases[1].name.empty());

    const detail::Transport unsignedToken = [](const detail::Request& request, std::stop_token) -> detail::Response {
        if (request.url.ends_with("/multiplayer/session/start"))
            return {200, R"({"result":{"signedToken":"e30.e30.sig"}})"};

        return {200, "{}"};
    };
    check(!detail::multiplayerToken(unsignedToken, session.minecraft, publicKey, {}));

    const detail::Transport unused = [](const detail::Request&, std::stop_token) -> detail::Response {
        throw std::runtime_error("unexpected request");
    };
    check(detail::authenticate(unused, prompt, nullptr, "{}", config, {}).error() == "key");
    check(detail::authenticate(unused, prompt, key, "[]", config, {}).error() == "arguments");
    check(multiplayerToken(session, {}).error() == "arguments");
    check(multiplayerToken({}, publicKey).error() == "unavailable");
    BCryptDestroyKey(key);
}
