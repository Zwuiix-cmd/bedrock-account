#include "internal.hpp"

namespace bedrock::account::detail {
    void loadProfile(const Transport& send, const std::string& authorization, Account& account, std::stop_token stop) {
        if (authorization.empty() || stop.stop_requested())
            return;

        Request request;
        request.url = BEDROCK_STR(
                "https://profile.xboxlive.com/users/me/profile/settings?settings=GameDisplayPicRaw,Gamerscore");
        request.headers = {
                {BEDROCK_STR("Accept"), BEDROCK_STR("application/json")},
                {BEDROCK_STR("Authorization"), authorization},
                {BEDROCK_STR("x-xbl-contract-version"), BEDROCK_STR("2")},
        };

        const auto response = send(request, stop);
        if (response.status != 200)
            return;

        try {
            const auto profile = Json::parse(response.body);
            for (const auto& setting : profile.at(BEDROCK_STR("profileUsers")).at(0).at(BEDROCK_STR("settings"))) {
                const auto id = setting.at(BEDROCK_STR("id")).get<std::string>();
                if (id == BEDROCK_STR("GameDisplayPicRaw"))
                    account.avatarUrl = setting.at(BEDROCK_STR("value")).get<std::string>();
                else if (id == BEDROCK_STR("Gamerscore"))
                    account.gamerscore = setting.at(BEDROCK_STR("value")).get<std::string>();
            }
        } catch (const Json::exception&) {
            // The profile is optional and must not fail a valid sign-in.
        }
    }
}
