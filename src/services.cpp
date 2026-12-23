#include "internal.hpp"

#include <algorithm>
#include <charconv>
#include <iterator>
#include <span>

namespace bedrock::account::detail {
    namespace {
        std::string text(const Json& object, const std::string& key) {
            const auto value = object.find(key);
            if (value == object.end() || value->is_null())
                return {};

            if (value->is_string())
                return value->get<std::string>();

            return value->dump();
        }

        // The services send numbers either as JSON numbers or as strings.
        std::int64_t number(const Json& object, const std::string& key) {
            const auto value = text(object, key);
            std::int64_t result = 0;
            std::from_chars(value.data(), value.data() + value.size(), result);
            return result;
        }

        bool flag(const Json& object, const std::string& key) {
            const auto value = object.find(key);
            return value != object.end() && value->is_boolean() && value->get<bool>();
        }

        template <class Read>
        auto query(const Transport& send, const std::string& authorization, Request request, const std::string& stage,
                   std::stop_token stop, const Read& read) -> Result<decltype(read(Json{}))> {
            if (authorization.empty())
                return std::unexpected(BEDROCK_STR("unavailable"));

            request.headers.emplace_back(BEDROCK_STR("Accept"), BEDROCK_STR("application/json"));
            request.headers.emplace_back(BEDROCK_STR("Authorization"), authorization);
            try {
                const auto response = requestJson(send, std::move(request), stop, stage);
                if (!response)
                    return std::unexpected(response.error());

                return read(*response);
            } catch (const Json::exception&) {
                return std::unexpected(stage + BEDROCK_STR(" failed"));
            }
        }

        Request xboxRequest(std::string url, const std::string& contract) {
            return {std::move(url),
                    {},
                    {{BEDROCK_STR("x-xbl-contract-version"), contract},
                     {BEDROCK_STR("Accept-Language"), BEDROCK_STR("en-US")}},
                    {}};
        }
    }

    Result<std::vector<Friend>> friends(const Transport& send, const Session& session, std::stop_token stop) {
        const auto request = xboxRequest(
                BEDROCK_STR("https://peoplehub.xboxlive.com/users/me/people/friends/decoration/presenceDetail"),
                BEDROCK_STR("7"));
        return query(send, session.xbox, request, BEDROCK_STR("Xbox friends"), stop, [](const Json& response) {
            std::vector<Friend> result;
            for (const auto& person : response.at(BEDROCK_STR("people"))) {
                Friend entry;
                entry.name = text(person, BEDROCK_STR("gamertag"));
                entry.xuid = text(person, BEDROCK_STR("xuid"));
                entry.avatarUrl = text(person, BEDROCK_STR("displayPicRaw"));
                entry.status = text(person, BEDROCK_STR("presenceText"));
                entry.online = text(person, BEDROCK_STR("presenceState")) == BEDROCK_STR("Online");
                result.push_back(std::move(entry));
            }
            return result;
        });
    }

    Result<Presence> presence(const Transport& send, const Session& session, std::stop_token stop) {
        const auto request =
                xboxRequest(BEDROCK_STR("https://userpresence.xboxlive.com/users/me?level=all"), BEDROCK_STR("3"));
        return query(send, session.xbox, request, BEDROCK_STR("Xbox presence"), stop, [](const Json& response) {
            Presence result;
            result.online = text(response, BEDROCK_STR("state")) == BEDROCK_STR("Online");
            for (const auto& device : response.value(BEDROCK_STR("devices"), Json::array())) {
                for (const auto& title : device.value(BEDROCK_STR("titles"), Json::array())) {
                    Activity activity;
                    activity.game = text(title, BEDROCK_STR("name"));
                    activity.device = text(device, BEDROCK_STR("type"));
                    const auto details = title.find(BEDROCK_STR("activity"));
                    if (details != title.end())
                        activity.details = text(*details, BEDROCK_STR("richPresence"));

                    result.activities.push_back(std::move(activity));
                }
            }
            return result;
        });
    }

    Result<std::vector<Game>> games(const Transport& send, const Session& session, std::stop_token stop) {
        std::string url = BEDROCK_STR("https://titlehub.xboxlive.com/users/xuid(");
        url += session.xuid;
        url += BEDROCK_STR(")/titles/titlehistory/decoration/achievement,image?maxItems=1000");
        const auto request = xboxRequest(std::move(url), BEDROCK_STR("2"));
        return query(send, session.xbox, request, BEDROCK_STR("Xbox games"), stop, [](const Json& response) {
            std::vector<Game> result;
            for (const auto& title : response.at(BEDROCK_STR("titles"))) {
                Game game;
                game.id = text(title, BEDROCK_STR("titleId"));
                game.name = text(title, BEDROCK_STR("name"));
                game.imageUrl = text(title, BEDROCK_STR("displayImage"));
                const auto history = title.find(BEDROCK_STR("titleHistory"));
                if (history != title.end())
                    game.lastPlayed = text(*history, BEDROCK_STR("lastTimePlayed"));

                const auto progress = title.find(BEDROCK_STR("achievement"));
                if (progress != title.end()) {
                    game.achievements = number(*progress, BEDROCK_STR("currentAchievements"));
                    game.gamerscore = number(*progress, BEDROCK_STR("currentGamerscore"));
                    game.maxGamerscore = number(*progress, BEDROCK_STR("totalGamerscore"));
                }
                result.push_back(std::move(game));
            }
            return result;
        });
    }

    Result<std::vector<Achievement>> achievements(const Transport& send, const Session& session,
                                                  const std::string& gameId, std::stop_token stop) {
        const std::string digits = BEDROCK_STR("0123456789");
        if (gameId.empty() || gameId.find_first_not_of(digits) != std::string::npos)
            return std::unexpected(BEDROCK_STR("arguments"));

        std::string url = BEDROCK_STR("https://achievements.xboxlive.com/users/xuid(");
        url += session.xuid;
        url += BEDROCK_STR(")/achievements?maxItems=1000&titleId=");
        url += gameId;
        const auto request = xboxRequest(std::move(url), BEDROCK_STR("2"));
        return query(send, session.xbox, request, BEDROCK_STR("Xbox achievements"), stop, [](const Json& response) {
            std::vector<Achievement> result;
            for (const auto& entry : response.at(BEDROCK_STR("achievements"))) {
                Achievement achievement;
                achievement.name = text(entry, BEDROCK_STR("name"));
                achievement.description = text(entry, BEDROCK_STR("description"));
                achievement.unlocked = text(entry, BEDROCK_STR("progressState")) == BEDROCK_STR("Achieved");
                if (achievement.unlocked)
                    achievement.unlockedAt = text(entry.at(BEDROCK_STR("progression")), BEDROCK_STR("timeUnlocked"));

                for (const auto& reward : entry.value(BEDROCK_STR("rewards"), Json::array()))
                    if (text(reward, BEDROCK_STR("type")) == BEDROCK_STR("Gamerscore"))
                        achievement.gamerscore += number(reward, BEDROCK_STR("value"));

                const auto media = entry.value(BEDROCK_STR("mediaAssets"), Json::array());
                if (!media.empty())
                    achievement.imageUrl = text(media.front(), BEDROCK_STR("url"));

                result.push_back(std::move(achievement));
            }
            return result;
        });
    }

    namespace {
        void describe(Purchase& purchase, const Json& item) {
            const auto title = item.value(BEDROCK_STR("Title"), Json::object());
            purchase.name = text(title, BEDROCK_STR("en-US"));
            if (purchase.name.empty())
                purchase.name = text(title, BEDROCK_STR("NEUTRAL"));

            const auto properties = item.value(BEDROCK_STR("DisplayProperties"), Json::object());
            purchase.creator = text(properties, BEDROCK_STR("creatorName"));
            purchase.type = text(item, BEDROCK_STR("ContentType"));
            for (const auto& image : item.value(BEDROCK_STR("Images"), Json::array())) {
                const bool thumbnail = text(image, BEDROCK_STR("Type")) == BEDROCK_STR("Thumbnail");
                if (thumbnail || purchase.imageUrl.empty())
                    purchase.imageUrl = text(image, BEDROCK_STR("Url"));

                if (thumbnail)
                    break;
            }
        }

        // The inventory only holds identifiers. A failure leaves the purchases without their description.
        void describe(const Transport& send, const Session& session, std::vector<Purchase>& purchases,
                      std::stop_token stop) {
            // Maximum accepted by the catalog.
            const std::size_t limit = 50;
            for (std::size_t start = 0; start < purchases.size(); start += limit) {
                const auto count = std::min(limit, purchases.size() - start);
                const std::span page(purchases.data() + start, count);
                Json ids = Json::array();
                for (const auto& purchase : page)
                    ids.push_back(purchase.id);

                Json body;
                body[BEDROCK_STR("Ids")] = std::move(ids);
                Request request;
                request.url = BEDROCK_STR("https://20ca2.playfabapi.com/Catalog/GetItems");
                request.body = body.dump();
                request.headers = {{BEDROCK_STR("X-EntityToken"), session.playfab}};
                try {
                    const auto response = requestJson(send, std::move(request), stop, BEDROCK_STR("Minecraft catalog"));
                    if (!response)
                        return;

                    for (const auto& item : response->at(BEDROCK_STR("data")).at(BEDROCK_STR("Items"))) {
                        const auto purchase = std::ranges::find(page, text(item, BEDROCK_STR("Id")), &Purchase::id);
                        if (purchase != page.end())
                            describe(*purchase, item);
                    }
                } catch (const Json::exception&) {
                    return;
                }
            }
        }
    }

    Result<Inventory> inventory(const Transport& send, const Session& session, std::stop_token stop) {
        Request request;
        request.url = BEDROCK_STR(
                "https://entitlements.mktpl.minecraft-services.net/api/v1.0/player/inventory?includeReceipt=false");
        auto result = query(
                send, session.minecraft, std::move(request), BEDROCK_STR("Minecraft inventory"), stop,
                [](const Json& response) {
                    const auto& content = response.at(BEDROCK_STR("result")).at(BEDROCK_STR("inventory"));
                    Inventory inventory;
                    for (const auto& balance : content.value(BEDROCK_STR("virtualCurrencyBalances"), Json::array()))
                        if (text(balance, BEDROCK_STR("type")) == BEDROCK_STR("Minecoin")
                            && text(balance, BEDROCK_STR("currencyStack")) == BEDROCK_STR("Total"))
                            inventory.minecoins = number(balance, BEDROCK_STR("amount"));

                    for (const auto& entry : content.at(BEDROCK_STR("entitlements"))) {
                        const auto offers = entry.value(BEDROCK_STR("offerIds"), std::vector<std::string>{});
                        auto id = text(entry, BEDROCK_STR("id"));
                        if (!offers.empty())
                            id = offers.front();

                        auto purchase = std::ranges::find(inventory.purchases, id, &Purchase::id);
                        if (purchase == inventory.purchases.end()) {
                            inventory.purchases.push_back({.id = std::move(id)});
                            purchase = std::prev(inventory.purchases.end());
                        }
                        purchase->packIds.push_back(text(entry, BEDROCK_STR("packId")));
                    }
                    return inventory;
                });
        if (result && !session.playfab.empty())
            describe(send, session, result->purchases, stop);

        return result;
    }

    Result<std::vector<Realm>> realms(const Transport& send, const Session& session, std::stop_token stop) {
        Request request;
        request.url = BEDROCK_STR("https://bedrock.frontendlegacy.realms.minecraft-services.net/worlds");
        request.headers = {
                {BEDROCK_STR("User-Agent"), BEDROCK_STR("MCPE/UWP")},
                {BEDROCK_STR("Client-Version"), session.gameVersion},
        };
        return query(send, session.realms, std::move(request), BEDROCK_STR("Realms"), stop, [](const Json& response) {
            std::vector<Realm> result;
            for (const auto& server : response.at(BEDROCK_STR("servers"))) {
                Realm realm;
                realm.id = number(server, BEDROCK_STR("id"));
                realm.name = text(server, BEDROCK_STR("name"));
                realm.ownerXuid = text(server, BEDROCK_STR("ownerUUID"));
                realm.daysLeft = number(server, BEDROCK_STR("daysLeft"));
                realm.maxPlayers = number(server, BEDROCK_STR("maxPlayers"));
                realm.open = text(server, BEDROCK_STR("state")) == BEDROCK_STR("OPEN");
                realm.expired = flag(server, BEDROCK_STR("expired"));
                result.push_back(std::move(realm));
            }
            return result;
        });
    }
}

namespace bedrock::account {
    Result<std::string> multiplayerToken(const Session& session, const std::string& publicKey, std::stop_token stop) {
        if (publicKey.empty())
            return std::unexpected(BEDROCK_STR("arguments"));

        if (session.minecraft.empty())
            return std::unexpected(BEDROCK_STR("unavailable"));

        return detail::multiplayerToken(detail::sendHttps, session.minecraft, publicKey, stop);
    }

    Result<std::vector<Friend>> friends(const Session& session, std::stop_token stop) {
        return detail::friends(detail::sendHttps, session, stop);
    }

    Result<Presence> presence(const Session& session, std::stop_token stop) {
        return detail::presence(detail::sendHttps, session, stop);
    }

    Result<std::vector<Game>> games(const Session& session, std::stop_token stop) {
        return detail::games(detail::sendHttps, session, stop);
    }

    Result<std::vector<Achievement>> achievements(const Session& session, const std::string& gameId,
                                                  std::stop_token stop) {
        return detail::achievements(detail::sendHttps, session, gameId, stop);
    }

    Result<Inventory> inventory(const Session& session, std::stop_token stop) {
        return detail::inventory(detail::sendHttps, session, stop);
    }

    Result<std::vector<Realm>> realms(const Session& session, std::stop_token stop) {
        return detail::realms(detail::sendHttps, session, stop);
    }
}
