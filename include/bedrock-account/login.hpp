#pragma once

#include <expected>
#include <functional>
#include <stop_token>
#include <string>

namespace bedrock::account {
    using DevicePrompt = std::function<void(std::string url, std::string code)>;

    // Minecraft edition providing the starting values of a Config.
    enum class Platform {
        Android,
        iOS,
        NintendoSwitch,
        PlayStation
    };

    // Every field can be changed. The device must match the platform the client ID belongs to.
    struct Config {
        std::string clientId;
        std::string deviceType;
        std::string deviceVersion;
        std::string gameVersion;
        // Required by the window sign-in. Empty for the platforms that only support the code.
        std::string redirectUri;
    };

    // Identity seen by the servers.
    struct Account {
        std::string name;
        std::string xuid;
        std::string uuid;
        std::string playFabId;
        // Xbox profile. Both are empty when it could not be loaded.
        std::string avatarUrl;
        std::string gamerscore;
    };

    // Access to the services of the account. Valid for a few hours, renewed by every sign-in. A member is empty when
    // its service refused the account.
    struct Session {
        std::string xuid;
        std::string gameVersion;
        std::string xbox;
        std::string realms;
        std::string minecraft;
        std::string playfab;
    };

    struct Tokens {
        Account account;
        std::string multiplayer;
        // JSON object holding the complete chain, starting with the certificate signed by the connection key.
        std::string certificate;
        std::string clientDataJwt;
        Session session;
        // Grants access to the account. Store it encrypted and replace it after every sign-in.
        std::string refreshToken;
    };

    template <class T>
    using Result = std::expected<T, std::string>;

    // Shows the Microsoft page at url and returns the full address starting with redirect that ends the sign-in. The
    // call blocks until then. Return the "cancelled" error when the user closes the window.
    using SignInWindow =
            std::function<Result<std::string>(std::string url, std::string redirect, std::stop_token stop)>;

    // gameVersion is left empty and must be set by the caller.
    [[nodiscard]] Config makeConfig(Platform platform = Platform::Android);

    // Blocking. key is the ECDSA P-384 BCRYPT_KEY_HANDLE of the connection. The caller owns it and needs it for the
    // handshake. clientData is the JSON object to sign.
    [[nodiscard]] Result<Tokens> authenticate(const DevicePrompt& prompt, void* key, const std::string& clientData,
                                              const Config& config, std::stop_token stop = {});

    // Same as authenticate, with a sign-in window instead of a code. Only Android and iOS support it, the others return
    // the "unsupported" error.
    [[nodiscard]] Result<Tokens> authenticateWithWindow(const SignInWindow& window, void* key,
                                                        const std::string& clientData, const Config& config,
                                                        std::stop_token stop = {});

    // Signs in again without a code. The refresh token must come from the same client ID. The "expired" error means
    // that a new device code is required.
    [[nodiscard]] Result<Tokens> refresh(const std::string& refreshToken, void* key, const std::string& clientData,
                                         const Config& config, std::stop_token stop = {});
}
