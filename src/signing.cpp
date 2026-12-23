#include "internal.hpp"

#include <Windows.h>
#include <bcrypt.h>

#include <array>
#include <chrono>

namespace bedrock::account::detail {
    namespace {
        std::string sign(void* key, const std::string& publicKey, const std::string& payload) {
            const Json header{
                    {BEDROCK_STR("alg"), BEDROCK_STR("ES384")},
                    {BEDROCK_STR("x5u"), publicKey},
            };
            auto token = encode(header.dump(), true);
            token.push_back('.');
            token += encode(payload, true);

            std::array<UCHAR, 48> digest{};
            if (BCryptHash(BCRYPT_SHA384_ALG_HANDLE, nullptr, 0, reinterpret_cast<PUCHAR>(token.data()),
                           static_cast<ULONG>(token.size()), digest.data(), static_cast<ULONG>(digest.size()))
                < 0)
                return {};

            std::array<char, 96> signature{};
            ULONG written = 0;
            if (BCryptSignHash(key, nullptr, digest.data(), static_cast<ULONG>(digest.size()),
                               reinterpret_cast<PUCHAR>(signature.data()), static_cast<ULONG>(signature.size()),
                               &written, 0)
                < 0)
                return {};

            if (written != signature.size())
                return {};

            token.push_back('.');
            token += encode(std::string_view(signature.data(), signature.size()), true);
            return token;
        }
    }

    std::string exportPublicKey(void* key) {
        struct {
            BCRYPT_ECCKEY_BLOB header;
            UCHAR coordinates[96];
        } blob{};

        ULONG size = 0;
        if (BCryptExportKey(key, nullptr, BCRYPT_ECCPUBLIC_BLOB, reinterpret_cast<PUCHAR>(&blob), sizeof(blob), &size,
                            0)
            < 0)
            return {};

        if (size != sizeof(blob) || blob.header.dwMagic != BCRYPT_ECDSA_PUBLIC_P384_MAGIC || blob.header.cbKey != 48)
            return {};

        // DER SubjectPublicKeyInfo for id-ecPublicKey / secp384r1, followed by uncompressed X and Y.
        const std::array<UCHAR, 24> prefix{0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
                                           0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00, 0x04};
        std::string der(prefix.begin(), prefix.end());
        der.append(reinterpret_cast<const char*>(blob.coordinates), sizeof(blob.coordinates));
        return encode(der);
    }

    Result<Tokens> seal(void* key, const std::string& publicKey, BedrockTokens tokens, const std::string& clientData) {
        const auto& first = tokens.chain.front();
        const auto issuer =
                Json::parse(decode(first.substr(0, first.find('.')))).at(BEDROCK_STR("x5u")).get<std::string>();

        const auto now = std::chrono::system_clock::now();
        const auto validity = std::chrono::hours(6);
        const Json claims{
                {BEDROCK_STR("identityPublicKey"), issuer},
                {BEDROCK_STR("certificateAuthority"), true},
                {BEDROCK_STR("nbf"), std::chrono::system_clock::to_time_t(now - validity)},
                {BEDROCK_STR("exp"), std::chrono::system_clock::to_time_t(now + validity)},
        };
        auto certificate = sign(key, publicKey, claims.dump());
        auto clientDataJwt = sign(key, publicKey, clientData);
        if (certificate.empty() || clientDataJwt.empty())
            return std::unexpected(BEDROCK_STR("signature"));

        tokens.chain.insert(tokens.chain.begin(), std::move(certificate));
        Json chain;
        chain[BEDROCK_STR("chain")] = std::move(tokens.chain);
        auto account = readAccount(tokens.multiplayer);
        return Tokens{
                std::move(account), std::move(tokens.multiplayer), chain.dump(), std::move(clientDataJwt), {}, {}};
    }
}
