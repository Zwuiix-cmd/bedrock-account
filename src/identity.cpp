#include "internal.hpp"

#include <Windows.h>
#include <bcrypt.h>
#include <objbase.h>
#include <wincrypt.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <ctime>
#include <vector>

namespace bedrock::account::detail {
    std::string uuid() {
        GUID id{};
        if (FAILED(CoCreateGuid(&id)))
            return {};

        wchar_t text[39]{};
        if (!StringFromGUID2(id, text, 39))
            return {};

        return std::string(text + 1, text + 37);
    }

    std::string encode(std::string_view bytes, bool urlSafe) {
        const auto* data = reinterpret_cast<const BYTE*>(bytes.data());
        const auto length = static_cast<DWORD>(bytes.size());
        const DWORD flags = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF;
        DWORD size = 0;
        if (!CryptBinaryToStringA(data, length, flags, nullptr, &size))
            return {};

        std::string output(size, '\0');
        if (!CryptBinaryToStringA(data, length, flags, output.data(), &size))
            return {};

        output.resize(size);
        if (urlSafe) {
            std::replace(output.begin(), output.end(), '+', '-');
            std::replace(output.begin(), output.end(), '/', '_');
            while (output.ends_with('='))
                output.pop_back();
        }

        return output;
    }

    std::string decode(std::string_view encoded) {
        if (encoded.empty() || encoded.size() % 4 == 1)
            return {};

        std::string input(encoded);
        std::replace(input.begin(), input.end(), '-', '+');
        std::replace(input.begin(), input.end(), '_', '/');
        while (input.size() % 4 != 0)
            input.push_back('=');

        DWORD size = static_cast<DWORD>(input.size());
        std::string result(size, '\0');
        if (!CryptStringToBinaryA(input.data(), size, CRYPT_STRING_BASE64, reinterpret_cast<BYTE*>(result.data()),
                                  &size, nullptr, nullptr))
            return {};

        result.resize(size);
        return result;
    }

    namespace {
        bool verifySignature(const Json& jwk, std::string_view input, std::string signature) {
            const auto exponent = decode(jwk.at(BEDROCK_STR("e")).get<std::string>());
            const auto modulus = decode(jwk.at(BEDROCK_STR("n")).get<std::string>());
            if (exponent.empty() || exponent.size() > 8 || modulus.size() < 256 || modulus.size() > 1024)
                return false;

            if (signature.size() != modulus.size())
                return false;

            BCRYPT_RSAKEY_BLOB header{};
            header.Magic = BCRYPT_RSAPUBLIC_MAGIC;
            header.BitLength = static_cast<ULONG>(modulus.size() * 8);
            header.cbPublicExp = static_cast<ULONG>(exponent.size());
            header.cbModulus = static_cast<ULONG>(modulus.size());
            std::vector<UCHAR> blob(sizeof(header));
            std::memcpy(blob.data(), &header, sizeof(header));
            blob.insert(blob.end(), exponent.begin(), exponent.end());
            blob.insert(blob.end(), modulus.begin(), modulus.end());

            std::array<UCHAR, 32> hash{};
            auto* bytes = reinterpret_cast<PUCHAR>(const_cast<char*>(input.data()));
            if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, bytes, static_cast<ULONG>(input.size()), hash.data(),
                           static_cast<ULONG>(hash.size()))
                < 0)
                return false;

            BCRYPT_KEY_HANDLE key = nullptr;
            if (BCryptImportKeyPair(BCRYPT_RSA_ALG_HANDLE, nullptr, BCRYPT_RSAPUBLIC_BLOB, &key, blob.data(),
                                    static_cast<ULONG>(blob.size()), 0)
                < 0)
                return false;

            BCRYPT_PKCS1_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM};
            const auto status = BCryptVerifySignature(key, &padding, hash.data(), static_cast<ULONG>(hash.size()),
                                                      reinterpret_cast<PUCHAR>(signature.data()),
                                                      static_cast<ULONG>(signature.size()), BCRYPT_PAD_PKCS1);
            BCryptDestroyKey(key);
            return status >= 0;
        }

        // Version 3 UUID the servers derive from the XUID.
        std::string uuidFromXuid(const std::string& xuid) {
            std::string input = BEDROCK_STR("pocket-auth-1-xuid:");
            input += xuid;

            std::array<UCHAR, 16> hash{};
            if (BCryptHash(BCRYPT_MD5_ALG_HANDLE, nullptr, 0, reinterpret_cast<PUCHAR>(input.data()),
                           static_cast<ULONG>(input.size()), hash.data(), static_cast<ULONG>(hash.size()))
                < 0)
                return {};

            hash[6] = static_cast<UCHAR>((hash[6] & 0x0f) | 0x30);
            hash[8] = static_cast<UCHAR>((hash[8] & 0x3f) | 0x80);

            const std::string digits = BEDROCK_STR("0123456789abcdef");
            std::string text;
            for (std::size_t i = 0; i < hash.size(); ++i) {
                if (i == 4 || i == 6 || i == 8 || i == 10)
                    text.push_back('-');

                text.push_back(digits[hash[i] >> 4]);
                text.push_back(digits[hash[i] & 0x0f]);
            }
            return text;
        }
    }

    Account readAccount(const std::string& token) {
        const auto first = token.find('.');
        const auto last = token.rfind('.');
        const auto claims = Json::parse(decode(token.substr(first + 1, last - first - 1)));

        Account account;
        account.name = claims.at(BEDROCK_STR("xname")).get<std::string>();
        account.xuid = claims.at(BEDROCK_STR("xid")).get<std::string>();
        account.uuid = uuidFromXuid(account.xuid);
        account.playFabId = claims.at(BEDROCK_STR("mid")).get<std::string>();
        return account;
    }

    bool verify(const Transport& send, const std::string& issuer, const std::string& token,
                const std::string& publicKey, std::stop_token stop) {
        std::string origin = issuer;
        if (!origin.ends_with('/'))
            origin.push_back('/');

        const auto first = token.find('.');
        const auto last = token.rfind('.');
        if (first == last || stop.stop_requested())
            return false;

        const auto header = Json::parse(decode(token.substr(0, first)));
        if (header.at(BEDROCK_STR("alg")) != BEDROCK_STR("RS256"))
            return false;

        const auto kid = header.at(BEDROCK_STR("kid")).get<std::string>();
        const auto signature = decode(token.substr(last + 1));
        if (kid.empty() || signature.empty() || encode(signature, true) != token.substr(last + 1))
            return false;

        const auto response = send({origin + BEDROCK_STR(".well-known/keys"), {}, {}}, stop);
        if (response.status != 200 || stop.stop_requested())
            return false;

        const auto jwks = Json::parse(response.body);
        for (const auto& key : jwks.at(BEDROCK_STR("keys"))) {
            if (key.value(BEDROCK_STR("kid"), std::string{}) != kid
                || key.value(BEDROCK_STR("kty"), std::string{}) != BEDROCK_STR("RSA"))
                continue;

            if (key.value(BEDROCK_STR("use"), BEDROCK_STR("sig")) != BEDROCK_STR("sig")
                || key.value(BEDROCK_STR("alg"), BEDROCK_STR("RS256")) != BEDROCK_STR("RS256"))
                continue;

            if (!verifySignature(key, std::string_view(token).substr(0, last), signature))
                return false;

            const auto claims = Json::parse(decode(token.substr(first + 1, last - first - 1)));
            if (claims.at(BEDROCK_STR("iss")) != origin || claims.at(BEDROCK_STR("cpk")) != publicKey)
                return false;

            const auto now = std::time(nullptr);
            if (claims.at(BEDROCK_STR("exp")).get<std::time_t>() <= now
                || claims.value(BEDROCK_STR("nbf"), std::time_t{}) > now)
                return false;

            const auto& aud = claims.at(BEDROCK_STR("aud"));
            const std::string audience = BEDROCK_STR("api://auth-minecraft-services/multiplayer");
            if (aud.is_array())
                return std::find(aud.begin(), aud.end(), audience) != aud.end();

            return aud == audience;
        }
        return false;
    }
}
