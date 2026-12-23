# bedrock-account

Native C++23 library that signs a Microsoft account in to Minecraft: Bedrock Edition and returns everything a client needs to log in to a server: the multiplayer token, the certificate chain, the signed client data and the account identity.

It runs entirely in your process. There is no Go or Node.js runtime, and no helper executable. The user either signs in through a Microsoft window or enters a short code on a Microsoft page.

## Features

- Microsoft sign-in with a device code or a window, then silent sign-in with a refresh token
- Optional ready-to-use WebView2 window
- Profiles for Android, iOS, Nintendo Switch and PlayStation, with an editable client ID and device
- Account name, XUID, UUID, PlayFab ID, Xbox avatar and Gamerscore
- Verification of the multiplayer token against the Minecraft issuer keys
- Friends, presence, games, achievements, Realms, Minecoins and Marketplace purchases
- Multiplayer token for another connection key without a new sign-in
- Cancellation with `std::stop_token`
- Optional obfuscation of every string through one macro
- Windows system libraries for HTTPS and cryptography, with nlohmann/json as the only required dependency

## Requirements

- Windows 10 or later
- A C++23 compiler (MSVC and clang-cl are used)
- CMake 3.24 or later
- [nlohmann/json](https://github.com/nlohmann/json) 3.11 or later

## Installation

```cmake
include(FetchContent)

FetchContent_Declare(
        bedrock-account
        GIT_REPOSITORY https://github.com/Zwuiix-cmd/bedrock-account.git
        GIT_TAG        v1.0.0
)
FetchContent_MakeAvailable(bedrock-account)

target_link_libraries(your-target PRIVATE bedrock-account::bedrock-account)
```

The `nlohmann_json::nlohmann_json` target must exist first. Otherwise, the library looks for an installed CMake package.

## Usage

### First sign-in

```cpp
#include <bedrock-account/login.hpp>

auto config = bedrock::account::makeConfig(bedrock::account::Platform::Android);
config.gameVersion = "1.26.70";

const auto prompt = [](std::string url, std::string code) {
    showToUser(url, code);
};

auto tokens = bedrock::account::authenticate(prompt, key, clientData, config, stop);
if (!tokens) {
    showError(tokens.error());
    return;
}

showAccount(tokens->account.name, tokens->account.xuid);
```

| Parameter | Description |
|---|---|
| `prompt` | Receives the verification URL and the user code on the calling thread. Must return immediately. |
| `key` | ECDSA P-384 `BCRYPT_KEY_HANDLE` of the connection. The caller owns it and needs it again for the server handshake. |
| `clientData` | Client data as a JSON object (skin, device, language and so on). It is signed as supplied, without validation or default values. |
| `config` | Client ID, device and game version. |
| `stop` | Optional stop token that cancels the sign-in. |

### Sign-in window

```cpp
#include <bedrock-account/window.hpp>

auto window = bedrock::account::makeSignInWindow("Sign in");
auto tokens = bedrock::account::authenticateWithWindow(window, key, clientData, config, stop);
```

The window is an option. Set `BEDROCK_ACCOUNT_WINDOW` to `ON` before adding the library and link `bedrock-account::window`. It targets x64, needs the WebView2 runtime and downloads the WebView2 SDK headers at configure time. It does not use the SDK loader, whose static library relies on thread-local storage, so the window also works in a manually mapped DLL. The browser session is private and its files are deleted when the window closes.

Without that option, `authenticateWithWindow` accepts any `SignInWindow` function that shows the page and returns the final address. Only the `Android` and `iOS` profiles support this sign-in.

All these functions block until the sign-in ends. Call them from a worker thread and join it before unloading.

### Next sign-ins

```cpp
auto tokens = bedrock::account::refresh(refreshToken, key, clientData, config, stop);
```

No code is needed. Use the client ID that produced the refresh token, and replace the stored token with the new one after every sign-in.

### Result

| Field | Description |
|---|---|
| `account.name` | In-game name |
| `account.xuid` | Xbox user ID |
| `account.uuid` | UUID derived from the XUID, as servers compute it |
| `account.playFabId` | PlayFab ID |
| `account.avatarUrl` | Xbox avatar image URL. Empty when unavailable. |
| `account.gamerscore` | Xbox Gamerscore. Empty when unavailable. |
| `multiplayer` | Multiplayer token, for the `Token` field of the login packet |
| `certificate` | JSON object with the certificate chain, for the `Certificate` field |
| `clientDataJwt` | Client data signed with `key` |
| `session` | Access to the [services](#services) of the account, valid for a few hours |
| `refreshToken` | Token for the next sign-in |

The library does not build the login packet or perform the encryption handshake.

### Services

```cpp
#include <bedrock-account/services.hpp>

const auto friends = bedrock::account::friends(tokens->session, stop);
const auto inventory = bedrock::account::inventory(tokens->session, stop);
```

| Function | Returns |
|---|---|
| `friends` | Name, XUID, avatar, status and online state of every friend |
| `presence` | Online state and current activities |
| `games` | Played games with their image, last session and Gamerscore |
| `achievements` | Achievements of one game. Xbox only lists those of the edition matching the client ID, and returns an empty list for the others. |
| `realms` | Realms the account can join. Only tested with an account that has none. |
| `inventory` | Minecoins and Marketplace purchases with their name, creator, image and type |
| `multiplayerToken` | New `multiplayer` token for another connection key |

These calls are blocking and read-only. The `unavailable` error means that the service refused the account during the sign-in, and `arguments` that a parameter is invalid. The equipped skin is not available.

`multiplayerToken` does not renew the certificate chain, which stays bound to the first key. Use `refresh` for a server that requires the chain.

### Configuration

`makeConfig` returns starting values, and every field can be changed. `gameVersion` is left empty and must be set. `redirectUri` is only used by the sign-in window.

| Platform | Client ID | Device type | Device version |
|---|---|---|---|
| `Android` (default) | `0000000048183522` | `Android` | `13` |
| `iOS` | `000000004c17c01a` | `iOS` | `15.6.1` |
| `NintendoSwitch` | `00000000441cc96b` | `Nintendo` | `0.0.0` |
| `PlayStation` | `000000004827c78e` | `PlayStation` | `10.0.0` |

The device must match the platform the client ID belongs to. The window sign-in, the refresh and the services have been tested with a real account on the Android profile, and gophertunnel's login verification accepts the resulting login. For the other profiles, only the device code request has been tested.

### Errors

Errors are returned as text in `std::expected`. These values are the useful ones to handle:

| Error | Meaning |
|---|---|
| `expired` | The code or the refresh token is no longer valid. Start again with a new code. |
| `denied` | The user refused the sign-in. |
| `version` | `gameVersion` is empty or malformed. |
| `cancelled` | The window was closed or the stop token was used. |
| `window` | The window could not be opened, for example because WebView2 is missing. Use the code instead. |
| `unsupported` | The profile only supports the device code. |
| `key` | `key` is not a usable P-384 key. |
| `arguments` | A required value is missing, or `clientData` is not a JSON object. |

Other messages name the step that failed. A cancellation can also be reported as a message containing `cancelled`, so check your stop token to detect it.

## How it works

1. **Microsoft**: waits for the user to sign in with the code or the window (authorization code with PKCE), or renews the session with the refresh token.
2. **Xbox Live**: creates a P-256 proof key, obtains a device token, authorizes the title through SISU, then requests XSTS tokens for PlayFab and Minecraft multiplayer. Requests are signed with the proof key.
3. **PlayFab**: exchanges the XSTS token for a session ticket.
4. **Minecraft services**: opens a session and requests a multiplayer token bound to the public connection key.
5. **Verification**: checks the token's RS256 signature, issuer, audience, validity period and connection key.
6. **Certificate chain**: requests the chain from the Minecraft authentication service and adds the first certificate, signed with the connection key.
7. **Xbox profile**: loads the avatar and Gamerscore. A failure here does not fail the sign-in.

These services are not a public, stable API. A change on their side can require an update of the library.

## Security

- The library stores and logs nothing.
- `refreshToken` gives access to the account. Encrypt it at rest and never log it. The same goes for `session`, the other tokens and the user code.
- All requests use HTTPS with certificate validation, the system proxy, no redirects, bounded timeouts and an 8 MiB response limit.
- PlayFab account creation is enabled, so a first sign-in can create the player's PlayFab account.

## String obfuscation

Every string of the library goes through `BEDROCK_STR`, which does nothing by default. Define it in a header and force-include that header when compiling the library:

```cpp
#define BEDROCK_STR(str) XORSTR_(str)
```

```cmake
target_compile_options(bedrock-account PRIVATE "/FI${CMAKE_CURRENT_SOURCE_DIR}/src/xorstr.hpp")
```

The replacement can return `const char*` or `std::string`. Names coming from the Windows headers are not covered.

## Tests

```sh
cmake -B build -DBUILD_TESTING=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

A standalone build needs nlohmann/json installed as a CMake package. Tests use synthetic responses and never contact Microsoft.

## Sources and credits

This library is a C++ implementation based on the work of these projects, released under the MIT license unless noted:

| Project | Used for |
|---|---|
| [Sandertv/gophertunnel](https://github.com/Sandertv/gophertunnel) | Main reference: complete sign-in flow, certificate chain, client data signature, token claims and UUID derivation |
| [df-mc/go-xsapi](https://github.com/df-mc/go-xsapi) | Xbox Live device token, SISU, XSTS and request signing |
| [df-mc/go-playfab](https://github.com/df-mc/go-playfab) | PlayFab login |
| [PrismarineJS/prismarine-auth](https://github.com/PrismarineJS/prismarine-auth) | Client IDs, and the choice of client ID and device by the caller |
| [nlohmann/json](https://github.com/nlohmann/json) | JSON library, the only required dependency |
| [Microsoft WebView2 SDK](https://www.nuget.org/packages/Microsoft.Web.WebView2) | Optional sign-in window, under its own BSD-style license |
| [jchv/OpenWebView2Loader](https://github.com/jchv/OpenWebView2Loader) | How to start the WebView2 runtime without the SDK loader (ISC license) |

## License

Released under the [MIT license](LICENSE). Copyright notices of the projects above are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Disclaimer

This is an unofficial project. It is not affiliated with or endorsed by Mojang, Microsoft, Nintendo, Sony or Apple.
