#include "internal.hpp"

namespace bedrock::account {
    Config makeConfig(Platform platform) {
        Config config;
        switch (platform) {
            case Platform::Android:
                config = {BEDROCK_STR("0000000048183522"),
                          BEDROCK_STR("Android"),
                          BEDROCK_STR("13"),
                          {},
                          BEDROCK_STR("ms-xal-0000000048183522://auth")};
                break;
            case Platform::iOS:
                config = {BEDROCK_STR("000000004c17c01a"),
                          BEDROCK_STR("iOS"),
                          BEDROCK_STR("15.6.1"),
                          {},
                          BEDROCK_STR("ms-xal-000000004c17c01a://auth")};
                break;
            case Platform::NintendoSwitch:
                config = {BEDROCK_STR("00000000441cc96b"), BEDROCK_STR("Nintendo"), BEDROCK_STR("0.0.0"), {}, {}};
                break;
            case Platform::PlayStation:
                config = {BEDROCK_STR("000000004827c78e"), BEDROCK_STR("PlayStation"), BEDROCK_STR("10.0.0"), {}, {}};
                break;
        }

        return config;
    }
}
