/**
 * @file BasicAuth.cpp
 * @brief Trusttunnel Basic Auth 编解码与验证测试。
 */

#include <Prism/Protocols/Proxy/TrustTunnel/Types.hpp>

#include <gtest/gtest.h>

#include <string>

namespace
{

    namespace Trusttunnel = Prism::Trusttunnel;

    TEST(TrustTunnelBeast, BasicAuth)
    {
        const auto Auth = Trusttunnel::BasicAuth("user", "pass");
        EXPECT_EQ(Auth, "Basic dXNlcjpwYXNz");

        std::string User;
        std::string Password;
        EXPECT_TRUE(Trusttunnel::ParseBasicAuth(Auth, User, Password));
        EXPECT_EQ(User, "user");
        EXPECT_EQ(Password, "pass");
        EXPECT_TRUE(Trusttunnel::VerifyBasicAuth(Auth, "user", "pass"));
        EXPECT_FALSE(Trusttunnel::VerifyBasicAuth(Auth, "user", "wrong"));
        EXPECT_FALSE(Trusttunnel::ParseBasicAuth("Bearer token", User, Password));
    }

} // namespace
