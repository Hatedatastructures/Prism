/**
 * @file SocksRoot.cpp
 * @brief 配置化 Mux 双 root drain 行为契约。
 */

#include "ScnAssert.hpp"
#include "ScnFlow.hpp"
#include "RootsFlow.hpp"

TEST(ConfiguredMuxSession, Socks5TwoFactoriesUseIndependentRootsAndTwoDrainWaiters)
{
    const auto State = MultiRootScenario(ProtocolFamily::Socks5);
    ExpectScenarioSetup(State);
    VerifyMultiRootScenario(State);
}
