/** @file MuxPhase.hpp @brief 使用独立监听端口装配 Mux 测试代次。 */
#pragma once

#include <Prism/Application/Startup/Plan/Generation.hpp>

#include <expected>
#include <filesystem>
#include <string>
#include <string_view>
#include <TestSupport/Fixtures/Runtime/PortLease.hpp>
#include <utility>

namespace Prism::Testing
{
    /**
     * @brief 使用测试端口租约装配真实账户和入口并执行绑定预检。
     * @param Family 提供测试配置的协议名。
     * @return 成功返回可用代次，失败返回对应阶段的启动错误。
     */
    [[nodiscard]] inline auto BuildMuxPhase(std::string_view Family)
        -> std::expected<Application::Startup::GenerationPhase::Result, Application::StartupError>
    {
        namespace Startup = Application::Startup;
        namespace Phase = Startup::GenerationPhase;
        const auto Directory =
            std::filesystem::path{PRISM_TEST_REPO_ROOT} / "Test/TestSupport/Prism/ConfiguredMux";
        const auto Base = Phase::BuildGeneration({Directory / (std::string(Family) + ".json"), {}});
        if (!Base)
        {
            return std::unexpected(Base.error());
        }

        auto Configuration = (*Base)->Configuration();
        for (auto& Listener : Configuration.Listeners.Tcp)
        {
            Listener.Port = PortReservation::ReserveTcpPort();
        }
        auto Generation =
            Application::Configuration::GenBuilder::Build({.Configuration = std::move(Configuration),
                .Builtins = (*Base)->Builtins(),
                .AvailableCapabilities = (*Base)->Capabilities(),
                .Generation = (*Base)->Id()});
        if (!Generation)
        {
            return std::unexpected(Startup::MakeStartupError(Application::StartupErrorCode::Generation,
                Generation.error().Path, Generation.error().Message));
        }
        Phase::Result Prepared;
        Prepared.Generation = std::move(*Generation);
        if (const auto Accounts = Phase::BuildAccounts(Prepared); !Accounts)
        {
            return std::unexpected(Accounts.error());
        }
        if (const auto Endpoints = Phase::BuildEntrypoints(Prepared); !Endpoints)
        {
            return std::unexpected(Endpoints.error());
        }
        return Prepared;
    }
} // namespace Prism::Testing
