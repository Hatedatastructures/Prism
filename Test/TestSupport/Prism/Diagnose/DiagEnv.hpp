/**
 * @file DiagEnv.hpp
 * @brief 每个 backend 测试 executable 唯一的 Diagnose owner。
 */
#pragma once

#include <Prism/Application/Startup/Detail/DiagRun.hpp>

#include <chrono>
#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>

namespace Prism::TestSupport
{

    /** @brief 持有测试诊断运行时、配置和临时目录路径。 */
    class DiagEnv final
    {
    public:
        /**
         * @brief 准备测试目录路径和日志配置。
         * @param Name 临时目录名称使用的测试标识。
         * @param QueueCapacity 日志队列容量。
         */
        explicit DiagEnv(const std::string_view Name, const std::size_t QueueCapacity = 4096U)
        {
            const auto Stamp = std::chrono::steady_clock::now().time_since_epoch().count();
            Root_ = std::filesystem::temp_directory_path() /
                ("prism-diagnose-" + std::string(Name) + "-" + std::to_string(Stamp));
            std::error_code Error;
            std::filesystem::create_directories(Root_, Error);
            Configuration_.Logging.Directory = Root_ / "logs";
            Configuration_.Logging.QueueCapacity = QueueCapacity;
            Configuration_.Logging.FileName = "prism.log";
        }

        /**
         * @brief 禁止复制测试诊断环境。
         * @param 1 被禁止复制的环境。
         */
        DiagEnv(const DiagEnv&) = delete;

        /**
         * @brief 禁止复制赋值测试诊断环境。
         * @param 1 被禁止复制的环境。
         * @return 此操作已禁用。
         */
        auto operator=(const DiagEnv&)
            -> DiagEnv& = delete;

        /** @brief 结束诊断运行时并尝试删除临时目录。 */
        ~DiagEnv() noexcept
        {
            (void)Runtime_.FinalizeShutdown();
            std::error_code Error;
            std::filesystem::remove_all(Root_, Error);
        }

        /**
         * @brief 获取可修改的测试配置。
         * @return 借用的配置，在环境对象存活期间有效。
         */
        [[nodiscard]] auto Configuration() noexcept
            -> Prism::Application::DiagnoseRuntimeConfiguration&
        {
            return Configuration_;
        }

        /**
         * @brief 获取测试诊断运行时。
         * @return 借用的运行时，在环境对象存活期间有效。
         */
        [[nodiscard]] auto Runtime() noexcept
            -> Prism::Application::DiagRun&
        {
            return Runtime_;
        }

        /**
         * @brief 获取临时目录路径。
         * @return 借用的路径，在环境对象存活期间有效。
         */
        [[nodiscard]] auto Root() const noexcept
            -> const std::filesystem::path&
        {
            return Root_;
        }

        /**
         * @brief 使用当前测试配置安装诊断运行时。
         * @return 安装成功时返回成功结果，否则返回运行时错误。
         */
        auto Install()
            -> std::expected<void, Prism::Application::DiagnoseRuntimeError>
        {
            return Runtime_.Install(Configuration_);
        }

        /**
         * @brief 发生注册表繁忙错误时重试 epoch 准备。
         * @param Configuration 待准备的诊断配置。
         * @return 准备成功返回 epoch；其他错误或重试后的失败直接返回。
         * @note 指定繁忙错误最多等待并重试 64 次，每次等待 1 毫秒。
         */
        [[nodiscard]] auto PrepareEpochAfterRegistryContention(
            const Prism::Application::DiagnoseRuntimeConfiguration& Configuration)
            -> std::expected<Prism::Diagnose::RenderEpochPin, Prism::Application::DiagnoseRuntimeError>
        {
            constexpr auto MaxBusyRetries = 64U;
            for (auto Attempt = 0U; Attempt < MaxBusyRetries; ++Attempt)
            {
                auto Prepared = Runtime_.PrepareEpoch(Configuration);
                if (Prepared ||
                    Prepared.error().Code !=
                        Prism::Application::DiagnoseRuntimeErrorCode::ResourceUnavailable ||
                    Prepared.error().Message != "Diagnose epoch registry is busy")
                {
                    return Prepared;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds{1});
            }
            return Runtime_.PrepareEpoch(Configuration);
        }

    private:
        /** @brief 本用例的临时目录路径。 */
        std::filesystem::path Root_{};
        /** @brief 安装或准备 epoch 时使用的测试配置。 */
        Prism::Application::DiagnoseRuntimeConfiguration Configuration_{};
        /** @brief 环境持有并负责收尾的诊断运行时。 */
        Prism::Application::DiagRun Runtime_{};
    };

} // namespace Prism::TestSupport
