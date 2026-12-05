/** @file Lifecycle.hpp @brief Application 账户持久化 owner 的启动、预热和最终关闭。 */
#pragma once

#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Application/Storage/Sqlite/Detail/Usage.hpp>
#include <Prism/Application/Storage/StoreRun.hpp>
#include <Prism/Application/Startup/Detail/Errors.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>

#include <exception>
#include <expected>
#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

namespace Prism::Application::StorageLifecycle
{
    namespace Detail
    {
        /**
         * @brief 在独立 io_context 中同步运行 awaitable。
         * @tparam Result 操作完成值类型。
         * @param Operation 按值接管的 awaitable。
         * @return 操作完成后的移动结果；异常重抛，未完成时抛出 runtime_error。
         */
        template <class Result>
        [[nodiscard]] auto RunBlocking(boost::asio::awaitable<Result> Operation)
            -> Result
        {
            boost::asio::io_context Context;
            std::optional<Result> Value;
            std::exception_ptr Error;
            boost::asio::co_spawn(Context, std::move(Operation),
                                  [&Value, &Error](std::exception_ptr Failure, Result ResultValue)
                                  {
                                      Error = std::move(Failure);
                                      Value.emplace(std::move(ResultValue));
                                  });
            Context.run();
            if (Error)
                std::rethrow_exception(Error);
            if (!Value)
                throw std::runtime_error("storage operation did not complete");
            return std::move(*Value);
        }

        /**
         * @brief 启动失败时关闭并等待本地存储 owner，失败原因仍由调用者主错误表达。
         * @param Owner 按值接管的存储 owner；可空。
         * @return Owner 为空或 Shutdown 成功且 Join 未抛出时为 true，否则为 false。
         */
        [[nodiscard]] inline auto ShutdownAndJoin(std::shared_ptr<Storage::StoreRun> Owner) noexcept
            -> bool
        {
            if (!Owner)
                return true;
            bool Succeeded = false;
            try
            {
                Succeeded = RunBlocking(Owner->Shutdown()).has_value();
            }
            catch (...)
            {
            }
            try
            {
                Owner->Join();
            }
            catch (...)
            {
                Succeeded = false;
            }
            return Succeeded;
        }
    }

    /**
     * @brief 空值使用配置旁 data/配置名；显式相对路径相对配置文件解析。
     * @param Configured 调用期间借用的存储目录配置。
     * @param ConfigurationPath 调用期间借用的配置文件路径。
     * @return 解析后的存储目录；空配置回退到配置旁 data/配置名。
     */
    [[nodiscard]] inline auto ResolveDirectory(const Configuration::StorageConfiguration& Configured,
                                               const std::filesystem::path& ConfigurationPath)
        -> std::filesystem::path
    {
        if (!Configured.Directory.empty())
        {
            const std::filesystem::path Path(Configured.Directory);
            if (Path.is_absolute() || ConfigurationPath.parent_path().empty())
                return Path;
            return ConfigurationPath.parent_path() / Path;
        }
        auto Parent = ConfigurationPath.parent_path();
        if (Parent.empty())
            Parent = std::filesystem::current_path();
        return Parent / "data" / ConfigurationPath.stem();
    }

    /**
     * @brief 在初始账户快照发布前打开真实存储并挂接唯一异步持久端口。
     * @param Runtime 同步借用的运行时；成功后取得存储 owner。
     * @param ConfigurationPath 调用期间借用的配置文件路径。
     * @return 打开并挂接成功时无值，否则返回启动错误。
     * @note 未转换为 StartupError 的异常继续传播。
     */
    [[nodiscard]] inline auto Open(const std::shared_ptr<App::AppState>& Runtime,
                                   const std::filesystem::path& ConfigurationPath)
        -> std::expected<void, StartupError>
    {
        if (!Runtime || !Runtime->Generation || !Runtime->Accounts.Identities)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Storage",
                                                             "storage requires an account identity owner"));
        }
        const auto& Configured = Runtime->Generation->Configuration().Storage;
        auto Opened = Detail::RunBlocking(Storage::StoreRun::Open(
            Storage::StorageOptions{ResolveDirectory(Configured, ConfigurationPath),
                                    {},
                                    Configured.HistoryMaxBytes}));
        if (!Opened)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Storage",
                                                             "storage runtime could not be opened"));
        }
        auto Owner = std::move(*Opened);
        const auto Attached = Runtime->Accounts.Identities->RuntimeRegistry()->AttachUsagePersistence(
            std::make_shared<Storage::Usage>(Owner), Owner->Incarnation());
        if (!Attached)
        {
            if (!Detail::ShutdownAndJoin(std::move(Owner)))
            {
                return std::unexpected(Startup::MakeStartupError(
                    StartupErrorCode::Runtime, "Storage",
                    "account usage persistence failed to attach and storage cleanup failed"));
            }
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::Runtime, "Accounts", "account usage persistence could not be attached"));
        }
        Runtime->StorageOwner = std::move(Owner);
        return {};
    }

    /**
     * @brief 初始 generation 发布后、监听器启动前为有限额度读取持久余额。
     * @param Runtime 同步借用的已打开运行时；不能缺少存储 owner。
     * @return 用量读取成功时无值，否则返回 typed failure。
     * @note 未转换为 Failure 的异常继续传播。
     */
    [[nodiscard]] inline auto WarmUsage(const std::shared_ptr<App::AppState>& Runtime)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Runtime || !Runtime->Accounts.Identities || !Runtime->StorageOwner)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        return Detail::RunBlocking(Runtime->Accounts.Identities->RuntimeRegistry()->FlushUsage(false));
    }

    /**
     * @brief 数据面全部退休后最终结算并封止存储执行域。
     * @param Runtime 借用至等待结束的运行时。
     * @return 等待用量 flush 与存储关闭结束；未接管存储时立即成功。
     * @note 未转换为 Failure 的异常继续传播。
     */
    [[nodiscard]] inline auto Finalize(const std::shared_ptr<App::AppState>& Runtime)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (!Runtime || !Runtime->StorageOwner)
            co_return std::expected<void, Prism::Fault::Failure>{};
        if (!Runtime->Accounts.Identities)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        const auto Flushed = co_await Runtime->Accounts.Identities->RuntimeRegistry()->FlushUsage(true);
        if (!Flushed)
            co_return std::unexpected(Flushed.error());
        const auto Closed = co_await Runtime->StorageOwner->Shutdown();
        if (!Closed)
            co_return std::unexpected(Closed.error());
        Runtime->StorageShutdownSucceeded.store(true, std::memory_order_release);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    /**
     * @brief 仅同步最终化路径等待存储线程；必须先完成 Finalize。
     * @param Runtime 同步借用的运行时；无存储 owner 时直接返回。
     * @note 未完成 Finalize 时抛出 runtime_error；等待异常继续传播。
     */
    inline auto Join(const std::shared_ptr<App::AppState>& Runtime)
        -> void
    {
        if (!Runtime || !Runtime->StorageOwner)
            return;
        if (!Runtime->StorageShutdownSucceeded.load(std::memory_order_acquire))
            throw std::runtime_error("storage shutdown was not completed");
        Runtime->StorageOwner->Join();
    }
}
