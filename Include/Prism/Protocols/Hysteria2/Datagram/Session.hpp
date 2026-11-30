/**
 * @file Session.hpp
 * @brief 一个 Hysteria2 UDP 关联的子 owner。
 */

#pragma once

#include <Prism/Account/Lease.hpp>
#include <Prism/Protocols/Hysteria2/Admission.hpp>
#include <Prism/Protocols/Quic/Datagram/Adapter.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <vector>

namespace Prism::Hysteria2
{

    /**
     * @brief 一个已认证 QUIC 数据报根会话及其有界 UDP association 集合。
     * @details Create 接管 Options 中的 provider、账户 lease 和服务引用；每个 H2 SessionId 独占一个
     *          UDP owner。所有状态与 Close 均在 Executor() 返回的串行执行域访问，该 context
     *          必须运行至子任务、association 和载体真正排空。Close 停止新工作并请求取消，Drain 等待
     *          真实完成；取消或关闭失败保留 owner 与 Failure。UDP 不支持半关闭，最终关闭由本会话
     *          分别交给 association 和底层载体 owner。每个根会话最多 64 个 association、每个关联
     *          最多 16 个排队输入、根回包队列最多 64 个；域名解析期限为 2 秒，空闲期限不超过 60 秒。
     *          完成回调只在根协程退栈后调用。
     */
    class DatagramSession final : public std::enable_shared_from_this<DatagramSession>
    {
    public:
        struct Options final
        {
            boost::asio::any_io_executor Executor{};
            Prism::Quic::SharedDatagramProvider Provider{};
            Prism::Account::StreamLease Lease;
            Prism::AccountId AccountId{};
            AdmissionServices Services;
            std::function<void(std::exception_ptr)> Completed;
            Prism::Contract::RequestMetadata Metadata{};
            std::function<void(Prism::Fault::Failure)> Failed;
            Prism::Contract::SharedQuicExecutorPool AssociationExecutors{};
            boost::asio::any_io_executor OwnerExecutor{};
            std::size_t AssociationExecutorOffset{0};
            /** @brief 每个 SessionId 的空闲期限；必须大于零且不超过 60 秒。 */
            std::chrono::milliseconds IdleTimeout{std::chrono::seconds(60)};
        };

        [[nodiscard]] static auto Create(Options OptionsValue) -> std::shared_ptr<DatagramSession>;

        ~DatagramSession() noexcept;

        DatagramSession(const DatagramSession&) = delete;
        auto operator=(const DatagramSession&) -> DatagramSession& = delete;

        /** @brief 在固定串行 executor 提交唯一根任务；提交失败可抛出异常。 */
        auto Start() -> void;
        /** @brief 在会话串行 executor 封止并取消；失败保留实际 owner 与原生 cause。 */
        [[nodiscard]] auto Close() noexcept -> std::expected<void, Prism::Fault::Failure>;
        /** @brief 返回实际串行执行域；Options.Executor 非 strand 时由会话创建 strand。 */
        [[nodiscard]] auto Executor() const -> boost::asio::any_io_executor
        {
            return Options_.Executor;
        }
        /** @brief 切换至原串行 executor 重试关闭并等待真实排空；并发调用返回 WouldBlock。 */
        [[nodiscard]] auto Drain() -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;
        /** @brief 启动已进入根任务提交阶段；不表示提交成功或任务已排空。 */
        [[nodiscard]] auto IsStarted() const noexcept -> bool
        {
            return Started_;
        }
        /** @brief 所有 association 与协议任务均真实退栈后才返回 true。 */
        [[nodiscard]] auto IsRetired() const noexcept -> bool
        {
            return Retired_;
        }

    private:
        struct PumpState;
        explicit DatagramSession(Options OptionsValue);

        auto StartOnExecutor() -> void;
        auto CloseOnExecutor() noexcept -> std::expected<void, Prism::Fault::Failure>;
        [[nodiscard]] auto Run() -> boost::asio::awaitable<void>;
        [[nodiscard]] static auto DrainOwned(std::shared_ptr<DatagramSession> Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;
        auto ReportBytes(std::uint64_t Uploaded, std::uint64_t Downloaded) noexcept -> void;
        auto FlushReportBytes() noexcept -> void;
        auto RecordAsyncDrop(std::size_t Count = 1U) noexcept -> void;
        auto RecordAsyncUploaded(std::uint64_t Bytes) noexcept -> void;
        auto RecordAsyncDownloaded(std::uint64_t Bytes) noexcept -> void;
        auto RecordFailure(Prism::Fault::Failure Failure) noexcept -> void;
        auto Complete(std::exception_ptr Error) noexcept -> void;

        Options Options_;
        DatagramSessionReport Report_;
        std::shared_ptr<PumpState> State_;
        std::uint64_t PendingUploadedBytes_{0};
        std::uint64_t PendingDownloadedBytes_{0};
        std::uint32_t PendingReportCount_{0};
        std::atomic<std::uint64_t> AsyncUploadedBytes_{0};
        std::atomic<std::uint64_t> AsyncDownloadedBytes_{0};
        std::atomic<std::uint64_t> AsyncDroppedDatagrams_{0};
        bool Closing_{false};
        bool ProviderClosed_{false};
        bool ResourcesDrained_{false};
        bool Retired_{false};
        bool Draining_{false};
        bool Completed_{false};
        bool Started_{false};
        std::atomic<bool> ClosePosted_{false};
    };

} // namespace Prism::Hysteria2
