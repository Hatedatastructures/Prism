/**
 * @file ChainRetirement.hpp
 * @brief 传输链统一关闭、逐层 Activity 排空与失败实物回收。
 */
#pragma once

#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <expected>
#include <memory>
#include <vector>

namespace Prism::Protocol::Common
{
    /** @brief 管理传输链关闭与逐层活动排空，未退休时移交进程级回收器重试。 */
    class ChainRetirement final : public Prism::Executor::ClosingResource,
                                  public std::enable_shared_from_this<ChainRetirement>
    {
        struct Delivery;
        struct Completion;
        struct PinnedRequest;

    public:
        /** @brief 在传输原执行器上关闭链并等待各层活动排空。 */
        [[nodiscard]] static auto RetireAndDrain(SharedIoTransport Transport)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 进程级回收重试入口；仅投递到原执行器。 */
        auto RequestRetirement()
            -> void override;

        /** @brief 仅在 Close 成功且全部活动退栈后返回 true。 */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override;

        /** @brief 原执行器无法投递回收命令时返回 true。 */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override;

    private:
        explicit ChainRetirement(SharedIoTransport Transport);

        [[nodiscard]] auto RetireOnExecutor()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        auto StartRetry()
            -> void;

        auto Record(Prism::Fault::Failure Failure) noexcept
            -> void;

        auto Hold() noexcept
            -> void;

        SharedIoTransport Transport_;
        std::shared_ptr<Prism::Executor::CloseStore> Storage_;
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer_;
        std::vector<std::shared_ptr<Prism::Contract::TransportAction>> Activities_;
        Prism::Fault::FailState Failure_;
        std::atomic<bool> Scheduled_{false};
        std::atomic<bool> Retired_{false};
    };
} // namespace Prism::Protocol::Common
