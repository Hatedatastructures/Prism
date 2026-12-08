/**
 * @file ConnectionDrain.hpp
 * @brief 管理 listener 准入的关闭交付、载体排空和配额归还。
 */

#pragma once

#include <Prism/Infra/Executor/PrepareAction.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Runtime/Control/ConnectionGate.hpp>

#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <cstdint>
#include <exception>
#include <memory>
#include <utility>

namespace Prism::Runtime
{
    class Session;
}

namespace Prism::Runtime::Detail
{

    namespace Net = boost::asio;

    /** @brief admission task 的真实执行/排空状态，不由 TaskOutcome 猜测。 */
    struct SessionAdmissionState final
    {
        /** @brief 会话的 Run 是否已经开始。 */
        std::atomic<bool> Started{false};
        /** @brief 会话是否已确认真实排空。 */
        std::atomic<bool> Drained{false};
        /** @brief 会话是否已发布不可重试的终态失败。 */
        std::atomic<bool> Terminal{false};
        /** @brief 会话排空是否可以继续重试。 */
        std::atomic<bool> Retryable{false};
        /** @brief 在排空完成前保留的会话 owner。 */
        std::atomic<std::shared_ptr<Prism::Runtime::Session>> SessionOwner{};
        /** @brief 会话终态失败的首因。 */
        Prism::Fault::FailState TerminalFailure;

        /**
         * @brief 保留会话 owner 供后续排空使用。
         * @param Owner 按值接收的共享会话。
         */
        auto RetainSession(std::shared_ptr<Prism::Runtime::Session> Owner) noexcept
            -> void;

        /** @brief 释放保留的会话 owner。 */
        auto ReleaseSession() noexcept
            -> void;
    };

    /**
     * @brief 管理准入连接的关闭、排空和退休。
     * @details 已启动的 Session 须确认排空或终态失败。
     * @note 终态失败仍须关闭并排空载体，失败的资源保留在 storage。
     */
    class ConnectionDrain final : public Prism::Executor::ClosingResource,
                                  public std::enable_shared_from_this<ConnectionDrain>
    {
    public:
        /** @brief 提供连接排空所需的载体、预约及会话状态。 */
        struct Options final
        {
            /** @brief 待关闭并排空的共享载体。 */
            Prism::SharedIoTransport Transport;
            /** @brief 连接退休后归还的监听器预约。 */
            std::shared_ptr<ConnectionGate::Reservation> Reservation;
            /** @brief 可选的会话关闭交付动作。 */
            std::shared_ptr<Prism::Executor::PrepAction> CloseAction;
            /** @brief 可选的会话运行与排空状态。 */
            std::shared_ptr<SessionAdmissionState> SessionState;
        };

        /**
         * @brief 接管连接排空需要的资源。
         * @param Input 按值移交的载体、预约及可选会话状态。
         */
        explicit ConnectionDrain(Options Input);

        /** @brief 在载体 Activity 执行器启动排空；失败 owner 保留于 CloseStore。 */
        auto Start() noexcept
            -> void;

        /** @brief 请求或重试尚未完成的连接退休。 */
        auto RequestRetirement() noexcept
            -> void override;

        /**
         * @brief 查询连接是否已完成退休。
         * @return 已退休时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override;

        /**
         * @brief 查询退休派发是否不可用。
         * @return 已记录派发不可用时为 true，否则为 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override;

        /** @brief 连接排空通过 Activity::Drain 驱动，不依赖 CloseStore 的关联重试扫描。 */
        [[nodiscard]] auto SupportsDependentRetry() const noexcept
            -> bool override
        {
            return false;
        }

        /** @brief 首次进入 Session::Run；未启动任务的 cleanup 不等待伪造 Session 终态。 */
        auto MarkSessionStarted() noexcept
            -> void;

        /**
         * @brief 为真实 Run 协程保留会话及其相关 owner。
         * @param SessionOwner 按值接收的共享会话；没有状态时忽略。
         */
        auto RetainSession(std::shared_ptr<Prism::Runtime::Session> SessionOwner) noexcept
            -> void;

        /** @brief Session Control delivery 与 Active Finalize 全成功后的正式确认。 */
        auto MarkSessionDrained() noexcept
            -> void;

        /**
         * @brief 会话终态但未真实排空时发布失败并保留关闭 owner。
         * @param Error 终态失败原因。
         */
        auto MarkSessionTerminalFailure(Prism::Fault::Failure Error) noexcept
            -> void;

        /**
         * @brief 会话任务退出且关闭可重试时保留 owner。
         * @param Error 可重试的失败原因。
         */
        auto MarkSessionRetryableFailure(Prism::Fault::Failure Error) noexcept
            -> void;

        /**
         * @brief 为预构造 owner 安装会话关闭交付和状态。
         * @param CloseAction 会话关闭交付动作。
         * @param SessionState 会话运行及排空状态。
         */
        auto ConfigureSession(std::shared_ptr<Prism::Executor::PrepAction> CloseAction,
            std::shared_ptr<SessionAdmissionState> SessionState) noexcept
            -> void;

        /**
         * @brief 创建共享持有的连接排空 owner。
         * @param Input 按值移交的连接资源和会话状态。
         * @return 新建的共享 owner；分配失败时抛出异常。
         */
        [[nodiscard]] static auto Make(Options Input)
            -> std::shared_ptr<ConnectionDrain>
        {
            return std::make_shared<ConnectionDrain>(std::move(Input));
        }

    private:
        /** @brief 接收连接排空协程的完成结果并检测投递丢失。 */
        struct DispatchCompletion final
        {
            /** @brief 保活本次派发的连接排空 owner。 */
            std::shared_ptr<ConnectionDrain> Owner;
            /** @brief 本次派发序号。 */
            std::uint64_t Generation{0};
            /** @brief 完成回调报告的异常。 */
            std::exception_ptr Error;
            /** @brief 完成回调是否已执行。 */
            bool Invoked{false};

            /**
             * @brief 创建退休派发的完成记录。
             * @param Value 需要保活的连接排空 owner。
             * @param ValueGeneration 本轮派发序号。
             */
            DispatchCompletion(std::shared_ptr<ConnectionDrain> Value,
                const std::uint64_t ValueGeneration) noexcept;

            /**
             * @brief 移交完成记录。
             * @param Other 被移交的记录。
             */
            DispatchCompletion(DispatchCompletion&& Other) noexcept;

            /** @brief 根据回调是否执行通知 owner 完成或派发丢失。 */
            ~DispatchCompletion() noexcept;

            /**
             * @brief 保存协程完成时报告的异常。
             * @param Value 完成异常；正常完成时为空。
             */
            auto operator()(std::exception_ptr Value) noexcept
                -> void;
        };

        /**
         * @brief 查询会话是否已发布终态失败。
         * @return 已发布时为 true；没有会话状态或未发布时为 false。
         */
        [[nodiscard]] auto HasTerminalSessionFailure() const noexcept
            -> bool;

        /** @brief 保留 owner 并在载体执行器上启动一轮退休。 */
        auto StartOwner() noexcept
            -> void;

        /**
         * @brief 驱动会话和载体的关闭排空尝试。
         * @param Owner 在尝试结束前保活的连接排空 owner。
         * @return 等待本轮尝试结束；失败和待重试状态保存在 owner 中。
         * @note 等待期间屏蔽取消；本轮结束不代表资源已经退休。
         */
        static auto Run(std::shared_ptr<ConnectionDrain> Owner)
            -> Net::awaitable<void>;

        /**
         * @brief 继续可重试的会话排空并交付必要错误。
         * @param Owner 在尝试结束前保活的连接排空 owner。
         * @return 等待尝试结束；会话已排空且排空错误交付未失败时为 true，否则为 false。
         * @note 流量退休或其错误交付失败会记录，不改变本方法的 true 结果。
         */
        [[nodiscard]] static auto ResumeSession(std::shared_ptr<ConnectionDrain> Owner)
            -> Net::awaitable<bool>;

        /**
         * @brief 保存失败并标记本轮退休阻塞。
         * @param Error 本次失败。
         */
        auto Block(Prism::Fault::Failure Error) noexcept
            -> void;

        /**
         * @brief 记录会话终态失败并标记退休阻塞。
         * @param Error 会话终态失败。
         */
        auto RecordTerminalFailure(Prism::Fault::Failure Error) noexcept
            -> void;

        /**
         * @brief 标记派发不可用并保留等待重试的 owner。
         * @param Error 派发失败原因。
         */
        auto BlockDispatch(Prism::Fault::Failure Error) noexcept
            -> void;

        /**
         * @brief 保存终态失败并结束本轮尝试。
         * @param Error 会话终态失败。
         */
        auto BlockTerminal(Prism::Fault::Failure Error) noexcept
            -> void;

        /**
         * @brief 查询原执行域是否可接收派发。
         * @return 执行域凭据存在且可派发时为 true，否则为 false。
         */
        [[nodiscard]] auto CanDispatch() const noexcept
            -> bool
        {
            return Reclaimer_ && Reclaimer_->CanDispatch();
        }

        /** @brief Session 完整终态尚未发布时保留预约；这不是关闭失败。 */
        auto WaitForSessionDrain() noexcept
            -> void;

        /**
         * @brief 处理尚未完成的当前派发丢失。
         * @param Generation 丢失派发的序号。
         */
        auto OnDispatchDropped(const std::uint64_t Generation) noexcept
            -> void;

        /**
         * @brief 处理派发完成结果并在成功时归还资源。
         * @param Generation 完成派发的序号。
         * @param Error 完成异常；正常完成时为空。
         */
        auto OnDispatchCompleted(const std::uint64_t Generation, const std::exception_ptr& Error) noexcept
            -> void;

        /** @brief 需要关闭和排空的连接载体。 */
        Prism::SharedIoTransport Transport_;
        /** @brief 连接退休后归还的监听器预约。 */
        std::shared_ptr<ConnectionGate::Reservation> Reservation_;
        /** @brief 可选的会话关闭交付动作。 */
        std::shared_ptr<Prism::Executor::PrepAction> CloseAction_;
        /** @brief 会话运行、排空及失败状态。 */
        std::shared_ptr<SessionAdmissionState> SessionState_;
        /** @brief 保留未退休资源并驱动重试的关闭存储。 */
        std::shared_ptr<Prism::Executor::CloseStore> Storage_;
        /** @brief 冷创建的原 Activity 执行域凭据，支持正式 io_context 与 strand 类型。 */
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer_;
        /** @brief 当前退休尝试是否已经启动。 */
        std::atomic<bool> Started_{false};
        /** @brief 本轮尝试是否满足完成退休的条件。 */
        std::atomic<bool> Completed_{false};
        /** @brief 当前退休是否因失败而阻塞。 */
        std::atomic<bool> Blocked_{false};
        /** @brief 退休派发是否不可用。 */
        std::atomic<bool> DispatchUnavailable_{false};
        /** @brief 连接是否已经退休。 */
        std::atomic<bool> Retired_{false};
        /** @brief 本轮协程结束后是否需要重新请求退休。 */
        std::atomic<bool> RetryRequested_{false};
        /** @brief 最近一次退休派发的序号。 */
        std::atomic<std::uint64_t> DispatchGeneration_{0};
        /** @brief 连接退休过程记录的失败。 */
        Prism::Fault::FailState Failure_;
    };

} // namespace Prism::Runtime::Detail
