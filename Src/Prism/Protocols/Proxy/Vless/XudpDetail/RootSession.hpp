/** @file RootSession.hpp @brief XUDP 根会话的 typed Run、关联与 writer 退休边界。 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/Vless/XudpDetail/Assoc.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <atomic>
#include <chrono>
#include <expected>
#include <memory>
#include <system_error>
#include <utility>

namespace Prism::Vless::Xudp
{
    /** @brief XUDP 运行或排空尝试的结果。 */
    using RunResult = std::expected<void, Prism::Fault::Failure>;

    /**
     * @brief 登记 reader、执行域或子任务的失败。
     * @param Root 保存失败的根状态。
     * @param Failure 待记录的失败；可替换之前的可重试失败。
     */
    auto PreserveRunFailure(State& Root, Prism::Fault::Failure Failure)
        -> void;

    /**
     * @brief 根据记录的失败和物理退休状态生成运行结果。
     * @param Root 借用的根状态。
     * @return 成功时无值，否则返回保留的失败。
     */
    [[nodiscard]] auto CurrentRunResult(const State& Root)
        -> RunResult;

    /** @brief 在读帧作用域退出时通知根会话。 */
    class FrameCompletion final
    {
    public:
        /**
         * @brief 持有需要接收读帧完成通知的根状态。
         * @param Root 共享持有的根状态。
         */
        explicit FrameCompletion(std::shared_ptr<State> Root);

        /** @brief 尝试通知根状态读帧作用域正在退出。 */
        ~FrameCompletion();

    private:
        /** @brief 接收完成通知的共享根状态。 */
        std::shared_ptr<State> Root_;
    };

    /**
     * @brief 运行读帧循环并将异常交给任务域处理。
     * @param Root 共享持有的根状态。
     * @return 等待读帧循环结束。
     */
    auto RunFrames(std::shared_ptr<State> Root)
        -> Net::awaitable<void>;

    /**
     * @brief 尝试排空读帧、关联、写入和底层载体活动。
     * @param Root 借用的根状态句柄，须保持有效至协程结束。
     * @return 等待本轮排空尝试结束；失败记录在根状态中。
     */
    auto DrainOwnedResources(const std::shared_ptr<State>& Root)
        -> Net::awaitable<void>;

    /**
     * @brief 等待正在进行的排空发出通知。
     * @param Root 借用的根状态句柄，须保持有效至协程结束。
     * @return 等待通知或计时器错误；错误记录在根状态中。
     */
    auto WaitForDrainCompletion(const std::shared_ptr<State>& Root)
        -> Net::awaitable<void>;

    /**
     * @brief 结束当前排空标记并唤醒等待者。
     * @param Root 待更新的根状态。
     */
    auto SignalDrainCompletion(State& Root) noexcept
        -> void;

    /**
     * @brief 等待运行预约并尝试排空活动资源。
     * @param Root 借用的根状态句柄，须保持有效至协程结束。
     * @return 等待本轮尝试结束，返回当前运行结果。
     */
    auto DrainActivityResources(const std::shared_ptr<State>& Root)
        -> Net::awaitable<RunResult>;

    /**
     * @brief 检查退休条件并尝试释放根会话资源。
     * @param Root 借用的根状态句柄，须保持有效至协程结束。
     * @return 等待本轮尝试结束，返回当前运行结果。
     * @note 物理退休须通过活动句柄的 IsRetired 确认。
     */
    [[nodiscard]] auto FinishPhysicalRetirement(const std::shared_ptr<State>& Root)
        -> Net::awaitable<RunResult>;

    /**
     * @brief 排空运行资源、归还预约并尝试完成退休。
     * @param Root 借用的根状态句柄，须保持有效至协程结束。
     * @param Reservation 运行期间持有的排空预约。
     * @return 等待本轮尝试结束，返回当前运行结果。
     */
    auto DrainRunResources(const std::shared_ptr<State>& Root, Prism::Lifecycle::DrainReservation Reservation)
        -> Net::awaitable<RunResult>;

    /** @brief 管理 XUDP 根会话及其活动退休。 */
    class RootSession final : public Prism::Contract::MuxSession
    {
        /** @brief 保持根状态并提供封止、排空和退休查询。 */
        class SessionActivity final : public Prism::Contract::TransportAction
        {
        public:
            /**
             * @brief 保存根状态。
             * @param Value 共享持有的根状态。
             */
            explicit SessionActivity(std::shared_ptr<State> Value);

            /** @brief 封止 XUDP 的 frame、association、writer 与 Run reservation。 */
            auto Seal() noexcept
                -> void override;

            /**
             * @brief 获取根状态执行器。
             * @return 根状态的串行执行器。
             */
            [[nodiscard]] auto Executor() const
                -> Net::any_io_executor override;

            /**
             * @brief 查询根资源和任务是否已退休。
             * @return 满足所有退休条件时返回 true，否则返回 false。
             */
            [[nodiscard]] auto IsRetired() const noexcept
                -> bool override;

            /**
             * @brief 活动 Run 退栈后再统一 drain；失败保留同一 owner 供重试。
             * @return 等待本轮排空尝试结束，返回当前运行结果或排空失败。
             */
            [[nodiscard]] auto Drain()
                -> Net::awaitable<RunResult> override;

        private:
            /** @brief 共享持有的根状态。 */
            std::shared_ptr<State> State_;
        };

    public:
        /**
         * @brief 创建根会话和活动句柄。
         * @param Inbound 共享持有的入站载体。
         * @param Binding 包服务与观测配置。
         * @param UseState 运行请求必须匹配的代次使用状态。
         */
        RootSession(Prism::SharedIoTransport Inbound, Prism::Protocols::DatagramBinding Binding,
            std::shared_ptr<Prism::Foundation::GenerationUseState> UseState);

        /** @brief 请求关闭会话；物理退休由活动句柄确认。 */
        ~RootSession() override;

        /**
         * @brief 运行 XUDP 会话并尝试排空其资源。
         * @param Request 移交的账户租约、元数据和代次状态；代次须与构造时一致。
         * @return 等待运行和排空尝试结束；成功返回空值，失败返回保留的错误。
         * @note 排空失败时通过 Activity 重试，并用 IsRetired 判断物理退休。
         */
        [[nodiscard]] auto Run(Prism::Contract::MuxRootRequest Request)
            -> Net::awaitable<RunResult> override;

        /**
         * @brief 获取会话活动 owner。
         * @return 与会话共享所有权的活动句柄。
         */
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::TransportAction> override;

        /**
         * @brief 查询会话是否已物理退休。
         * @return 资源已释放返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override;

        /**
         * @brief 在原执行域查询是否启用独占借用。
         * @return 已持有借用返回 true，否则返回 false。
         */
        [[nodiscard]] auto UsesBorrowedCarrier() const noexcept
            -> bool;

        /** @brief 封止活动并请求取消会话。 */
        auto Cancel() noexcept
            -> void override;

        /** @brief 封止活动并请求停止会话。 */
        auto Close() noexcept
            -> void override;

    private:
        /** @brief 根会话状态。 */
        std::shared_ptr<State> State_;
        /** @brief 与会话共享根状态的活动句柄。 */
        std::shared_ptr<SessionActivity> Activity_;
    };
} // namespace Prism::Vless::Xudp
