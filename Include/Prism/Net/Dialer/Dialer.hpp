/**
 * @file Dialer.hpp
 * @brief 提供统一的 TCP 地址竞速拨号。
 * @details 注入 DNS、期限、地址族与连接函数。
 */

#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Net/Dns/Resolver.hpp>
#include <Prism/Foundation/Utility/FlowSink.hpp>
#include <Prism/Net/Target.hpp>

#include <boost/system/error_code.hpp>
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace Prism::Network::Dialer
{
    namespace Net = boost::asio;
    /** @brief 拨号候选使用的 TCP 协议类型。 */
    using Tcp = Net::ip::tcp;

    /**
     * @brief 保存拨号阶段观测所需的弱引用和 worker 标识。
     */
    struct ObservationOwner final
    {
        /** @brief 拨号阶段观测的弱引用接收端。 */
        std::weak_ptr<Prism::Foundation::FlowSink> Sink;

        /** @brief 观测事件所属的工作线程标识。 */
        Prism::WorkerId Worker;
    };

    /**
     * @brief 记录一次 DNS 或 socket 连接阶段。
     * @details 退出而未完成时报告取消。
     */
    class StageObservation final
    {
    public:
        /**
         * @brief 开始阶段观测。
         * @param Owner 同步借用的观测入口。
         * @param Stage 要记录的网络阶段。
         */
        StageObservation(const ObservationOwner& Owner, Prism::Foundation::NetworkLatencyStage Stage);

        /**
         * @brief 禁止复制阶段观测。
         * @param 1 不可复制的观测对象。
         */
        StageObservation(const StageObservation&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 不可复制的观测对象。
         * @return 该操作已删除。
         */
        auto operator=(const StageObservation&)
            -> StageObservation& = delete;

        /** @brief 未完成时报告取消；已完成或无接收端时不重复报告。 */
        ~StageObservation();

        /**
         * @brief 最多报告一次阶段结果和耗时。
         * @param Failure 阶段结果，默认表示成功。
         */
        auto Complete(Prism::Fault::Failure Failure = {}) noexcept
            -> void;

    private:
        /** @brief 本次观测期间保活的接收端；报告后为空。 */
        std::shared_ptr<Prism::Foundation::FlowSink> Sink_;

        /** @brief 待报告的工作线程标识。 */
        Prism::WorkerId Worker_;

        /** @brief 待报告的网络阶段。 */
        Prism::Foundation::NetworkLatencyStage Stage_;

        /** @brief 接收端有效时记录的阶段起始时间。 */
        std::chrono::steady_clock::time_point Started_{};
    };

    /**
     * @brief 配置拨号期限、地址族、解析器和候选连接函数。
     * @details 全部候选共享同一个连接期限。
     * @note DNS 解析不计入候选竞速期限。
     */
    struct DialOptions final
    {
        /**
         * @brief 保存单候选连接的借用输入。
         * @details socket 与端点须存活至连接协程完成。
         */
        struct ConnectRequest final
        {
            /** @brief 借用至候选连接协程完成的 socket。 */
            Tcp::socket& Socket;

            /** @brief 借用至候选连接协程完成的目标端点。 */
            const Tcp::endpoint& Endpoint;
        };

        /**
         * @brief 执行单个候选连接，借用输入至 awaitable 完成并返回原生错误。
         * @details 待决操作须绑定传入的取消槽。
         */
        using ConnectFn =
            std::function<Net::awaitable<boost::system::error_code>(ConnectRequest, Net::cancellation_slot)>;

        /** @brief 全部候选共享的连接期限。 */
        std::chrono::milliseconds Timeout{std::chrono::seconds(10)};

        /** @brief 是否保留 IPv6 候选。 */
        bool EnableIpv6{true};

        /** @brief 域名解析 owner；为空时域名拨号返回 DnsFailed。 */
        std::shared_ptr<Prism::Network::Dns::Resolver>
            Resolver{};

        /** @brief DNS 与连接阶段使用的观测入口。 */
        ObservationOwner Observation{};

        /** @brief 可选候选连接函数；为空时使用真实 socket 连接。 */
        ConnectFn Connect{};
    };

    /**
     * @brief 对 TCP 地址候选执行可取消的并发拨号。
     * @details 首个成功候选胜出，败者取消并在返回前退出。
     */
    class Dialer final
    {
    public:
        /**
         * @brief 创建拨号器。
         * @param Executor 候选 socket 的执行器。
         * @param Options 按值接收的拨号配置。
         */
        explicit Dialer(Net::any_io_executor Executor, DialOptions Options = {})
            : Executor_(std::move(Executor)), Options_(std::move(Options))
        {
        }

        /**
         * @brief 拨号并移交首个成功的 socket；失败返回唯一领域失败值。
         * @param Target 按值接管 typed 主机与数值端口；域名需要已注入的 Resolver。
         * @return 首个成功的独占 socket；取消、超时或连接失败时返回 Failure，可能包含原生错误。
         * @details 所有候选共享期限，返回前关闭并等待败者退出。
         * @note 调用方须保持拨号器存活至协程完成；接收方负责成功 socket 的 I/O、半关闭和最终关闭。
         */
        [[nodiscard]] auto Connect(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Tcp::socket, Prism::Fault::Failure>>;

        /**
         * @brief 在任何 Connect 前设置观测入口。
         * @param Owner 按值接收的弱引用和 worker 标识；不拥有 sink 的最终关闭权。
         */
        auto AttachObservations(ObservationOwner Owner)
            -> void
        {
            Options_.Observation = std::move(Owner);
        }

    private:
        /**
         * @brief 保存单个候选的 socket 与取消槽。
         * @details 竞速 owner 保活两者直到该候选退栈。
         */
        struct Attempt final
        {
            /**
             * @brief 创建候选 socket。
             * @param Executor 候选 socket 的执行器。
             */
            explicit Attempt(Net::any_io_executor Executor);

            /** @brief 本候选持有的 socket。 */
            Tcp::socket Socket;

            /** @brief 取消本候选连接的信号。 */
            Net::cancellation_signal Signal;

            /** @brief 是否已请求取消此候选。 */
            bool CancelRequested{false};

            /** @brief 发送候选取消信号时是否抛出异常。 */
            bool CancelFailed{false};
        };

        /** @brief 记录地址竞速的胜出候选、错误及终止状态。 */
        struct RaceOutcome final
        {
            /** @brief 首个胜出候选的索引；无胜者时为空。 */
            std::optional<std::size_t> Winner;

            /** @brief 最近一次候选或期限监视错误。 */
            boost::system::error_code LastError;

            /** @brief 启动、等待或取消交付的故障。 */
            Prism::Fault::Failure StartFailure{};

            /** @brief 是否在胜出前到达竞速期限。 */
            bool Expired{false};

            /** @brief 是否因调用方取消而终止。 */
            bool Aborted{false};
        };

        /** @brief 单个连接协程的完成异常和原生连接结果。 */
        struct AttemptCompletion final
        {
            /** @brief 候选协程抛出的异常，可为空。 */
            std::exception_ptr Exception;

            /** @brief 候选连接返回的原生错误。 */
            boost::system::error_code Error;
        };

        /**
         * @brief 保存原执行器上的候选与最终回执。
         * @details 每个完成回调只登记自身退栈。
         */
        struct Race final
        {
            /**
             * @brief 初始化竞速状态。
             * @param Executor socket 执行器。
             * @param RaceExecutor 串行推进竞速的执行器。
             */
            Race(Net::any_io_executor Executor, Net::any_io_executor RaceExecutor);

            /** @brief 创建候选 socket 使用的执行器。 */
            Net::any_io_executor Executor;

            /** @brief 串行推进候选与完成状态的执行器。 */
            Net::any_io_executor RaceExecutor;

            /** @brief 唤醒竞速最终等待者的定时器。 */
            Net::steady_timer Finished;

            /** @brief 接收调用方取消的关联槽位。 */
            Net::cancellation_slot CallerSlot;

            /** @brief 启动时检查的调用方取消状态。 */
            Net::cancellation_state InitialCancellation;

            /** @brief 待竞速的目标端点，索引与 Attempts 对应。 */
            std::vector<Tcp::endpoint> Candidates;

            /** @brief 保活各候选 socket 和取消槽直到退栈。 */
            std::vector<std::shared_ptr<Attempt>> Attempts;

            /** @brief 用于取消期限监视协程的信号。 */
            std::shared_ptr<Net::cancellation_signal> Watch;

            /** @brief 候选连接使用的阶段观测入口。 */
            ObservationOwner Observation;

            /** @brief 候选连接函数；为空时使用 socket 连接。 */
            DialOptions::ConnectFn Connect;

            /** @brief 竞速期间累积的结果。 */
            RaceOutcome Outcome;

            /** @brief 调用方是否已请求取消竞速。 */
            std::atomic<bool> CancellationRequested{false};

            /** @brief 已启动的候选协程数。 */
            std::size_t Started{0};

            /** @brief 完成回调已登记的候选协程数；不表示回调自身已退栈。 */
            std::size_t Retired{0};

            /** @brief 是否仍在启动候选及期限监视。 */
            bool Starting{true};

            /** @brief 期限监视协程是否已启动。 */
            bool WatchStarted{false};

            /** @brief 期限监视是否未启动或已由完成回调登记。 */
            bool WatchRetired{true};

            /** @brief 是否已请求取消期限监视。 */
            bool WatchCanceled{false};

            /** @brief 发送期限监视取消信号是否抛出异常。 */
            bool WatchCancelFailed{false};

            /** @brief 期限监视是否以非取消错误结束。 */
            bool WatchFailed{false};

            /** @brief 是否已开始停止候选竞速。 */
            bool Stopping{false};

            /** @brief 是否已请求唤醒最终等待者。 */
            bool FinishRequested{false};
        };

        /**
         * @brief 从字面地址或注入解析器生成候选。
         * @param Options 借用的拨号配置。
         * @param Target 借用的目标；两者须存活至协程完成。
         * @return 等待解析结束并返回候选或解析故障。
         */
        [[nodiscard]] static auto ResolveCandidates(const DialOptions& Options,
                                                    const Prism::Network::Target& Target)
            -> Net::awaitable<std::expected<std::vector<Tcp::endpoint>, Prism::Fault::Failure>>;

        /**
         * @brief 执行单个候选连接。
         * @param State 保活的竞速状态。
         * @param Index 候选索引。
         * @return 等待连接结束并返回原生错误；退栈由完成回调登记。
         * @details 默认真实连接对回环地址最多尝试三次。
         */
        [[nodiscard]] static auto RunAttempt(std::shared_ptr<Race> State, const std::size_t Index)
            -> Net::awaitable<boost::system::error_code>;

        /**
         * @brief 运行候选竞速。
         * @param State 保活的竞速状态。
         * @param Timeout 全部候选共享的期限。
         * @return 等待已启动协程及期限监视退出后的结果。
         */
        [[nodiscard]] static auto RunRace(std::shared_ptr<Race> State, std::chrono::milliseconds Timeout)
            -> Net::awaitable<RaceOutcome>;

        /**
         * @brief 登记候选完成并选择首个胜者。
         * @param State 保活的竞速状态。
         * @param Index 候选索引。
         * @param Completion 候选异常和原生结果。
         */
        static auto CompleteAttempt(std::shared_ptr<Race> State, std::size_t Index,
                                    AttemptCompletion Completion)
            -> void;

        /**
         * @brief 请求取消一个候选。
         * @param Value 候选状态；信号抛异常时关闭其 socket。
         */
        static auto CancelAttempt(Attempt& Value) noexcept
            -> void;

        /**
         * @brief 请求取消已启动的期限监视。
         * @param State 竞速状态。
         */
        static auto CancelWatch(Race& State) noexcept
            -> void;

        /**
         * @brief 启动全部候选和期限监视。
         * @param State 保活的竞速状态。
         * @param Timeout 全部候选共享的连接期限。
         */
        static auto StartRace(std::shared_ptr<Race> State, std::chrono::milliseconds Timeout)
            -> void;

        /**
         * @brief 请求取消候选及期限监视并关闭候选 socket。
         * @param State 竞速状态。
         */
        static auto StopRace(Race& State)
            -> void;

        /**
         * @brief 记录调用方取消并推进竞速收尾。
         * @param State 保活的竞速状态。
         */
        static auto RequestCancel(std::shared_ptr<Race> State)
            -> void;

        /**
         * @brief 登记期限监视结果并处理到期或故障。
         * @param State 保活的竞速状态。
         * @param Exception 期限协程抛出的异常，可为空。
         * @param Error 定时器的原生结果。
         */
        static auto CompleteWatch(std::shared_ptr<Race> State, std::exception_ptr Exception,
                                  boost::system::error_code Error)
            -> void;

        /**
         * @brief 登记最终等待结果和可能的取消。
         * @param State 竞速状态。
         * @param Error 最终等待定时器的原生结果。
         */
        static auto RecordWaitCompletion(Race& State, boost::system::error_code Error)
            -> void;

        /**
         * @brief 将调用方取消转发到竞速执行域。
         * @param State 竞速状态的弱引用。
         * @param Type 调用方请求的取消类型。
         */
        static auto OnCallerCancellation(const std::weak_ptr<Race>& State, Net::cancellation_type_t Type)
            -> void;

        /**
         * @brief 在全部完成回调登记后请求交付最终结果。
         * @param State 竞速状态。
         */
        static auto TryFinish(Race& State) noexcept
            -> void;

        /**
         * @brief 安装等待回调并启动竞速。
         * @tparam Handler 完成处理器类型。
         * @param State 竞速状态。
         * @param Timeout 竞速期限。
         * @param Completion 完成处理器。
         */
        template <class Handler>
        static auto InitiateRaceWait(std::shared_ptr<Race> State, std::chrono::milliseconds Timeout,
                                     Handler Completion)
            -> void;

        /**
         * @brief 以指定 token 启动竞速等待。
         * @tparam Token 完成令牌类型。
         * @param State 竞速状态。
         * @param Timeout 竞速期限。
         * @param Completion 完成令牌。
         * @return 令牌适配后的异步结果。
         */
        template <class Token>
        static auto StartAndWait(std::shared_ptr<Race> State, std::chrono::milliseconds Timeout,
                                 Token&& Completion);

        /**
         * @brief 等待竞速期限。
         * @param State 保活的竞速状态。
         * @param Timeout 竞速期限。
         * @return 等待定时器结束并返回其原生结果。
         */
        [[nodiscard]] static auto WatchDeadline(std::shared_ptr<Race> State,
                                                const std::chrono::milliseconds Timeout)
            -> Net::awaitable<boost::system::error_code>;

        /**
         * @brief 关闭候选 socket。
         * @param State 同步借用的竞速状态。
         * @param Keep 保留的候选索引；为空时关闭全部。
         */
        static auto CloseAttempts(const Race& State, const std::optional<std::size_t> Keep)
            -> void;

        /** @brief 候选 socket 使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 按值持有的解析、竞速和观测配置。 */
        DialOptions Options_;
    };

} // namespace Prism::Network::Dialer
