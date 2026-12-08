/**
 * @file Retirement.hpp
 * @brief SOCKS5 UDP 关联的关闭、失败记录与退休管理。
 */
#pragma once

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Common/ProtocolAction.hpp>
#include <Prism/Protocols/Proxy/Socks5/Session/Session.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <atomic>
#include <cstddef>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Socks5
{
    namespace Net = boost::asio;

    /**
     * @brief 管理一个 UDP_ASSOCIATE 的 Run、控制 TCP、原生 UDP socket 与失败退休。
     * @note 关闭请求安排在原执行器上执行；Drain 可交付退休结果或失败。
     */
    class UdpRetire final : public Prism::Contract::TransportAction,
                            public Prism::Executor::ClosingResource,
                            public std::enable_shared_from_this<UdpRetire>
    {
        friend class UdpAssoc;
        friend class AssocGate;

    private:
        /** @brief 在等待排空期间维护等待者计数。 */
        struct DrainWaiter final
        {
            /**
             * @brief 在等待期间登记一个等待者。
             * @param Count 借用的原子计数器，须活到本对象析构。
             */
            explicit DrainWaiter(std::atomic<std::size_t>& Count);

            /** @brief 离开等待时减少等待者计数。 */
            ~DrainWaiter();
            /** @brief 借用的排空等待者计数器。 */
            std::atomic<std::size_t>& Count_;
        };

    public:
        /** @brief 关联操作使用的失败类型。 */
        using Failure = Prism::Fault::Failure;
        /** @brief 无值成功或失败原因。 */
        using Result = std::expected<void, Failure>;
        /** @brief 退休状态发布后的通知函数。 */
        using Completion = std::function<void()>;
        /** @brief 由关联管理的 UDP 套接字类型。 */
        using Socket = Net::ip::udp::socket;

        /** @brief 保存 TCP 控制连接的本地和对端地址。 */
        struct ControlEndpointSnapshot final
        {
            /** @brief TCP 控制连接的本地端点。 */
            Net::ip::tcp::endpoint Local;
            /** @brief TCP 控制连接的对端端点。 */
            Net::ip::tcp::endpoint Peer;
        };

        /**
         * @brief 固定 TCP/UDP 管理 executor，并快照 TCP 所有层的真实 Activity owner。
         * @param Executor UDP 关联的原 executor；所有 UDP socket 与最终关闭都在此域执行。
         * @param Tcp 已接管的控制连接；本 owner 保留每层 Activity 直到 Drain 完成。
         */
        UdpRetire(Net::any_io_executor Executor, std::shared_ptr<Conn<>> Tcp);

    private:
        /** @brief 持有并在结束时归还关联操作预约。 */
        class Operation final
        {
        public:
            /**
             * @brief 转移关联操作及其预约。
             * @param Other 被移交的操作。
             */
            Operation(Operation&& Other) noexcept;

            /**
             * @brief 禁止复制操作预约。
             * @param 1 被禁止复制的操作。
             */
            Operation(const Operation&) = delete;

            /**
             * @brief 禁止复制赋值操作预约。
             * @param 1 被禁止复制的操作。
             * @return 此重载已删除，不可调用。
             */
            auto operator=(const Operation&) -> Operation& = delete;

            /** @brief 析构时归还尚未完成的预约。 */
            ~Operation();

            /** @brief 归还一次操作预约。 */
            auto Complete() noexcept
                -> void;

        private:
            friend class UdpRetire;
            /**
             * @brief 接管一个关联操作预约。
             * @param Owner 保活关联退休管理对象。
             * @param Reservation 已取得的操作预约。
             */
            Operation(std::shared_ptr<UdpRetire> Owner,
                Prism::Protocols::ProtocolAction::Reservation Reservation);

            /** @brief 预约期间保活关联退休管理对象。 */
            std::shared_ptr<UdpRetire> Owner_;
            /** @brief 待归还的操作预约；完成后为空。 */
            std::optional<Prism::Protocols::ProtocolAction::Reservation> Reservation_;
        };

        /**
         * @brief 取得一个关联操作预约。
         * @return 成功返回预约；关闭已请求或准入失败时返回错误。
         */
        [[nodiscard]] auto BeginOperation()
            -> std::expected<Operation, Failure>;

        /**
         * @brief 为唯一 Run 取得操作预约。
         * @return 首次调用返回预约或准入错误；重复调用返回 InvalidArgument。
         */
        [[nodiscard]] auto BeginRun()
            -> std::expected<Operation, Failure>;

    public:
        /**
         * @brief 返回 UDP 管理执行域；TCP 各层保留各自的 Activity。
         * @return UDP 关联使用的执行器句柄。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override;

        /** @brief 封止新 Run/Bind 准入，不提前归还当前协程的操作预约。 */
        auto Seal() noexcept
            -> void override;

        /**
         * @brief 请求关闭并等待关联退休或失败。
         * @return 成功表示退休已完成；失败时返回错误，资源可能仍在退休中。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<Result> override;

    private:
        /**
         * @brief 等待 Run 的关联退休；已有首错时可以提前返回。
         * @return 退休结果或已记录的首个失败。
         */
        [[nodiscard]] auto RunDrain()
            -> Net::awaitable<Result>;

        /**
         * @brief 借用入站 UDP 套接字。
         * @return 本对象持有的套接字引用，有效期不超过本对象。
         */
        [[nodiscard]] auto Ingress() noexcept
            -> Socket&
        {
            return Ingress_;
        }

        /**
         * @brief 借用出站 UDP 套接字。
         * @return 本对象持有的套接字引用，有效期不超过本对象。
         */
        [[nodiscard]] auto Egress() noexcept
            -> Socket&
        {
            return Egress_;
        }

        /**
         * @brief 读取已登记的出站 UDP 协议。
         * @return 有值为当前记录的协议，无值表示尚未登记或已清除。
         */
        [[nodiscard]] auto EgressProtocol() const noexcept
            -> std::optional<Net::ip::udp>
        {
            return EgressProtocol_;
        }

        /**
         * @brief 登记出站 UDP 协议。
         * @param Protocol 要记录的协议。
         */
        auto SetEgressProtocol(Net::ip::udp Protocol) noexcept
            -> void;

        /**
         * @brief 取得控制连接的共享所有权。
         * @return 当前控制连接；未持有或已退休时可为空。
         */
        [[nodiscard]] auto Tcp() const noexcept
            -> std::shared_ptr<Conn<>>
        {
            return Tcp_;
        }

        /**
         * @brief 读取 TCP 控制连接两端的地址。
         * @return 成功返回地址快照；连接不可用或端点读取失败时返回错误。
         */
        [[nodiscard]] auto ReadControlEndpoints() const
            -> std::expected<ControlEndpointSnapshot, Failure>;

        /**
         * @brief 取消并关闭出站套接字，关闭后清除所记协议。
         * @return 成功或关闭、取消中的首个失败。
         */
        auto CloseEgress() noexcept
            -> Failure;

        /**
         * @brief 获取关联操作的取消槽。
         * @return 借用的槽，其信号有效期不超过本对象。
         */
        [[nodiscard]] auto CancellationSlot() noexcept
            -> Net::cancellation_slot
        {
            return Cancellation_.slot();
        }

        /**
         * @brief 读取是否已请求取消。
         * @return 已请求取消为 true，否则为 false；不表示退休完成。
         */
        [[nodiscard]] auto IsCancelled() const noexcept
            -> bool
        {
            return Cancelled_.load(std::memory_order_acquire);
        }

        /**
         * @brief 读取是否已请求关闭。
         * @return 已记录关闭请求为 true，否则为 false；不表示退休完成。
         */
        [[nodiscard]] auto IsCloseRequested() const noexcept
            -> bool
        {
            return CloseRequested_.load(std::memory_order_acquire);
        }

        /**
         * @brief 保留报告状态 owner；不封止操作、不发起关闭。
         * @param OwnerPin 可选的外部 owner；非空时保留至退休。
         * @param Callback 可选的退休通知；非空时保存。
         */
        auto PinOwner(std::shared_ptr<void> OwnerPin, Completion Callback) noexcept
            -> void;

        /**
         * @brief 可跨线程调用，经原 executor 请求真实关闭。
         * @param OwnerPin 可选的外部 owner。
         * @param Callback 可选的退休通知。
         */
        auto RequestClose(std::shared_ptr<void> OwnerPin = {}, Completion Callback = {}) noexcept
            -> void;

        /**
         * @brief 可跨线程标记取消，并请求原 executor 上的关闭。
         * @param OwnerPin 可选的外部 owner。
         * @param Callback 可选的退休通知。
         */
        auto RequestCancel(std::shared_ptr<void> OwnerPin = {}, Completion Callback = {}) noexcept
            -> void;

        /**
         * @brief 记录首个失败，并保留退休对象。
         * @param Value 要记录的失败；成功值被忽略。
         */
        auto RecordFailure(const Failure Value) noexcept
            -> void;

        /**
         * @brief 将非零原生错误映射并记录为失败。
         * @param Native 要记录的原生错误；无错误时忽略。
         */
        auto RecordNative(const boost::system::error_code Native) noexcept
            -> void;

        /**
         * @brief 记录异常映射后的失败。
         * @param Exception 要映射的异常。
         * @return 本次异常映射的失败，可能不同于此前记录的首因。
         */
        [[nodiscard]] auto RecordException(const std::exception_ptr Exception) noexcept
            -> Failure;

        /**
         * @brief 读取已记录的失败及可用的原生错误。
         * @return 已记录的失败；无失败时返回成功状态。
         */
        [[nodiscard]] auto LoadFailure() const noexcept
            -> Failure;

        /** @brief 请求或重新调度关联退休。 */
        auto RequestRetirement()
            -> void override;

        /**
         * @brief 读取关联是否已发布退休。
         * @return 已发布为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_.load(std::memory_order_acquire);
        }

        /**
         * @brief 检查未退休时原执行域是否不可交付。
         * @return 未退休且上下文或交付 owner 不可派发时为 true，否则为 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override;

    private:
        /** @brief 投递退休动作并记录未执行的交付。 */
        struct Delivery final
        {
            /** @brief 持有待退休的关联管理对象。 */
            std::shared_ptr<UdpRetire> Owner;
            /** @brief 是否已经执行投递函数。 */
            bool Invoked{false};

            /**
             * @brief 保留待投递的关联管理对象。
             * @param Value 待退休对象的共享所有权。
             */
            explicit Delivery(std::shared_ptr<UdpRetire> Value);

            /**
             * @brief 转移退休投递。
             * @param Other 被移交的投递对象。
             */
            Delivery(Delivery&& Other) noexcept;

            /** @brief 未执行时复位调度标记并记录交付失败。 */
            ~Delivery();

            /** @brief 标记投递已执行并启动退休。 */
            auto operator()()
                -> void;
        };

        /** @brief 向原执行域投递一次尚未安排的退休工作。 */
        auto ScheduleRetirement() noexcept
            -> void;

        /** @brief 在关联执行域启动退休协程并登记完成回调。 */
        auto StartRetirement() noexcept
            -> void;

        /**
         * @brief 关闭关联资源并等待 TCP 活动及关联操作排空。
         * @return 成功表示已发布退休；关闭或排空失败时返回错误。
         */
        [[nodiscard]] auto RetireOnExecutor()
            -> Net::awaitable<Result>;

        /**
         * @brief 记录退休协程结果、清除调度标记并通知等待者。
         * @param Exception 协程抛出的异常；无异常时为空。
         * @param RetiredResult 协程返回结果；异常存在时不读取。
         */
        auto CompleteRetirement(std::exception_ptr Exception, Result RetiredResult) noexcept
            -> void;

        /**
         * @brief 取消并关闭一个 UDP 套接字。
         * @param Value 待取消和关闭的套接字。
         * @return 成功或取消、关闭中的首个失败。
         */
        [[nodiscard]] static auto CloseSocket(Socket& Value) noexcept
            -> Failure;

        /**
         * @brief 保留首个失败，并在需要时补充原生错误。
         * @param Primary 接收首因的结果。
         * @param Next 后续待合并的结果。
         */
        static auto PreserveFailure(Failure& Primary, const Failure& Next) noexcept
            -> void;

        /** @brief 尝试向变化通道发送一次通知。 */
        auto Notify() noexcept
            -> void;

        /**
         * @brief 读取已保存的退休通知函数。
         * @return 函数副本；未保存时为空函数。
         */
        [[nodiscard]] auto LoadCompletion() const noexcept
            -> Completion
        {
            const auto Value = Callback_.load(std::memory_order_acquire);
            if (Value)
            {
                return *Value;
            }
            return {};
        }

        /** @brief UDP 关联与退休操作所属的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 可选的执行上下文 owner，用于检查交付能力。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> Context_;
        /** @brief 失败或退休期间保留关联对象的关闭存储。 */
        std::shared_ptr<Prism::Executor::CloseStore> Storage_;
        /** @brief 向原执行域交付退休动作的 owner。 */
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer_;
        /** @brief 关联操作的准入与排空状态。 */
        Prism::Protocols::ProtocolAction Operations_;
        /** @brief 通知退休状态变化的有界通道。 */
        Net::experimental::concurrent_channel<void(boost::system::error_code)> Changes_;
        /** @brief 接收客户端包的入站套接字。 */
        Net::ip::udp::socket Ingress_;
        /** @brief 收发目标包的出站套接字。 */
        Net::ip::udp::socket Egress_;
        /** @brief 当前登记的出站地址族。 */
        std::optional<Net::ip::udp> EgressProtocol_;
        /** @brief 接管的 TCP 控制连接。 */
        std::shared_ptr<Conn<>> Tcp_;
        /** @brief 控制连接各载体层的活动 owner，排空后释放。 */
        std::vector<std::shared_ptr<Prism::Contract::TransportAction>> TcpActivities_;
        /** @brief 通知关联操作取消的信号。 */
        Net::cancellation_signal Cancellation_;
        /** @brief 记录的首个关联失败状态。 */
        Prism::Fault::FailState FailureState_;
        /** @brief 可供首因补充的首个原生错误。 */
        std::atomic<std::shared_ptr<const std::error_code>> NativeFailure_;
        /** @brief 退休前保活的外部 owner。 */
        std::atomic<std::shared_ptr<void>> OwnerPin_;
        /** @brief 退休后调用的通知函数。 */
        std::atomic<std::shared_ptr<Completion>> Callback_;
        /** @brief 是否已有 Run 领取唯一启动机会。 */
        std::atomic<bool> RunStarted_{false};
        /** @brief 是否已登记关闭请求。 */
        std::atomic<bool> CloseRequested_{false};
        /** @brief 是否已登记取消请求。 */
        std::atomic<bool> Cancelled_{false};
        /** @brief 退休投递或协程是否仍在途。 */
        std::atomic<bool> Scheduled_{false};
        /** @brief 是否已发布关联退休。 */
        std::atomic<bool> Retired_{false};
        /** @brief 退休失败是否已由消费模式的等待者观察。 */
        std::atomic<bool> FailureObserved_{false};
        /** @brief 正在等待状态变化的排空等待者数量。 */
        std::atomic<std::size_t> DrainWaiters_{0};

        /**
         * @brief 将异常转换为关联失败。
         * @param Exception 待转换的异常；空值也映射为 IoError。
         * @return 系统异常保留原生错误，其他情况返回 IoError。
         */
        [[nodiscard]] static auto FailureFromException(const std::exception_ptr Exception) noexcept
            -> Failure;

        /**
         * @brief 请求关闭并等待退休或可返回的失败。
         * @param ConsumeFailure 是否记录失败已被排空调用者观察。
         * @return 退休完成时返回结果；等待、交付或关闭失败时返回错误。
         */
        [[nodiscard]] auto AwaitRetirement(const bool ConsumeFailure)
            -> Net::awaitable<Result>;

        /**
         * @brief 读取退休后的结果并继续唤醒等待者。
         * @param ConsumeFailure 是否消费首次失败通知。
         * @return 首次适用的失败或成功。
         */
        [[nodiscard]] auto CompletedResult(const bool ConsumeFailure) noexcept
            -> Result;

        /** @brief 存在等待者时尝试发送状态变化通知。 */
        auto WakeWaiter() noexcept
            -> void;
    };
} // namespace Prism::Socks5
