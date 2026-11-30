/** @file TlsEngine.hpp @brief 双向 TLS engine 的私有 Asio 实现。 */
#pragma once

#include <Prism/Transport/Activity/Io.hpp>
#include <Prism/Transport/Activity/TrackedCompletion.hpp>
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Detail/TlsInput.hpp>
#include <Prism/Transport/Detail/TlsOperations.hpp>
#include <Prism/Transport/Io/Completion.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/associated_allocator.hpp>
#include <boost/asio/associated_executor.hpp>
#include <boost/asio/bind_allocator.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/cancellation_type.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/detail/handshake_op.hpp>
#include <boost/asio/ssl/detail/io.hpp>
#include <boost/asio/ssl/detail/shutdown_op.hpp>
#include <boost/asio/ssl/detail/stream_core.hpp>
#include <boost/asio/ssl/stream_base.hpp>
#include <boost/asio/strand.hpp>
#include <openssl/ssl.h>

#include <atomic>
#include <array>
#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <tuple>
#include <type_traits>
#include <utility>

namespace Prism::Transport
{
    class TlsStream;
}

namespace Prism::Transport::Detail
{
    /** @brief TLS 一次性结果交付请求，Carrier 保活到最终 handler 退栈。 */
    struct TlsResultRequest final
    {
        Net::any_io_executor QueueExecutor;
        std::shared_ptr<TlsStream> Carrier;
        IoCompletion Handler;
        Prism::IoResult Result;
    };
    /** @brief TLS 异步结果先排入 engine executor，再由原 handler 的 associated executor 完成。 */
    auto PostTlsResult(TlsResultRequest Request) -> void;

    /**
     * @brief 唯一的双向 TLS engine owner：引擎状态只在自己的 strand 上变更，完成一律异步交付。
     * @details 输入所有权：构造按值接管 Connector，并由 Asio ssl::stream 借用 ssl::context；公开 facade
     *          作为 Carrier 传入 IoActivity，真实读写及关闭预约退出前始终保活本 engine 和底层 Transmission。
     *          输出与错误：typed IoResult 原样交付；Asio ABI 转换由 facade 的 completion adapter 执行。
     *          预约失败异步交付原 Failure，Native category/value 不折叠；Asio ABI 转换只由 public facade 负责。
     *          取消：排队前由 QueuedCompletion 建立 total-cancellation 子 slot 并保存快照；Launch 在本域
     *          检查快照，已取消则交付 Canceled，不发起 SSL 操作；真实 I/O 取消由 Asio SSL 操作完成。
     *          半关闭：TlsWriteShutdownOperation 只发本端 close_notify；完整 async_shutdown 使用 Asio shutdown_op。
     *          最终关闭者：本 engine 不关闭 socket；裸描述符由 lowest_layer 的 Transmission 关闭。
     *          executor：复用 Connector 已有的 strand，普通多线程 io_context 才建立 engine strand；
     *          首次 SSL 调用与所有中间完成均在该串行域上执行，不改变已有 worker 的归属。
     *          下层 I/O 默认经 Connector；TlsInput 在 fallback 完成后延迟探测，只在完整可见链均为
     *          Preview、已提交 Replay 和 Reliable 时持有可撤销的递归 RelayStream lease，保留预读、
     *          终态和操作预约。SSL 引擎消费正字节后才报告原错误；不借裸 socket，也不绕过不透明载体。
     */
    class TlsEngine final
    {
    public:
        using executor_type = Net::any_io_executor;
        using lowest_layer_type = Prism::Transmission;

        TlsEngine(Connector Next, Net::ssl::context& Context);
        ~TlsEngine();
        [[nodiscard]] auto Activity() const noexcept -> std::shared_ptr<Prism::Contract::CarrierActivity>;
        [[nodiscard]] auto IsIdle() const noexcept -> bool;
        [[nodiscard]] auto RelayActivity() const noexcept -> std::shared_ptr<IoActivity>;
        [[nodiscard]] auto PlaneActivity() const noexcept -> std::shared_ptr<IoActivity>;
        [[nodiscard]] auto get_executor() const noexcept -> executor_type;
        [[nodiscard]] auto next_layer() noexcept -> Connector&;
        [[nodiscard]] auto next_layer() const noexcept -> const Connector&;
        [[nodiscard]] auto lowest_layer() noexcept -> Prism::Transmission&;
        [[nodiscard]] auto native_handle() noexcept -> SSL*;
        [[nodiscard]] auto TryClaimHandshake() noexcept -> bool;
        auto ReadSome(std::shared_ptr<TlsStream> Carrier, std::span<std::byte> Input, IoCompletion Handler)
            -> void;
        auto ReadSomeBound(std::shared_ptr<TlsStream> Carrier, std::span<std::byte> Input,
            IoCompletion Handler) -> void;
        auto WriteSome(std::shared_ptr<TlsStream> Carrier, std::span<const std::byte> Input,
            IoCompletion Handler) -> void;
        auto WriteSomeBound(std::shared_ptr<TlsStream> Carrier, std::span<const std::byte> Input,
            IoCompletion Handler) -> void;
        auto WriteShutdown(std::shared_ptr<TlsStream> Carrier, IoCompletion Handler) -> void;
        auto WriteShutdownBound(std::shared_ptr<TlsStream> Carrier, IoCompletion Handler) -> void;
        [[nodiscard]] auto ReadRelay(std::shared_ptr<TlsStream> Carrier, std::span<std::byte> Input)
            -> Net::awaitable<Prism::IoResult>;
        [[nodiscard]] auto WriteRelay(std::shared_ptr<TlsStream> Carrier, std::span<const std::byte> Input)
            -> Net::awaitable<Prism::IoResult>;
        [[nodiscard]] auto WriteShutdownRelay(std::shared_ptr<TlsStream> Carrier)
            -> Net::awaitable<Prism::Transmission::ControlResult>;
        [[nodiscard]] auto ReadActive(std::shared_ptr<TlsStream> Carrier, std::span<std::byte> Input)
            -> Net::awaitable<Prism::IoResult>;
        [[nodiscard]] auto WriteActive(std::shared_ptr<TlsStream> Carrier, std::span<const std::byte> Input)
            -> Net::awaitable<Prism::IoResult>;
        [[nodiscard]] auto WriteShutdownActive(std::shared_ptr<TlsStream> Carrier)
            -> Net::awaitable<Prism::Transmission::ControlResult>;
        auto Handshake(std::shared_ptr<TlsStream> Carrier, Net::ssl::stream_base::handshake_type Side,
            IoCompletion Handler) -> void;
        auto Shutdown(std::shared_ptr<TlsStream> Carrier, IoCompletion Handler) -> void;
        /**
         * @brief relay 独占接管点：移交稳态密文 I/O 的同步驱动权；只能在 engine strand 内调用一次。
         * @details 返回空表示任一前置条件不满足：已不在本线程串行域、握手未完成、已有数据面 owner。
         *          成功后 ReadRelay/WriteRelay/WriteShutdownRelay 封止为 Canceled，防止双驱动；
         *          PendingInput 指向 stream_core 内部缓冲，调用方必须在同一调用链内按值复制，
         *          不得跨任何挂起点持有该视图。engine 对象本身不移交，所有权仍属本类。
         */
        struct DataPlaneDriver final
        {
            SslDetail::engine& Engine;
            boost::asio::const_buffer PendingInput;
            TlsInput* Diagnostics;
            std::array<boost::asio::mutable_buffer, 2> Scratch;
        };
        [[nodiscard]] auto BeginOneWayDataPlane() noexcept -> bool;
        [[nodiscard]] auto BeginGenericDataPlane() noexcept -> bool;
        [[nodiscard]] auto TryAcquireDataPlaneDriver() noexcept -> std::optional<DataPlaneDriver>;
        /** @brief 移交已升级的递归双向密文租约；失败后保持单向封止。 */
        [[nodiscard]] auto TakeDataPlaneLease(Reliable* Leaf) noexcept -> std::unique_ptr<IByteStream>;
        auto SealNativeDataPlane() noexcept -> void;
        /** @brief 仅在数据面构造成功后提交预读密文所有权。 */
        auto CommitDataPlaneDriver() noexcept -> void;
    private:
        struct ReadStart;
        struct WriteStart;
        struct HandshakeStart;
        struct ShutdownStart;
        struct WriteShutdownStart;

        template <class Start, bool ExecutorBound>
        auto Initiate(std::shared_ptr<TlsStream> Carrier, Start Work, IoCompletion Handler) -> void
        {
            Initiation<Start, ExecutorBound>{this, std::move(Carrier), Executor_, std::move(Work)}(
                std::move(Handler));
        }

        template <class Handler, class... Args>
        class Delivery final : public AssociatedCompletion<Handler>
        {
        public:
            Delivery(std::shared_ptr<TlsStream> Carrier, Handler Callback, std::tuple<Args...> Result)
                : AssociatedCompletion<Handler>(std::move(Callback)), Carrier_(std::move(Carrier)),
                  Result_(std::move(Result))
            {
            }
            auto operator()() -> void
            {
                std::apply(std::move(this->Handler_), std::move(Result_));
            }

        private:
            std::shared_ptr<TlsStream> Carrier_;
            std::tuple<Args...> Result_;
        };
        template <class Handler>
        class StreamCompletion final : public AssociatedCompletion<Handler>
        {
        public:
            using executor_type = Net::any_io_executor;
            StreamCompletion(TlsEngine* Owner, std::shared_ptr<TlsStream> Carrier, Handler Callback)
                : AssociatedCompletion<Handler>(std::move(Callback)), Owner_(Owner),
                  Carrier_(std::move(Carrier))
            {
            }
            [[nodiscard]] auto get_executor() const noexcept -> executor_type
            {
                return Owner_->Executor_;
            }
            template <class... Args>
            auto operator()(Args... Values) -> void
            {
                Net::dispatch(Owner_->Executor_,
                    Delivery<Handler, Args...>(std::move(Carrier_), std::move(this->Handler_),
                        std::make_tuple(std::move(Values)...)));
            }

        private:
            TlsEngine* Owner_;
            std::shared_ptr<TlsStream> Carrier_;
        };
        template <class Start>
        struct Pending final
        {
            Start Work;
            Net::cancellation_state Cancellation;
        };

        /**
         * @brief 已预约 TLS 操作的排队所有权，Carrier 在 launch 退栈前保活对应 engine。
         */
        template <class Start>
        struct LaunchRequest final
        {
            TlsEngine* Owner;
            std::shared_ptr<TlsStream> Carrier;
            Pending<Start> Action;
        };

        template <class Start>
        struct Launch final : AssociatedCompletion<IoCompletion>
        {
            using executor_type = Net::any_io_executor;
            Launch(LaunchRequest<Start> Request, IoCompletion Callback)
                : AssociatedCompletion<IoCompletion>(std::move(Callback)), Request_(std::move(Request))
            {
            }
            [[nodiscard]] auto get_executor() const noexcept -> executor_type
            {
                return Request_.Owner->Executor_;
            }
            auto operator()() -> void
            {
                if (Request_.Owner->DataPlaneActive_ ||
                    Request_.Action.Cancellation.cancelled() != Net::cancellation_type::none)
                {
                    const auto QueueExecutor = Request_.Owner->Executor_;
                    PostTlsResult({QueueExecutor, std::move(Request_.Carrier), std::move(this->Handler_),
                        {0, {Fault::Code::Canceled}}});
                    return;
                }
                auto Completion = StreamCompletion<NativeCompletion>(Request_.Owner, Request_.Carrier,
                    NativeCompletion(std::move(this->Handler_)));
                std::move(Request_.Action.Work)(*Request_.Owner, std::move(Completion));
            }

        private:
            LaunchRequest<Start> Request_;
        };

        struct RelayOwnership
        {
            IoActivity::Operation Operation;
            std::shared_ptr<void> Child;
            std::shared_ptr<TlsStream> Carrier;
        };

        template <class Handler>
        class RelayCompletion final : private RelayOwnership, public AssociatedCompletion<Handler>
        {
        public:
            RelayCompletion(Handler Callback, RelayOwnership Ownership)
                : RelayOwnership(std::move(Ownership)), AssociatedCompletion<Handler>(std::move(Callback))
            {
            }
            template <class... Args>
            auto operator()(Args... Values) -> void
            {
                std::move(this->Handler_)(std::move(Values)...);
                this->Operation.Returned();
            }
        };

        template <class Start, bool Active>
        struct RelayRequest final
        {
            TlsEngine* Owner;
            Start Work;
            RelayOwnership Ownership;
        };

        template <class Start, class Handler, bool Active>
        class RelayLaunch final : public AssociatedCompletion<Handler>
        {
        public:
            RelayLaunch(RelayRequest<Start, Active> Request, Handler Callback)
                : AssociatedCompletion<Handler>(std::move(Callback)), Request_(std::move(Request))
            {
            }
            using executor_type = Net::any_io_executor;
            [[nodiscard]] auto get_executor() const noexcept -> executor_type
            {
                return Request_.Owner->Executor_;
            }
            auto operator()() -> void
            {
                auto Completion = RelayCompletion<Handler>(
                    std::move(this->Handler_), std::move(Request_.Ownership));
                if (Request_.Owner->DataPlaneActive_ != Active || (Active && !Request_.Owner->GenericDataPlane_))
                {
                    if constexpr (std::is_same_v<Start, WriteShutdownStart>)
                        Completion(Net::error::operation_aborted);
                    else
                        Completion(Net::error::operation_aborted, std::size_t{0});
                    return;
                }
                std::move(Request_.Work)(*Request_.Owner, std::move(Completion));
            }

        private:
            RelayRequest<Start, Active> Request_;
        };

        template <class Start, bool Active = false>
        struct RelayInitiation
        {
            TlsEngine* Owner;
            Start Work;
            std::shared_ptr<TlsStream> Carrier;

            template <class Handler>
            auto operator()(Handler&& Callback) -> void
            {
                auto Child = Owner->Input_.AcquireOperationLease();
                if (Owner->Input_.HasDirectWriteLease() && !Child)
                {
                    auto Rejected = std::forward<Handler>(Callback);
                    Net::post(Owner->Executor_, [Rejected = std::move(Rejected)]() mutable {
                        if constexpr (std::is_same_v<Start, WriteShutdownStart>)
                            Rejected(Net::error::operation_aborted);
                        else
                            Rejected(Net::error::operation_aborted, std::size_t{0});
                    });
                    return;
                }
                auto Activity = Active ? Owner->PlaneActivity_ : Owner->RelayActivity_;
                auto Reservation = Activity->TryAcquire(Carrier);
                if (!Reservation)
                {
                    auto Rejected = std::forward<Handler>(Callback);
                    const auto Error = ToAsioFailure(Reservation.error());
                    Net::post(Owner->Executor_, [Rejected = std::move(Rejected), Error,
                        Carrier = std::move(Carrier)]() mutable {
                        if constexpr (std::is_same_v<Start, WriteShutdownStart>)
                            Rejected(Error);
                        else
                            Rejected(Error, std::size_t{0});
                    });
                    return;
                }
                if constexpr (Active) Reservation->DeferRetirement();
                Net::dispatch(Owner->Executor_,
                    RelayLaunch<Start, std::decay_t<Handler>, Active>(
                        RelayRequest<Start, Active>{Owner, std::move(Work),
                            RelayOwnership{std::move(*Reservation), std::move(Child), std::move(Carrier)}},
                        std::forward<Handler>(Callback)));
            }
        };

        template <class Start, bool ExecutorBound>
        struct Initiation
        {
            TlsEngine* Owner;
            std::shared_ptr<TlsStream> Carrier;
            Net::any_io_executor Fallback;
            Start Work;
            using executor_type = Net::any_io_executor;
            [[nodiscard]] auto get_executor() const noexcept -> executor_type
            {
                return Fallback;
            }
            auto operator()(IoCompletion Callback) -> void
            {
                IoCompletion Completion;
                if constexpr (ExecutorBound)
                    Completion = std::move(Callback);
                else
                {
                    const auto UserExecutor = Net::get_associated_executor(Callback, Fallback);
                    auto Bound = Net::bind_executor(UserExecutor, std::move(Callback));
                    Completion = IoCompletion(std::move(Bound));
                }
                if (!Carrier)
                {
                    PostTlsResult({Fallback, {}, std::move(Completion), {0, {Fault::Code::InvalidArgument}}});
                    return;
                }
                std::shared_ptr<void> Child;
                Child = Owner->Input_.AcquireOperationLease();
                if (Owner->Input_.HasDirectWriteLease() && !Child)
                {
                    PostTlsResult({Fallback, std::move(Carrier), std::move(Completion),
                        {0, {Fault::Code::ResourceUnavailable}}});
                    return;
                }
                auto Reservation = Reserve();
                if (!Reservation)
                {
                    PostTlsResult(
                        {Fallback, std::move(Carrier), std::move(Completion), {0, Reservation.error()}});
                    return;
                }
                if (Child)
                    Reservation->AttachChildPin(std::move(Child));
                QueuedCompletion Queued(
                    IoCompletion(TrackedCompletion(std::move(*Reservation), std::move(Completion))));
                auto Cancellation = Queued.Cancellation();
                IoCompletion Tracked(std::move(Queued));
                const auto Allocator = Net::get_associated_allocator(Tracked);
                Net::dispatch(Owner->Executor_,
                    Net::bind_allocator(Allocator,
                        Launch<Start>(LaunchRequest<Start>{Owner, std::move(Carrier),
                                          Pending<Start>{std::move(Work), std::move(Cancellation)}},
                            std::move(Tracked))));
            }

            /** @brief TLS关闭控制操作也独立于engine的数据槽，不在第二层重遇64数据额度。 */
            [[nodiscard]] auto Reserve() -> std::expected<IoActivity::Operation, Fault::Failure>
            {
                if constexpr (std::is_same_v<Start, WriteShutdownStart> ||
                    std::is_same_v<Start, ShutdownStart>)
                    return Owner->Activity_->TryAcquireControl(Carrier);
                return Owner->Activity_->TryAcquire(Carrier);
            }
        };

        struct ReadStart final
        {
            Net::mutable_buffer Buffer;
            template <class Completion>
            auto operator()(TlsEngine& Owner, Completion&& Handler) -> void
            {
                auto Serialized = Net::bind_executor(Owner.Executor_, std::forward<Completion>(Handler));
                SslDetail::async_io(Owner.Input_, Owner.Core_,
                    TlsDataOperation<Net::mutable_buffer, true>(Buffer), Serialized);
            }
        };

        struct WriteStart final
        {
            Net::const_buffer Buffer;
            template <class Completion>
            auto operator()(TlsEngine& Owner, Completion&& Handler) -> void
            {
                auto Serialized = Net::bind_executor(Owner.Executor_, std::forward<Completion>(Handler));
                SslDetail::async_io(Owner.Input_, Owner.Core_,
                    TlsDataOperation<Net::const_buffer, false>(Buffer), Serialized);
            }
        };

        struct HandshakeStart final
        {
            Net::ssl::stream_base::handshake_type Side;
            template <class Completion>
            auto operator()(TlsEngine& Owner, Completion&& Handler) -> void
            {
                auto Serialized = Net::bind_executor(Owner.Executor_, std::forward<Completion>(Handler));
                SslDetail::async_io(Owner.Input_, Owner.Core_, SslDetail::handshake_op(Side), Serialized);
            }
        };

        struct ShutdownStart final
        {
            template <class Completion>
            auto operator()(TlsEngine& Owner, Completion&& Handler) -> void
            {
                auto Serialized = Net::bind_executor(Owner.Executor_, std::forward<Completion>(Handler));
                SslDetail::async_io(Owner.Input_, Owner.Core_, SslDetail::shutdown_op(), Serialized);
            }
        };

        struct WriteShutdownStart final
        {
            template <class Completion>
            auto operator()(TlsEngine& Owner, Completion&& Handler) -> void
            {
                auto Serialized = Net::bind_executor(Owner.Executor_, std::forward<Completion>(Handler));
                SslDetail::async_io(Owner.Input_, Owner.Core_, TlsWriteShutdownOperation{}, Serialized);
            }
        };

        Connector Next_;
        executor_type Executor_;
        TlsInput Input_;
        SslDetail::stream_core Core_;
        std::shared_ptr<IoActivity> Activity_;
        std::shared_ptr<IoActivity> RelayActivity_;
        std::shared_ptr<IoActivity> PlaneActivity_;
        bool DataPlaneActive_{false};
        bool DataPlaneOneWay_{false};
        bool GenericDataPlane_{false};
        bool HandshakeClaimed_{false};
    };
} // namespace Prism::Transport::Detail
