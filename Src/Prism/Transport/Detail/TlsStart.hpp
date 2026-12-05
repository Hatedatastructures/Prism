/** @file TlsStart.hpp @brief TLS 操作的私有发起和完成交付定义。 */
#pragma once

#include <Prism/Transport/Detail/TlsInvoke.hpp>

#include <Prism/Transport/Activity/TrackedIo.hpp>
#include <Prism/Transport/Detail/TlsOps.hpp>
#include <Prism/Transport/Io/IoCallback.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/associated_allocator.hpp>
#include <boost/asio/associated_executor.hpp>
#include <boost/asio/bind_allocator.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/ssl/detail/handshake_op.hpp>
#include <boost/asio/ssl/detail/io.hpp>
#include <boost/asio/ssl/detail/shutdown_op.hpp>
#include <boost/asio/ssl/stream_base.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <type_traits>
#include <utility>

namespace Prism::Transport::Detail
{
    /** @brief 绑定完成处理器并发起 TLS 中继操作。
     * @tparam Start 中继操作发起器的类型。 */
    template <class Start>
    struct TlsEngine::RelayInitiation
    {
        /** @brief 借用的 TLS 引擎；由关联流保活。 */
        TlsEngine* Owner;
        /** @brief 待发起的 TLS 操作。 */
        Start Work;
        /** @brief 操作或交付期间保活的 TLS 流。 */
        std::shared_ptr<TlsStream> Carrier;

        /**
         * @brief 预约资源并发起中继操作。
         * @tparam Handler 完成处理器的类型。
         * @param Callback 接收操作结果的处理器。
         */
        template <class Handler>
        auto operator()(Handler&& Callback)
            -> void
        {
            auto Child = Owner->Input_.AcquireOperationLease();
            if (Owner->Input_.HasDirectWriteLease() && !Child)
            {
                auto Rejected = std::forward<Handler>(Callback);
                Net::post(Owner->Executor_,
                          [Rejected = std::move(Rejected)]() mutable
                          {
                              if constexpr (std::is_same_v<Start, WriteShutdownStart>)
                                  Rejected(Net::error::operation_aborted);
                              else
                                  Rejected(Net::error::operation_aborted, std::size_t{0});
                          });
                return;
            }
            auto Reservation = Owner->RelayActivity_->TryAcquire(Carrier);
            if (!Reservation)
            {
                auto Rejected = std::forward<Handler>(Callback);
                const auto Error = ToAsioFailure(Reservation.error());
                Net::post(Owner->Executor_,
                          [Rejected = std::move(Rejected), Error, Carrier = std::move(Carrier)]() mutable
                          {
                              if constexpr (std::is_same_v<Start, WriteShutdownStart>)
                                  Rejected(Error);
                              else
                                  Rejected(Error, std::size_t{0});
                          });
                return;
            }
            Net::dispatch(Owner->Executor_,
                          RelayLaunch<Start, std::decay_t<Handler>>(
                              RelayRequest<Start>{Owner, std::move(Work),
                                                  RelayOwnership{std::move(*Reservation),
                                                                 std::move(Child), std::move(Carrier)}},
                              std::forward<Handler>(Callback)));
        }
    };

    /** @brief 绑定 TLS 操作与完成处理器并申请预约。
     * @tparam Start 操作发起器的类型。
     * @tparam ExecutorBound 是否绑定指定执行器。 */
    template <class Start, bool ExecutorBound>
    struct TlsEngine::Initiation
    {
        /** @brief 借用的 TLS 引擎；由关联流保活。 */
        TlsEngine* Owner;
        /** @brief 操作或交付期间保活的 TLS 流。 */
        std::shared_ptr<TlsStream> Carrier;
        /** @brief 未绑定处理器时使用的回退执行器。 */
        Net::any_io_executor Fallback;
        /** @brief 待发起的 TLS 操作。 */
        Start Work;
        /** @brief 处理器使用的执行器类型。 */
        using executor_type = Net::any_io_executor;

        /**
         * @brief 获取未绑定处理器时使用的执行器。
         * @return 回退执行器句柄。
         */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type
        {
            return Fallback;
        }

        /**
         * @brief 预约资源并投递 TLS 操作。
         * @param Callback 接收字节数和失败原因的处理器。
         */
        auto operator()(IoCallback Callback)
            -> void
        {
            IoCallback Completion;
            if constexpr (ExecutorBound)
                Completion = std::move(Callback);
            else
            {
                const auto UserExecutor = Net::get_associated_executor(Callback, Fallback);
                auto Bound = Net::bind_executor(UserExecutor, std::move(Callback));
                Completion = IoCallback(std::move(Bound));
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
                PostTlsResult({Fallback,
                               std::move(Carrier),
                               std::move(Completion),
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
                IoCallback(TrackedIo(std::move(*Reservation), std::move(Completion))));
            auto Cancellation = Queued.Cancellation();
            IoCallback Tracked(std::move(Queued));
            const auto Allocator = Net::get_associated_allocator(Tracked);
            Net::dispatch(Owner->Executor_,
                          Net::bind_allocator(
                              Allocator,
                              Launch<Start>(LaunchRequest<Start>{Owner, std::move(Carrier),
                                                                 Pending<Start>{std::move(Work),
                                                                                std::move(Cancellation)}},
                                            std::move(Tracked))));
        }

        /**
         * @brief TLS关闭控制操作也独立于engine的数据槽，不在第二层重遇64数据额度。
         * @return 预约成功时返回活动，失败时返回原因。
         */
        [[nodiscard]] auto Reserve()
            -> std::expected<IoActivity::Operation, Fault::Failure>
        {
            if constexpr (std::is_same_v<Start, WriteShutdownStart> ||
                          std::is_same_v<Start, ShutdownStart>)
                return Owner->Activity_->TryAcquireControl(Carrier);
            return Owner->Activity_->TryAcquire(Carrier);
        }
    };

    /** @brief 保存读取缓冲并发起 TLS 读取。 */
    struct TlsEngine::ReadStart final
    {
        /** @brief 借用的 TLS 明文输出缓冲。 */
        Net::mutable_buffer Buffer;

        /**
         * @brief 在引擎串行域发起对应的 TLS 操作。
         * @tparam Completion 完成处理器的类型。
         * @param Owner 借用的 TLS 引擎。
         * @param Handler 接收操作结果的处理器。
         */
        template <class Completion>
        auto operator()(TlsEngine& Owner, Completion&& Handler)
            -> void
        {
            auto Serialized = Net::bind_executor(Owner.Executor_, std::forward<Completion>(Handler));
            SslDetail::async_io(Owner.Input_, Owner.Core_,
                                TlsDataOperation<Net::mutable_buffer, true>(Buffer), Serialized);
        }
    };

    /** @brief 保存写入缓冲并发起 TLS 写入。 */
    struct TlsEngine::WriteStart final
    {
        /** @brief 借用的 TLS 明文输入缓冲。 */
        Net::const_buffer Buffer;

        /**
         * @brief 在引擎串行域发起对应的 TLS 操作。
         * @tparam Completion 完成处理器的类型。
         * @param Owner 借用的 TLS 引擎。
         * @param Handler 接收操作结果的处理器。
         */
        template <class Completion>
        auto operator()(TlsEngine& Owner, Completion&& Handler)
            -> void
        {
            auto Serialized = Net::bind_executor(Owner.Executor_, std::forward<Completion>(Handler));
            SslDetail::async_io(Owner.Input_, Owner.Core_,
                                TlsDataOperation<Net::const_buffer, false>(Buffer), Serialized);
        }
    };

    /** @brief 保存握手角色并发起 TLS 握手。 */
    struct TlsEngine::HandshakeStart final
    {
        /** @brief 客户端或服务端握手角色。 */
        Net::ssl::stream_base::handshake_type Side;

        /**
         * @brief 在引擎串行域发起对应的 TLS 操作。
         * @tparam Completion 完成处理器的类型。
         * @param Owner 借用的 TLS 引擎。
         * @param Handler 接收操作结果的处理器。
         */
        template <class Completion>
        auto operator()(TlsEngine& Owner, Completion&& Handler)
            -> void
        {
            auto Serialized = Net::bind_executor(Owner.Executor_, std::forward<Completion>(Handler));
            SslDetail::async_io(Owner.Input_, Owner.Core_, SslDetail::handshake_op(Side), Serialized);
        }
    };

    /** @brief 发起 TLS 完整关闭操作。 */
    struct TlsEngine::ShutdownStart final
    {
        /**
         * @brief 在引擎串行域发起对应的 TLS 操作。
         * @tparam Completion 完成处理器的类型。
         * @param Owner 借用的 TLS 引擎。
         * @param Handler 接收操作结果的处理器。
         */
        template <class Completion>
        auto operator()(TlsEngine& Owner, Completion&& Handler)
            -> void
        {
            auto Serialized = Net::bind_executor(Owner.Executor_, std::forward<Completion>(Handler));
            SslDetail::async_io(Owner.Input_, Owner.Core_, SslDetail::shutdown_op(), Serialized);
        }
    };

    /** @brief 发起 TLS 写半关闭操作。 */
    struct TlsEngine::WriteShutdownStart final
    {
        /**
         * @brief 在引擎串行域发起对应的 TLS 操作。
         * @tparam Completion 完成处理器的类型。
         * @param Owner 借用的 TLS 引擎。
         * @param Handler 接收操作结果的处理器。
         */
        template <class Completion>
        auto operator()(TlsEngine& Owner, Completion&& Handler)
            -> void
        {
            auto Serialized = Net::bind_executor(Owner.Executor_, std::forward<Completion>(Handler));
            SslDetail::async_io(Owner.Input_, Owner.Core_, TlsWriteShutdownOperation{}, Serialized);
        }
    };

    template <class Start, bool ExecutorBound>
    auto TlsEngine::Initiate(std::shared_ptr<TlsStream> Carrier, Start Work, IoCallback Handler)
        -> void
    {
        Initiation<Start, ExecutorBound>{this, std::move(Carrier), Executor_,
                                         std::move(Work)}(std::move(Handler));
    }

} // namespace Prism::Transport::Detail
