#pragma once

/**
 * @file HolFactory.hpp
 * @brief 创建并观察 HOL 回归使用的两个 QUIC 服务端。
 */

#include <boost/asio/post.hpp>
#include <boost/asio/ssl/context.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <expected>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "../Gateway/AReadGate.hpp"
#include "HolCommon.hpp"

namespace
{
    /** @brief 保存投递关闭通知所需的对端标识、执行器和回调。 */
    struct ClosedNotification final
    {
        /** @brief 发出关闭通知的对端。 */
        PeerKind Kind;

        /** @brief 用于把关闭完成回执投递到控制执行域的执行器。 */
        Net::any_io_executor ControlExecutor;

        /** @brief 用于发布对端关闭完成事件的共享通道。 */
        std::shared_ptr<SignalBus> Events;

        /** @brief 控制执行域应完成的原始关闭回调。 */
        std::function<void()> OnClosed;
    };

    /** @brief 为两个对端创建 QUIC 连接并跟踪数据报与关闭通知。 */
    class HolFactory final : public Contract::QuicConnectionFactory,
                             public std::enable_shared_from_this<HolFactory>
    {
    public:
        /** @brief 保存队头阻塞场景的对端、执行器、门控与共享网络资源。 */
        struct Options final
        {
            /** @brief 按 A 和 B 位置保存客户端 UDP 端点。 */
            std::array<Udp::endpoint, 2> Peers;

            /** @brief 按对端位置保存 QUIC 所有者执行器。 */
            std::array<Net::any_io_executor, 2> OwnerExecutors;

            /** @brief 按对端位置保存 QUIC 协议执行器。 */
            std::array<Net::any_io_executor, 2> ProtocolExecutors;

            /** @brief 按对端位置保存生命周期探针。 */
            std::array<std::shared_ptr<PacketProbe>, 2> Probes;

            /** @brief 仅用于阻塞连接 A 接收回调的门控。 */
            std::shared_ptr<AReadGate> Gate;

            /** @brief 供探针和工厂发布测试事件的共享通道。 */
            std::shared_ptr<SignalBus> Events;

            /** @brief 用于以后投递关闭完成回执的执行器。 */
            Net::any_io_executor ControlExecutor;

            /** @brief 两个服务端共享的 UDP 监听套接字。 */
            std::shared_ptr<Udp::socket> Socket;

            /** @brief 两个服务端共享的数据报发送端。 */
            std::shared_ptr<Contract::QuicDatagramSender> Sender;

            /** @brief 服务端握手使用的共享 TLS 上下文。 */
            std::shared_ptr<Ssl::context> Tls;
        };

        /**
         * @brief 保存创建两个测试服务端所需的共享资源。
         * @param Value 按值接收并持有的场景选项。
         */
        explicit HolFactory(Options Value) : Value_(std::move(Value))
        {
        }

        /**
         * @brief 按请求来源创建并启动对应的 QUIC 服务端。
         * @param Request 按值接收的接纳请求及其关闭回调。
         * @return 成功时返回服务端所有者租约；未知来源返回配置失败，
         *         所有者执行器未及时运行时返回调度不可用。
         * @details 受理后保存连接标识并等待执行域启动。
         */
        [[nodiscard]] auto Create(Contract::QuicAcceptRequest Request)
            -> std::expected<Contract::QuicConnectionLease, Contract::ProviderFailure> override
        {
            const auto Kind = ClassifyPeer(Request.Peer);
            if (Kind == PeerKind::Unknown)
            {
                return std::unexpected(
                    Contract::ProviderFailure{Contract::ProviderError::InvalidConfiguration, {},
                        "NativeReceiveHolTest unknown client peer"});
            }
            const auto Position = Index(Kind);
            StoreConnectionId(Position, Request.ConnectionId);

            auto OnClosed = std::move(Request.OnClosed);
            Quic::ServerOptions Options;
            Options.Executor = Value_.OwnerExecutors[Position];
            Options.ProtocolExecutor = Value_.ProtocolExecutors[Position];
            Options.Socket = Value_.Socket;
            Options.LocalEndpoint = Value_.Socket->local_endpoint();
            Options.Sender = Value_.Sender;
            Options.TlsContext = Value_.Tls;
            Options.ExternalReceive = true;
            Options.ExpectedAlpn = "h3";
            Options.HandshakeTimeout = std::chrono::seconds(3);
            Options.IdleTimeout = std::chrono::seconds(10);
            Options.OnLifecycle = [Probe = Value_.Probes[Position], Gate = Value_.Gate, Kind](
                                      const Quic::ServerLifecycleEvent Event)
            {
                Probe->Handle(Event);
                if (Kind == PeerKind::A && Event.Stage == Quic::ServerLifecycleStage::PacketReceived)
                {
                    Gate->Observe();
                }
            };
            const auto WeakFactory = weak_from_this();
            Options.OnDatagram = [Notice = DatagramNotification{WeakFactory, Kind, Value_.Events}](
                                     const Quic::SharedDatagramProvider Provider)
            { return AcceptDatagram(Notice, Provider); };
            Options.OnClosed = [WeakFactory, Events = Value_.Events, Kind,
                                   ControlExecutor = Value_.ControlExecutor,
                                   OnClosed = std::move(OnClosed)]() mutable
            {
                if (const auto Factory = WeakFactory.lock())
                {
                    Factory->CloseCallbacks_[Index(Kind)].store(true, std::memory_order_release);
                    Factory->PostClosed(ClosedNotification{Kind, std::move(ControlExecutor),
                        std::move(Events), std::move(OnClosed)});
                }
            };

            const auto Server = std::make_shared<Quic::Server>(Options);
            Server->Start();
            auto OwnerReady = std::make_shared<std::promise<void>>();
            auto OwnerReadyFuture = OwnerReady->get_future();
            Net::post(Value_.OwnerExecutors[Position],
                [OwnerReady = std::move(OwnerReady)] { OwnerReady->set_value(); });
            if (OwnerReadyFuture.wait_for(std::chrono::seconds(2)) != std::future_status::ready)
            {
                return std::unexpected(Contract::ProviderFailure{Contract::ProviderError::DispatchUnavailable,
                    {}, "NativeReceiveHolTest owner executor did not start"});
            }
            StoreServer(Kind, Server);
            return Contract::QuicConnectionLease(std::make_shared<Prism::Testing::Quic::NativeOwner>(Server,
                std::move(Request.GenerationUse)));
        }

        /**
         * @brief 查询测试工厂是否已经退休。
         * @return 该测试工厂固定返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return false;
        }

        /**
         * @brief 读取指定对端的已创建服务端。
         * @param Kind 要查询的对端。
         * @return 已保存的共享服务端；尚未创建时为空。
         */
        [[nodiscard]] auto Server(const PeerKind Kind) const
            -> std::shared_ptr<Quic::Server>
        {
            const auto Position = Index(Kind);
            std::lock_guard Lock{Mutex_};
            return Servers_[Position];
        }

        /**
         * @brief 查询指定对端是否已保存数据报提供者。
         * @param Kind 要查询的对端。
         * @return 提供者存在时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasDatagram(const PeerKind Kind) const
            -> bool
        {
            const auto Position = Index(Kind);
            std::lock_guard Lock{Mutex_};
            return static_cast<bool>(Datagrams_[Position]);
        }

        /**
         * @brief 查询指定对端的关闭回执是否已经完成。
         * @param Kind 要查询的对端。
         * @return 关闭完成回调已发布状态时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Closed(const PeerKind Kind) const noexcept
            -> bool
        {
            const auto Position = Index(Kind);
            return Closed_[Position].load(std::memory_order_acquire);
        }

        /**
         * @brief 查询指定对端的服务端关闭回调是否已进入。
         * @param Kind 要查询的对端。
         * @return 原始 OnClosed 回调进入时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CloseCallbackInvoked(const PeerKind Kind) const noexcept
            -> bool
        {
            return CloseCallbacks_[Index(Kind)].load(std::memory_order_acquire);
        }

        /**
         * @brief 查询指定探针是否观察过服务端关闭阶段。
         * @param Kind 要查询的对端。
         * @return 关闭生命周期计数非零时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CloseLifecycleObserved(const PeerKind Kind) const noexcept
            -> bool
        {
            return Value_.Probes[Index(Kind)]->CloseLifecycle.load(std::memory_order_acquire) != 0U;
        }

        /**
         * @brief 查询关闭完成投递流程是否已进入。
         * @param Kind 要查询的对端。
         * @return PostClosed() 已进入时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ClosePostEntered(const PeerKind Kind) const noexcept
            -> bool
        {
            return ClosePostEntered_[Index(Kind)].load(std::memory_order_acquire);
        }

        /**
         * @brief 查询关闭完成回执是否已成功提交调度。
         * @param Kind 要查询的对端。
         * @return 控制执行域投递调用成功时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ClosePostScheduled(const PeerKind Kind) const noexcept
            -> bool
        {
            return ClosePostScheduled_[Index(Kind)].load(std::memory_order_acquire);
        }

        /**
         * @brief 查询关闭完成回执投递是否失败。
         * @param Kind 要查询的对端。
         * @return 已记录自引用或投递异常时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ClosePostFailed(const PeerKind Kind) const noexcept
            -> bool
        {
            return ClosePostFailed_[Index(Kind)].load(std::memory_order_acquire);
        }

        /**
         * @brief 查询关闭通知携带的控制执行器是否有效。
         * @param Kind 要查询的对端。
         * @return 进入投递流程时执行器有效则返回 true，否则返回 false。
         */
        [[nodiscard]] auto ClosePostExecutorValid(const PeerKind Kind) const noexcept
            -> bool
        {
            return ClosePostExecutorValid_[Index(Kind)].load(std::memory_order_acquire);
        }

        /**
         * @brief 查询关闭投递流程是否取得了工厂共享所有权。
         * @param Kind 要查询的对端。
         * @return 成功取得 self 引用时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ClosePostSelfAcquired(const PeerKind Kind) const noexcept
            -> bool
        {
            return ClosePostSelfAcquired_[Index(Kind)].load(std::memory_order_acquire);
        }

        /**
         * @brief 读取关闭通知投递失败的诊断文本。
         * @param Kind 要查询的对端。
         * @return 已记录的错误文本副本；未失败时为空字符串。
         */
        [[nodiscard]] auto ClosePostFailureText(const PeerKind Kind) const
            -> std::string
        {
            std::lock_guard Lock{Mutex_};
            return ClosePostFailureText_[Index(Kind)];
        }

        /**
         * @brief 查询控制执行域是否已进入关闭完成处理。
         * @param Kind 要查询的对端。
         * @return CompleteClosed() 已进入时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CloseCompleteEntered(const PeerKind Kind) const noexcept
            -> bool
        {
            return CloseCompleteEntered_[Index(Kind)].load(std::memory_order_acquire);
        }

        /**
         * @brief 查询原始关闭回调是否已经返回。
         * @param Kind 要查询的对端。
         * @return 原始 OnClosed 调用结束后返回 true，否则返回 false。
         */
        [[nodiscard]] auto CloseCallbackCompleted(const PeerKind Kind) const noexcept
            -> bool
        {
            return CloseCallbackCompleted_[Index(Kind)].load(std::memory_order_acquire);
        }

        /**
         * @brief 取得并移出指定对端的数据报提供者。
         * @param Kind 要取出的对端。
         * @return 原共享提供者；槽位为空时返回空值。
         */
        [[nodiscard]] auto TakeDatagram(const PeerKind Kind)
            -> Quic::SharedDatagramProvider
        {
            const auto Position = Index(Kind);
            std::lock_guard Lock{Mutex_};
            auto Result = std::move(Datagrams_[Position]);
            Datagrams_[Position].reset();
            return Result;
        }

        /**
         * @brief 读取指定对端已登记的连接标识。
         * @param Kind 要查询的对端。
         * @return 连接标识字节副本；尚未登记时为空。
         */
        [[nodiscard]] auto ConnectionId(const PeerKind Kind) const
            -> std::vector<std::byte>
        {
            const auto Position = Index(Kind);
            std::lock_guard Lock{Mutex_};
            return ConnectionIds_[Position];
        }

        /**
         * @brief 读取指定对端配置的 UDP 端点。
         * @param Kind 要查询的对端。
         * @return 场景选项中保存的端点副本。
         */
        [[nodiscard]] auto Peer(const PeerKind Kind) const
            -> Udp::endpoint
        {
            return Value_.Peers[Index(Kind)];
        }

    private:
        /** @brief 保存数据报通知的工厂弱引用、对端标识和事件通道。 */
        struct DatagramNotification final
        {
            /** @brief 用于确认工厂仍存活并接收提供者。 */
            std::weak_ptr<HolFactory> Factory;

            /** @brief 数据报所属的对端。 */
            PeerKind Kind;

            /** @brief 报告 B 对端数据报就绪的共享通道。 */
            std::shared_ptr<SignalBus> Events;
        };

        /**
         * @brief 保存提供者并在需要时发布 B 对端就绪事件。
         * @param Notice 保存工厂弱引用、对端和事件通道的通知。
         * @param Provider 按值接收并保存的数据报提供者。
         * @return 工厂仍存活时返回成功，否则返回资源不可用。
         */
        [[nodiscard]] static auto AcceptDatagram(DatagramNotification Notice,
            const Quic::SharedDatagramProvider Provider)
            -> std::expected<void, Prism::Fault::Failure>
        {
            const auto Factory = Notice.Factory.lock();
            if (!Factory)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
            }
            Factory->StoreDatagram(Notice.Kind, Provider);
            if (Notice.Kind == PeerKind::B)
            {
                Signal(Notice.Events, HolEvent::BServerDatagramReady);
            }
            return {};
        }

        /**
         * @brief 按客户端端点识别测试对端。
         * @param Peer 本次接纳请求的客户端端点。
         * @return 配置中的首个端点返回 A，第二个返回 B，其余返回 Unknown。
         */
        [[nodiscard]] auto ClassifyPeer(const Udp::endpoint& Peer) const
            -> PeerKind
        {
            for (std::size_t Position = 0; Position < Value_.Peers.size(); ++Position)
            {
                if (Value_.Peers[Position] == Peer)
                {
                    if (Position == 0U)
                    {
                        return PeerKind::A;
                    }
                    return PeerKind::B;
                }
            }
            return PeerKind::Unknown;
        }

        /**
         * @brief 保存指定对端的共享服务端。
         * @param Kind 服务端所属对端。
         * @param ServerValue 要移交保存的共享服务端。
         */
        auto StoreServer(const PeerKind Kind, std::shared_ptr<Quic::Server> ServerValue)
            -> void
        {
            const auto Position = Index(Kind);
            std::lock_guard Lock{Mutex_};
            Servers_[Position] = std::move(ServerValue);
        }

        /**
         * @brief 保存指定对端的数据报提供者。
         * @param Kind 提供者所属对端。
         * @param Provider 要保存的共享提供者。
         */
        auto StoreDatagram(const PeerKind Kind, Quic::SharedDatagramProvider Provider)
            -> void
        {
            const auto Position = Index(Kind);
            std::lock_guard Lock{Mutex_};
            Datagrams_[Position] = std::move(Provider);
        }

        /**
         * @brief 按数组位置复制连接标识。
         * @param Position 非负的 A 或 B 数组位置。
         * @param ConnectionId 调用期间借用的连接标识字节。
         */
        auto StoreConnectionId(const std::size_t Position, const std::vector<std::byte>& ConnectionId)
            -> void
        {
            std::lock_guard Lock{Mutex_};
            ConnectionIds_[Position] = ConnectionId;
        }

        /**
         * @brief 取得工厂所有权并把关闭完成回执投递到控制执行域。
         * @param Notice 要转交的关闭通知及原始回调。
         * @details 自引用或投递异常会记录诊断并结束。
         */
        auto PostClosed(ClosedNotification Notice)
            -> void
        {
            const auto Position = Index(Notice.Kind);
            ClosePostEntered_[Position].store(true, std::memory_order_release);
            ClosePostExecutorValid_[Position].store(static_cast<bool>(Notice.ControlExecutor),
                std::memory_order_release);
            std::shared_ptr<HolFactory> Self;
            try
            {
                Self = shared_from_this();
                ClosePostSelfAcquired_[Position].store(true, std::memory_order_release);
            }
            catch (const std::exception& Error)
            {
                StoreClosePostFailure(Position, Error);
                return;
            }
            catch (...)
            {
                StoreClosePostFailure(Position, "unknown self exception");
                return;
            }
            try
            {
                auto Executor = Notice.ControlExecutor;
                Net::post(Executor, [Self = std::move(Self), Notice = std::move(Notice)]() mutable
                    { Self->CompleteClosed(Notice.Kind, Notice.Events, std::move(Notice.OnClosed)); });
                ClosePostScheduled_[Position].store(true, std::memory_order_release);
            }
            catch (const boost::system::system_error& Error)
            {
                StoreClosePostFailure(Position, Error);
            }
            catch (const std::system_error& Error)
            {
                StoreClosePostFailure(Position, Error);
            }
            catch (const std::exception& Error)
            {
                StoreClosePostFailure(Position, Error);
            }
            catch (...)
            {
                StoreClosePostFailure(Position, "unknown post exception");
            }
        }

        /**
         * @brief 保存异常对象的诊断文本。
         * @param Position 对端的 A 或 B 数组位置。
         * @param Error 提供 what() 文本的异常。
         */
        auto StoreClosePostFailure(const std::size_t Position, const std::exception& Error)
            -> void
        {
            StoreClosePostFailure(Position, Error.what());
        }

        /**
         * @brief 保存关闭通知投递失败文本并置位失败状态。
         * @param Position 对端的 A 或 B 数组位置。
         * @param Message 要移交保存的诊断文本。
         */
        auto StoreClosePostFailure(const std::size_t Position, std::string Message)
            -> void
        {
            {
                std::lock_guard Lock{Mutex_};
                ClosePostFailureText_[Position] = std::move(Message);
            }
            ClosePostFailed_[Position].store(true, std::memory_order_release);
        }

        /**
         * @brief 在控制执行域完成原始关闭回调并发布场景事件。
         * @param Kind 收到关闭通知的对端。
         * @param Events 用于发布关闭事件的共享通道。
         * @param OnClosed 已移到控制执行域的原始关闭回调。
         */
        auto CompleteClosed(const PeerKind Kind, const std::shared_ptr<SignalBus>& Events,
            std::function<void()> OnClosed)
            -> void
        {
            CloseCompleteEntered_[Index(Kind)].store(true, std::memory_order_release);
            if (OnClosed)
            {
                OnClosed();
            }
            CloseCallbackCompleted_[Index(Kind)].store(true, std::memory_order_release);
            Closed_[Index(Kind)].store(true, std::memory_order_release);
            auto Event = HolEvent::AClosed;
            if (Kind == PeerKind::B)
            {
                Event = HolEvent::BClosed;
            }
            Signal(Events, Event);
        }

        /** @brief 创建服务端并共享资源所用的场景配置。 */
        Options Value_;

        /** @brief 保护服务端、数据报、连接标识和失败文本。 */
        mutable std::mutex Mutex_;

        /** @brief 按 A、B 位置保存已创建的服务端。 */
        std::array<std::shared_ptr<Quic::Server>, 2> Servers_{};

        /** @brief 按 A、B 位置保存最近收到的数据报提供者。 */
        std::array<Quic::SharedDatagramProvider, 2> Datagrams_{};

        /** @brief 按 A、B 位置保存接纳请求的连接标识。 */
        std::array<std::vector<std::byte>, 2> ConnectionIds_{};

        /** @brief 按 A、B 位置标记关闭回执已完成。 */
        std::array<std::atomic<bool>, 2> Closed_{};

        /** @brief 按 A、B 位置标记服务端关闭回调已进入。 */
        std::array<std::atomic<bool>, 2> CloseCallbacks_{};

        /** @brief 按 A、B 位置标记关闭投递流程已进入。 */
        std::array<std::atomic<bool>, 2> ClosePostEntered_{};

        /** @brief 按 A、B 位置标记关闭回执已提交调度。 */
        std::array<std::atomic<bool>, 2> ClosePostScheduled_{};

        /** @brief 按 A、B 位置标记关闭投递已经失败。 */
        std::array<std::atomic<bool>, 2> ClosePostFailed_{};

        /** @brief 按 A、B 位置记录控制执行器是否有效。 */
        std::array<std::atomic<bool>, 2> ClosePostExecutorValid_{};

        /** @brief 按 A、B 位置记录是否取得工厂共享所有权。 */
        std::array<std::atomic<bool>, 2> ClosePostSelfAcquired_{};

        /** @brief 按 A、B 位置保存关闭投递失败文本。 */
        std::array<std::string, 2> ClosePostFailureText_{};

        /** @brief 按 A、B 位置标记控制执行域完成处理已进入。 */
        std::array<std::atomic<bool>, 2> CloseCompleteEntered_{};

        /** @brief 按 A、B 位置标记原始关闭回调已经返回。 */
        std::array<std::atomic<bool>, 2> CloseCallbackCompleted_{};
    };
} // namespace
