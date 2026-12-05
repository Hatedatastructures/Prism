/** @file NativeInit.hpp @brief 原生 QUIC 构造辅助与数据报容量选择。 */
#pragma once

#include <Prism/Protocols/Quic/Native/NativeConn.hpp>

namespace Prism::Quic::Detail
{
    /**
     * @brief 从端点配置确定连接数据报队列的容量。
     * @tparam EndpointOptions 客户端或服务端端点配置类型。
     * @param Options 调用期间借用的端点配置。
     * @return 服务端使用配置的数量上限和 64 KiB 字节上限；客户端使用默认配额。
     */
    template <typename EndpointOptions>
    [[nodiscard]] inline auto MakeDatagramLimits(const EndpointOptions& Options)
        -> DgramInbox::Limits
    {
        if constexpr (std::is_same_v<EndpointOptions, Prism::Quic::ServerOptions>)
        {
            return DgramInbox::Limits{Options.MaxDatagrams, 64U * 1024U};
        }
        return DgramInbox::Limits{};
    }

    template <typename EndpointOptions>
    ConnState::ConnState(const EndpointOptions& Options)
        : Role_(SelectNativeRole<EndpointOptions, NativeRole>()),
          Executor_(Options.Executor),
          ProtocolExecutor_(SelectProtocolExecutor(Options.ProtocolExecutor, Options.Executor)),
          Fatal_(Prism::Executor::FatalState::For(Executor_)), Socket_(Options.Socket),
          Random_(Options.Random), HandshakeTimeout_(Options.HandshakeTimeout),
          IdleTimeout_(Options.IdleTimeout), HandshakeNotify_(Executor_, 16),
          IncomingNotify_(Executor_, 1), IncomingUnidirectionalNotify_(Executor_, 1),
          ReceiveNotify_(Executor_, 1), ReceiveProducerNotify_(Executor_, 1), WritePermit_(Executor_, 1),
          ReceiptPermit_(Executor_, QuicLimits::MaxOutboundReceipts),
          WriteProgressNotify_(Executor_, QuicLimits::MaxPendingWriteWaiters),
          SendNotify_(Executor_, QuicLimits::MaxPendingWriteWaiters),
          FlowNotify_(Executor_, QuicLimits::MaxPendingWriteWaiters),
          PumpTimer_(Executor_), Datagram_(std::make_shared<DatagramState>(Executor_, ProtocolExecutor_,
                                     MakeDatagramLimits(Options))),
          DatagramHandle_(Datagram_), Loops_(Prism::Executor::ExecReaper::Create(Executor_))
    {
    }

    /**
     * @brief 按端点配置初始化原生连接内部状态和角色字段。
     * @tparam EndpointOptions 受约束的 ClientOptions 或 ServerOptions 类型。
     * @param Options 构造期间借用的端点配置，仅用于复制资源和回调。
     */
    template <typename EndpointOptions>
        requires(std::is_same_v<EndpointOptions, Prism::Quic::ClientOptions> ||
                    std::is_same_v<EndpointOptions, Prism::Quic::ServerOptions>)
    NativeCore::NativeCore(const EndpointOptions& Options)
        : ConnState(Options)
    {
        if constexpr (std::is_same_v<EndpointOptions, Prism::Quic::ClientOptions>)
        {
            this->Peer_ = Options.Peer;
            this->ServerName_ = Options.ServerName;
            this->TlsContextOwner_ = Options.TlsContext;
            this->TlsContext_ = NativeTlsContext(this->TlsContextOwner_);
        }
        else
        {
            this->Sender_ = Options.Sender;
            this->TlsContextOwner_ = Options.TlsContext;
            this->TlsContext_ = NativeTlsContext(this->TlsContextOwner_);
            this->ExternalReceive_ = Options.ExternalReceive;
            this->ExpectedAlpn_ = Options.ExpectedAlpn;
            if (Options.LocalEndpoint.port() != 0U)
            {
                this->LocalEndpoint_ = Options.LocalEndpoint;
            }
            this->ExpectedServerName_ = Options.ExpectedServerName;
            this->MaxActiveBidirectionalStreams_ = Options.MaxStreams;
            this->OnEstablished_ = Options.OnEstablished;
            this->OnStream_ = Options.OnStream;
            this->OnUnidirectional_ = Options.OnUnidirectional;
            this->OnDatagram_ = Options.OnDatagram;
            this->OnClosed_ = Options.OnClosed;
            this->OnExporter_ = Options.OnExporter;
            this->OnLifecycle_ = Options.OnLifecycle;
            this->OnPeerChange_ = Options.OnPeerChange;
            this->ConfigureLocalServerCid(Options);
        }
        (void)this->WritePermit_.try_send(boost::system::error_code{});
        for (std::size_t Index = 0; Index < QuicLimits::MaxOutboundReceipts; ++Index)
        {
            (void)this->ReceiptPermit_.try_send(boost::system::error_code{});
        }
    }

    /**
     * @brief 用客户端或服务端选项构造原生连接。
     * @tparam EndpointOptions 受约束的 ClientOptions 或 ServerOptions 类型。
     * @param Options 构造期间借用的端点配置。
     */
    template <typename EndpointOptions>
        requires(std::is_same_v<EndpointOptions, Prism::Quic::ClientOptions> ||
                    std::is_same_v<EndpointOptions, Prism::Quic::ServerOptions>)
    NativeConn::NativeConn(const EndpointOptions& Options)
        : NativeCore(Options)
    {
    }

    /**
     * @brief 取得实际连接。
     * @return 当前对象所属的 NativeConn 借用引用。
     */
    inline auto NativeCore::Self() noexcept
        -> NativeConn&
    {
        return static_cast<NativeConn&>(*this);
    }

    /**
     * @brief 取得连接的共享引用。
     * @return 与当前连接共享所有权的新引用。
     */
    inline auto NativeCore::SharedOwner()
        -> std::shared_ptr<NativeConn>
    {
        return Self().shared_from_this();
    }

    /**
     * @brief 取得连接的弱引用。
     * @return 不延长连接生命周期的弱引用。
     */
    inline auto NativeCore::WeakOwner()
        -> std::weak_ptr<NativeConn>
    {
        return Self().weak_from_this();
    }
} // namespace Prism::Quic::Detail
