/**
 * @file QuicFact.hpp
 * @brief QUIC registry 测试的 Native owner 与 UDP 发送端口。
 */
#pragma once

#include <Prism/Contracts/Packet/Select.hpp>
#include <Prism/Contracts/Services/Quic.hpp>
#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Infra/Support/EntityId.hpp>
#include <Prism/Protocols/Quic/Quic.hpp>

#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#if defined(_WIN32)
#include <Mswsock.h>
#include <Windows.h>
#ifndef UDP_SEND_MSG_SIZE
#define UDP_SEND_MSG_SIZE 2
#endif
#elif defined(__linux__)
#include <cerrno>
#include <netinet/udp.h>
#include <sys/socket.h>
#endif

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace Prism::Testing::Quic
{
    /** @brief 简化 QUIC 夹具中的 Asio 类型引用。 */
    namespace Net = boost::asio;

    /** @brief 简化 QUIC 夹具中的 UDP 类型引用。 */
    using Udp = Net::ip::udp;

    /** @brief 只由测试 Boundary 持有的 socket 发送实现。 */
    class SocketDatagramSender final : public Prism::Contract::QuicDatagramSender
    {
    public:
        /**
         * @brief 使用共享 socket 创建测试发送端。
         * @param Socket 用于发送数据报的 socket。
         */
        explicit SocketDatagramSender(std::shared_ptr<Udp::socket> Socket) : Socket_(std::move(Socket))
        {
        }

        /**
         * @brief 向指定端点发送数据报。
         * @param Payload 待发送的字节；须保持有效且不变直至协程完成。
         * @param Peer 目标端点；须保持有效直至协程完成。
         * @return 等待发送结束后返回错误码；未打开或未完整发送时返回对应错误。
         * @details 发送期间须保持发送端有效。
         */
        [[nodiscard]] auto SendTo(const std::span<const std::byte> Payload, const Udp::endpoint& Peer)
            -> Net::awaitable<boost::system::error_code> override
        {
            if (!Socket_ || !Socket_->is_open())
            {
                co_return boost::system::errc::make_error_code(boost::system::errc::operation_canceled);
            }
            boost::system::error_code Error;
            const auto Length = co_await Socket_->async_send_to(Net::buffer(Payload.data(), Payload.size()),
                Peer, Net::redirect_error(Net::use_awaitable, Error));
            if (!Error && Length != Payload.size())
            {
                co_return boost::system::errc::make_error_code(boost::system::errc::message_size);
            }
            co_return Error;
        }

        [[nodiscard]] auto TrySendBatchSync(
            const std::span<const std::span<const std::byte>> Payloads, const Udp::endpoint& Peer,
            boost::system::error_code& OutError) noexcept
            -> std::optional<std::size_t> override
        {
            if (!Socket_ || !Socket_->is_open())
            {
                OutError = boost::system::errc::make_error_code(boost::system::errc::operation_canceled);
                return std::size_t{1U};
            }
            if (!Socket_->non_blocking())
                return std::nullopt;
            std::size_t SentCount = 0U;
            while (SentCount < Payloads.size())
            {
                const auto UsoSent = TrySendUsoRun(Payloads, SentCount, Peer);
                if (UsoSent > 0U)
                {
                    SentCount += UsoSent;
                    continue;
                }
                const auto& Payload = Payloads[SentCount];
                boost::system::error_code DirectError;
                const auto Written =
                    Socket_->send_to(Net::buffer(Payload.data(), Payload.size()), Peer, 0, DirectError);
                if (!DirectError)
                {
                    if (Written != Payload.size())
                    {
                        if (SentCount == 0U)
                        {
                            OutError =
                                boost::system::errc::make_error_code(boost::system::errc::message_size);
                            return std::size_t{1U};
                        }
                        break;
                    }
                    ++SentCount;
                    continue;
                }
                if (DirectError == Net::error::would_block || DirectError == Net::error::try_again)
                    break;
                if (SentCount == 0U)
                {
                    OutError = DirectError;
                    return std::size_t{1U};
                }
                break;
            }
            if (SentCount == 0U)
                return std::nullopt;
            return SentCount;
        }

        [[nodiscard]] auto SendBatch(const std::span<const std::span<const std::byte>> Payloads,
            const Udp::endpoint& Peer)
            -> Net::awaitable<std::vector<boost::system::error_code>> override
        {
            std::vector<boost::system::error_code> Results;
            Results.reserve(Payloads.size());
            std::size_t Index = 0U;
            while (Index < Payloads.size())
            {
                boost::system::error_code SyncError;
                if (const auto Sync = TrySendBatchSync(Payloads.subspan(Index), Peer, SyncError))
                {
                    for (std::size_t Done = 0U; Done < *Sync; ++Done)
                    {
                        if (Done + 1U == *Sync)
                            Results.push_back(SyncError);
                        else
                            Results.push_back(boost::system::error_code{});
                    }
                    Index += *Sync;
                    if (SyncError)
                        break;
                    continue;
                }
                const auto Error = co_await SendTo(Payloads[Index], Peer);
                Results.push_back(Error);
                ++Index;
                if (Error)
                    break;
            }
            co_return Results;
        }

    private:
        [[nodiscard]] auto TrySendUsoRun(const std::span<const std::span<const std::byte>> Payloads,
            const std::size_t StartIndex, const Udp::endpoint& Peer) noexcept
            -> std::size_t
        {
            if (UsoUnsupported_ || StartIndex >= Payloads.size())
                return 0U;
            const auto& First = Payloads[StartIndex];
            if (First.size() < 256U || First.size() > 1472U)
                return 0U;
            constexpr std::size_t StagingBytes = 64U * 1024U;
            std::size_t RunLength = 1U;
            std::size_t TotalBytes = First.size();
            while (StartIndex + RunLength < Payloads.size())
            {
                const auto& Next = Payloads[StartIndex + RunLength];
                if (Next.empty() || Next.size() > First.size() || TotalBytes + Next.size() > StagingBytes)
                    break;
                TotalBytes += Next.size();
                ++RunLength;
                if (Next.size() < First.size())
                    break;
            }
            if (RunLength < 2U)
                return 0U;
            try
            {
                if (UsoStaging_.size() < StagingBytes)
                    UsoStaging_.resize(StagingBytes);
            }
            catch (...)
            {
                return 0U;
            }
            std::size_t Offset = 0U;
            for (std::size_t Segment = 0U; Segment < RunLength; ++Segment)
            {
                const auto& Chunk = Payloads[StartIndex + Segment];
                std::memcpy(UsoStaging_.data() + Offset, Chunk.data(), Chunk.size());
                Offset += Chunk.size();
            }
#if defined(_WIN32)
            auto SendMsg = reinterpret_cast<LPFN_WSASENDMSG>(UsoSendFn_);
            if (SendMsg == nullptr)
            {
                GUID Guid = WSAID_WSASENDMSG;
                DWORD Bytes = 0;
                if (::WSAIoctl(Socket_->native_handle(), SIO_GET_EXTENSION_FUNCTION_POINTER, &Guid,
                        sizeof(Guid), &SendMsg, sizeof(SendMsg), &Bytes, nullptr, nullptr) != 0 ||
                    SendMsg == nullptr)
                {
                    UsoUnsupported_ = true;
                    return 0U;
                }
                UsoSendFn_ = reinterpret_cast<void*>(SendMsg);
            }
            WSABUF Buffer{static_cast<ULONG>(Offset), reinterpret_cast<CHAR*>(UsoStaging_.data())};
            std::array<std::uint8_t, WSA_CMSG_SPACE(sizeof(DWORD))> Control{};
            WSAMSG Message{};
            Message.name = const_cast<sockaddr*>(Peer.data());
            Message.namelen = static_cast<int>(Peer.size());
            Message.lpBuffers = &Buffer;
            Message.dwBufferCount = 1;
            Message.Control.buf = reinterpret_cast<char*>(Control.data());
            Message.Control.len = static_cast<ULONG>(Control.size());
            auto* Header = WSA_CMSG_FIRSTHDR(&Message);
            Header->cmsg_level = IPPROTO_UDP;
            Header->cmsg_type = UDP_SEND_MSG_SIZE;
            Header->cmsg_len = WSA_CMSG_LEN(sizeof(DWORD));
            *reinterpret_cast<DWORD*>(WSA_CMSG_DATA(Header)) = static_cast<DWORD>(First.size());
            DWORD Sent = 0;
            const auto Result = SendMsg(Socket_->native_handle(), &Message, 0, &Sent, nullptr, nullptr);
            if (Result == 0 && Sent == Offset)
                return RunLength;
            const auto Err = ::WSAGetLastError();
            if (Result != 0 && (Err == WSAEINVAL || Err == WSAEPFNOSUPPORT || Err == WSAEOPNOTSUPP ||
                                   Err == WSAEPROTONOSUPPORT))
                UsoUnsupported_ = true;
            return 0U;
#elif defined(__linux__) && defined(UDP_SEGMENT)
            iovec Buffer{UsoStaging_.data(), Offset};
            std::array<std::uint8_t, CMSG_SPACE(sizeof(std::uint16_t))> Control{};
            msghdr Message{};
            Message.msg_name = const_cast<sockaddr*>(Peer.data());
            Message.msg_namelen = static_cast<socklen_t>(Peer.size());
            Message.msg_iov = &Buffer;
            Message.msg_iovlen = 1;
            Message.msg_control = Control.data();
            Message.msg_controllen = Control.size();
            auto* Header = CMSG_FIRSTHDR(&Message);
            Header->cmsg_level = SOL_UDP;
            Header->cmsg_type = UDP_SEGMENT;
            Header->cmsg_len = CMSG_LEN(sizeof(std::uint16_t));
            const auto SegmentSize = static_cast<std::uint16_t>(First.size());
            std::memcpy(CMSG_DATA(Header), &SegmentSize, sizeof(SegmentSize));
            const auto Sent = ::sendmsg(Socket_->native_handle(), &Message, MSG_DONTWAIT);
            if (Sent >= 0 && static_cast<std::size_t>(Sent) == Offset)
                return RunLength;
            if (Sent < 0 && (errno == EINVAL || errno == EOPNOTSUPP || errno == ENOPROTOOPT))
                UsoUnsupported_ = true;
            return 0U;
#else
            (void)Peer;
            UsoUnsupported_ = true;
            return 0U;
#endif
        }

        /** @brief 测试发送端共享持有的 UDP socket。 */
        std::shared_ptr<Udp::socket> Socket_;
        /** @brief 是否已确认平台不支持 USO 分段发送。 */
        bool UsoUnsupported_{false};
        /** @brief 缓存的 Windows WSASendMsg 指针。 */
        void* UsoSendFn_{nullptr};
        /** @brief 聚合分段发送暂存区。 */
        std::vector<std::byte> UsoStaging_;
    };

    /**
     * @brief 创建持有共享 socket 的数据报发送端。
     * @param Socket 用于发送的 socket。
     * @return 新建的发送端。
     */
    [[nodiscard]] inline auto MakeSender(std::shared_ptr<Udp::socket> Socket)
        -> std::shared_ptr<Prism::Contract::QuicDatagramSender>
    {
        return std::make_shared<SocketDatagramSender>(std::move(Socket));
    }

    /** @brief 将测试 QUIC 服务端适配为连接所有者。 */
    class NativeOwner final : public Prism::Contract::QuicConnectionOwner
    {
    public:
        /**
         * @brief 创建持有 QUIC 服务端和代次租约的 owner。
         * @param Server 移交共享所有权的 QUIC 服务端。
         * @param GenerationUse 按值接收的连接代次使用租约。
         */
        explicit NativeOwner(std::shared_ptr<Prism::Quic::Server> Server,
            Prism::Contract::QuicConnectionGenerationLease GenerationUse = {})
            : Server_(std::move(Server)), GenerationUse_(std::move(GenerationUse))
        {
        }

        /** @brief 启动持有的 QUIC 服务端。 */
        auto Start()
            -> void override
        {
            Server_->Start();
        }

        /**
         * @brief 把数据报转交持有的 QUIC 服务端。
         * @param Payload 借用至返回的包内容。
         * @param Peer 借用至返回的对端端点。
         * @return 完整包入队时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ReceivePacket(const std::span<const std::byte> Payload, const Udp::endpoint& Peer)
            -> bool override
        {
            return Server_->ReceivePacket(Payload, Peer);
        }

        /**
         * @brief 查询 QUIC 服务端的稳定状态。
         * @return 当前握手就绪和关闭状态快照。
         */
        [[nodiscard]] auto State() const noexcept
            -> Prism::Contract::QuicConnectionState override
        {
            const auto Health = Server_->Health();
            return {Health.HandshakeReady, Health.Closed};
        }

        /**
         * @brief 请求关闭持有的 QUIC 服务端。
         * @return 服务端存在时返回关闭受理成功，否则返回 InvalidArgument。
         */
        [[nodiscard]] auto RequestClose() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            if (!Server_)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            Server_->Close();
            return {};
        }

        /**
         * @brief 等待服务端排空，成功后释放持有的代次租约。
         * @return 排空成功返回成功结果，失败返回服务端错误。
         * @details 等待期间须保持所有者有效。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            const auto Result = co_await Server_->Drain();
            if (Result)
            {
                GenerationUse_ = {};
            }
            co_return Result;
        }

    private:
        /** @brief 本 owner 共享持有的 QUIC 服务端。 */
        std::shared_ptr<Prism::Quic::Server> Server_;

        /** @brief 排空成功前保持连接代次存活的租约。 */
        Prism::Contract::QuicConnectionGenerationLease GenerationUse_;
    };

    /** @brief 为 QUIC 工厂夹具提供固定的配置代次标识。 */
    class Generation final : public Prism::Foundation::GenerationLifetime
    {
    public:
        /**
         * @brief 创建固定标识的代次生命周期。
         * @param Value 本对象始终返回的代次标识。
         */
        explicit Generation(Prism::GenerationId Value) : Value_(Value)
        {
        }

        /**
         * @brief 查询固定代次标识。
         * @return 构造时保存的代次标识副本。
         */
        [[nodiscard]] auto Id() const noexcept
            -> Prism::GenerationId override
        {
            return Value_;
        }

    private:
        /** @brief 构造时保存的固定代次标识。 */
        Prism::GenerationId Value_;
    };

    /** @brief 只提供可验证 admission binding，生命周期夹具不会调用实际 factory。 */
    class GenerationOnlyFactory final : public Prism::Contract::QuicConnectionFactory
    {
    public:
        /**
         * @brief 拒绝实际创建 QUIC 连接。
         * @param 1 未使用的接纳请求。
         * @return 固定返回 InvalidConfiguration 的提供者失败。
         */
        [[nodiscard]] auto Create(Prism::Contract::QuicAcceptRequest)
            -> std::expected<Prism::Contract::QuicConnectionLease, Prism::Contract::ProviderFailure> override
        {
            return std::unexpected(Prism::Contract::ProviderFailure{
                Prism::Contract::ProviderError::InvalidConfiguration, {}, "Test.GenerationOnly"});
        }

        /**
         * @brief 查询该夹具是否已退休。
         * @return 该无状态夹具固定返回 true。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return true;
        }
    };

    /**
     * @brief 创建测试 QUIC 入口快照。
     * @param Factory 可选连接工厂；为空时不设置监听绑定。
     * @param GenerationIdValue 快照使用的代次标识。
     * @param BindingId 存在连接工厂时使用的绑定标识。
     * @return 持有测试代次与可选绑定的入口快照。
     */
    [[nodiscard]] inline auto MakeIngress(
        std::shared_ptr<Prism::Contract::QuicConnectionFactory> Factory = {},
        Prism::GenerationId GenerationIdValue = Prism::GenerationId{17},
        std::string BindingId = "quic-fixture")
        -> std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>
    {
        const auto GenerationOwner = std::make_shared<Generation>(GenerationIdValue);
        const auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        Prism::Contract::RequestMetadata Metadata;
        Metadata.TaskIdentity.Generation = GenerationOwner->Id();
        std::vector<Prism::Contract::QuicIngressBindingSnapshot::Binding> Listeners;
        if (Factory)
        {
            auto Route = Factory->RouteHints();
            Listeners.push_back(Prism::Contract::QuicIngressBindingSnapshot::Binding{std::move(BindingId),
                std::move(Factory), std::move(Route)});
        }
        return std::make_shared<const Prism::Contract::QuicIngressBindingSnapshot>(
            Prism::Contract::QuicIngressBindingSnapshot::Options{GenerationOwner, UseState,
                std::move(Metadata), std::move(Listeners)});
    }

    /**
     * @brief 创建带 listener binding 的代次快照，供生命周期测试使用。
     * @param GenerationIdValue 快照使用的代次标识。
     * @param BindingId 监听绑定的标识。
     * @return 持有测试代次与绑定的入口快照。
     * @note 工厂仅用于生命周期夹具，其创建连接操作返回 InvalidConfiguration。
     */
    [[nodiscard]] inline auto MakeGenerationIngress(Prism::GenerationId GenerationIdValue,
        std::string BindingId)
        -> std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>
    {
        return MakeIngress(std::make_shared<GenerationOnlyFactory>(), GenerationIdValue,
            std::move(BindingId));
    }

    /**
     * @brief 为 QUIC 入口创建数据报选择快照。
     * @param Quic 非空的 QUIC 入口快照。
     * @return 共享该入口代次和使用状态的选择快照。
     */
    [[nodiscard]] inline auto MakeSelection(
        std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot> Quic)
        -> std::shared_ptr<const Prism::Contract::DatagramSelect>
    {
        const auto GenerationOwner = Quic->GenerationOwner();
        const auto UseState = Quic->UseState();
        auto Raw = std::make_shared<const Prism::Contract::RawDatagramIngressSnapshot>(
            Prism::Contract::RawDatagramIngressSnapshot::Options{GenerationOwner->Id(), UseState, {}, {}});
        return std::make_shared<const Prism::Contract::DatagramSelect>(
            Prism::Contract::DatagramSelect::Options{GenerationOwner, UseState, std::move(Raw),
                std::move(Quic)});
    }

    /** @brief 组装测试 QUIC 接入请求所需的输入和可选输出。 */
    struct QuicFactoryRequest final
    {
        /** @brief 可选的连接工厂。 */
        std::shared_ptr<Prism::Contract::QuicConnectionFactory> Factory;
        /** @brief 代次标识。 */
        Prism::GenerationId Generation;
        /** @brief 连接工厂的绑定标识。 */
        std::string BindingId;
        /** @brief 新连接的连接 ID。 */
        std::vector<std::byte> ConnectionId;
        /** @brief 对端数据报端点。 */
        Udp::endpoint Peer;
        /** @brief 连接关闭回调。 */
        std::function<void()> OnClosed;
        /** @brief 非空时接收创建的代次使用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState>* UseState{nullptr};
    };

    /**
     * @brief 创建持有代次租约的测试接入请求。
     * @param Value 请求输入；UseState 非空时指向的输出须在调用期间有效。
     * @return 包含新会话标识和代次租约的请求；无法取得租约时抛出异常。
     */
    [[nodiscard]] inline auto MakeRequest(QuicFactoryRequest Value)
        -> Prism::Contract::QuicAcceptRequest
    {
        const auto Ingress = MakeIngress(std::move(Value.Factory), Value.Generation, Value.BindingId);
        auto GenerationUse = Ingress->AcquireUse();
        if (!GenerationUse)
        {
            throw std::runtime_error("QUIC fixture could not acquire generation use");
        }
        if (Value.UseState)
        {
            *Value.UseState = Ingress->UseState();
        }
        auto Metadata = Ingress->Metadata();
        Metadata.TaskIdentity.SessionId = Prism::Foundation::Identifier::ReserveSessionId();
        return {std::move(Value.ConnectionId), std::move(Value.Peer), std::move(Value.OnClosed),
            std::move(Metadata), std::move(*GenerationUse)};
    }

    /**
     * @brief 为服务端创建或复用仍存活的测试连接租约。
     * @param Server 租约持有的 QUIC 服务端。
     * @return 对应服务端的共享租约。
     * @details 缓存访问须由调用方串行化。
     */
    inline auto MakeLease(std::shared_ptr<Prism::Quic::Server> Server)
        -> std::shared_ptr<Prism::Contract::QuicConnectionLease>
    {
        static std::unordered_map<Prism::Quic::Server*, std::weak_ptr<Prism::Contract::QuicConnectionLease>>
            Leases;
        if (auto Lease = Leases[Server.get()].lock())
            return Lease;
        auto Lease =
            std::make_shared<Prism::Contract::QuicConnectionLease>(std::make_shared<NativeOwner>(Server));
        Leases[Server.get()] = Lease;
        return Lease;
    }

    /** @brief 用注入的函数创建测试 QUIC 连接所有者。 */
    class RecordingFactory final : public Prism::Contract::QuicConnectionFactory
    {
    public:
        /** @brief 根据接纳请求创建测试 QUIC 服务端的回调。 */
        using CreateFn =
            std::function<std::shared_ptr<Prism::Quic::Server>(Prism::Contract::QuicAcceptRequest)>;

        /**
         * @brief 创建使用指定服务端构造回调的工厂。
         * @param Create 按值接管的服务端构造回调。
         */
        explicit RecordingFactory(CreateFn Create) : Create_(std::move(Create))
        {
        }

        /**
         * @brief 调用注入回调创建并包装 QUIC 服务端。
         * @param Request 按值接收的接纳请求。
         * @return 成功时返回连接租约；回调未创建服务端时返回 InvalidConfiguration。
         */
        auto Create(Prism::Contract::QuicAcceptRequest Request)
            -> std::expected<Prism::Contract::QuicConnectionLease, Prism::Contract::ProviderFailure> override
        {
            auto GenerationUse = std::move(Request.GenerationUse);
            auto Server = Create_(std::move(Request));
            if (!Server)
            {
                return std::unexpected(Prism::Contract::ProviderFailure{
                    Prism::Contract::ProviderError::InvalidConfiguration, {}, "Test.Native"});
            }
            return Prism::Contract::QuicConnectionLease(
                std::make_shared<NativeOwner>(std::move(Server), std::move(GenerationUse)));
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

    private:
        /** @brief 注入的服务端构造回调。 */
        CreateFn Create_;
    };

    /**
     * @brief 用注入的函数创建测试连接工厂。
     * @param Create 接收接入请求并创建 QUIC 服务端的函数。
     * @return 新建的连接工厂。
     */
    inline auto MakeFactory(RecordingFactory::CreateFn Create)
        -> std::shared_ptr<Prism::Contract::QuicConnectionFactory>
    {
        return std::make_shared<RecordingFactory>(std::move(Create));
    }
} // namespace Prism::Testing::Quic
