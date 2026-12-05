/**
 * @file UdpBase.hpp
 * @brief SOCKS5 UDP 测试共用的传输、服务和帧辅助。
 */
#pragma once

#include <Prism/Net/Services/DialEgress.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Runtime/TcpListen.hpp>
#include <Test/Prism/Runtime/Session/AdmitHelp.hpp>
#include <Prism/Protocols/Socks5/UdpAssoc.hpp>
#include <Prism/Transport/Reliable.hpp>

namespace Socks5UdpTestSupport
{
    /** @brief 测试使用的 Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;

    /** @brief Prism 网络命名空间别名。 */
    namespace Network = Prism::Network;

    /** @brief Prism Runtime 命名空间别名。 */
    namespace Runtime = Prism::Runtime;

    /** @brief Prism SOCKS5 协议命名空间别名。 */
    namespace Socks5 = Prism::Socks5;

    /** @brief Prism 故障类型命名空间别名。 */
    namespace Fault = Prism::Fault;

    /** @brief 测试使用的 TCP 协议类型别名。 */
    using Tcp = Net::ip::tcp;

    /** @brief 测试使用的 UDP 协议类型别名。 */
    using Udp = Net::ip::udp;

    /** @brief SOCKS5 帧编解码错误码类型别名。 */
    using Error = Prism::Error;

    /** @brief 测试载体的共享所有权类型别名。 */
    using SharedIoCarrier = Prism::SharedIoCarrier;

    /** @brief 测试流量观察记录器类型别名。 */
    using TrafficRecorder = Prism::Testing::TrafficRecorder;

    /** @brief 首次 WriteSome 可暂停的 TCP 包装层，用于确定性重叠 bind、Run 与回复等待。 */
    class BindGateTransmission final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 包装真实 Reliable 并创建首个写入的门控通道。
         * @param Next 被共享持有的非空下一层载体。
         */
        explicit BindGateTransmission(std::shared_ptr<Prism::Transport::Reliable> Next)
            : Prism::IoCarrier(Next->Executor()), Next_(std::move(Next)),
              WriteStarted_(Executor(), 1), WriteRelease_(Executor(), 1)
        {
        }

        /**
         * @brief 取得下一层载体的执行器。
         * @return 被包装 Reliable 执行器的类型擦除副本。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Next_->Executor();
        }

        /**
         * @brief 将部分读取直接转发给下一层载体。
         * @param Buffer 调用方缓冲，借用至 Handler 开始执行。
         * @param Handler 接收读取字节数和结果。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Next_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 启动写入，首次写入在释放通知到达前暂停。
         * @param Buffer 借用的输入缓冲区，须保持有效直至完成回调。
         * @param Handler 接收写入结果的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            auto Owner = std::static_pointer_cast<BindGateTransmission>(
                Prism::IoCarrier::shared_from_this());
            Net::co_spawn(Executor(), Owner->Write(Buffer),
                [Owner, Handler = std::move(Handler)](
                    std::exception_ptr ErrorValue, Prism::IoResult Result) mutable
                {
                    if (ErrorValue) Result = {0, {Prism::Fault::Code::IoError}};
                    Handler(std::move(Result));
                });
        }

        /**
         * @brief 将发送方向关闭转发给下一层载体。
         * @param Handler 接收关闭结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Next_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 释放门控并关闭下一层载体。
         * @return 成功表示关闭请求已受理，失败时返回下一层错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            ReleaseWrite();
            return Next_->Close();
        }

        /**
         * @brief 释放门控并取消下一层活动操作。
         * @return 成功表示取消请求已受理，失败时返回下一层错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            ReleaseWrite();
            return Next_->Cancel();
        }

        /**
         * @brief 借用下一层非空载体。
         * @return 指向 Reliable 的借用指针，有效期不超过本包装器。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier * override
        {
            return Next_.get();
        }

        /**
         * @brief 查询下一层载体是否仍开放。
         * @return 下一层开放时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Next_->IsOpen();
        }

        /**
         * @brief 等待首次写入进入门控。
         * @return 收到通知后返回 true；此时不表示写入完成。
         */
        [[nodiscard]] auto WaitForWriteStart()
            -> Net::awaitable<bool>
        {
            (void)co_await WriteStarted_.async_receive(Net::use_awaitable);
            co_return true;
        }

        /** @brief 尝试投递写入释放通知，忽略发送结果。 */
        auto ReleaseWrite()
            -> void
        {
            (void)WriteRelease_.try_send(boost::system::error_code{});
        }

        /**
         * @brief 查询已通过门控写入的真实字节总数。
         * @return 累计成功部分写入的字节数。
         */
        [[nodiscard]] auto BytesWritten() const noexcept
            -> std::size_t
        {
            return BytesWritten_;
        }

    private:
        /**
         * @brief 首次写入等待释放，随后执行真实部分写。
         * @param Buffer 调用方缓冲，借用至等待结束。
         * @return 等待门控与下一层写入结束，返回部分写入结果。
         */
        [[nodiscard]] auto Write(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (!WriteStartedOnce_)
            {
                WriteStartedOnce_ = true;
                (void)WriteStarted_.try_send(boost::system::error_code{});
                (void)co_await WriteRelease_.async_receive(Net::use_awaitable);
            }
            auto Result = co_await Next_->WriteSome(Buffer);
            BytesWritten_ += Result.Bytes;
            co_return Result;
        }

        /** @brief 被共享持有的真实下一层 Reliable。 */
        std::shared_ptr<Prism::Transport::Reliable> Next_;

        /** @brief 通知首次写入已进入门控。 */
        Net::experimental::concurrent_channel<void(boost::system::error_code)> WriteStarted_;

        /** @brief 通知首次写入可以继续。 */
        Net::experimental::concurrent_channel<void(boost::system::error_code)> WriteRelease_;

        /** @brief 已通过门控写入的累计字节数。 */
        std::size_t BytesWritten_{0};

        /** @brief 首个写入是否已发送开始通知。 */
        bool WriteStartedOnce_{false};
    };

    /**
     * @brief 构造延迟 UDP_ASSOCIATE 应答的 SOCKS5 接入工厂。
     * @param Datagrams 按值移交的数据报服务和解析回调。
     * @return 启用 UDP 且由数据面 Bind 后发送 BND 应答的接入工厂。
     */
    auto MakeSocks5UdpAccept(Prism::Contract::DatagramServices Datagrams)
        -> std::shared_ptr<Prism::Contract::StrmFact>
    {
        Socks5::ServerConfig Configuration;
        Configuration.EnableUdp = true;
        // UDP_ASSOCIATE 应答必须由数据面 Bind 后发送（携带 BND），
        // 不能使用握手默认的 0.0.0.0:0
        Configuration.DeferConnectReply = true;
        return Prism::Testing::MakeSocks5Binding(std::move(Configuration), std::move(Datagrams));
    }

    /**
     * @brief 构造使用指定解析回调的数据报服务。
     * @param Resolve 按值移交的异步解析回调。
     * @param IdleTimeout 数据报关联空闲超时。
     * @return 含解析回调且无流量记录器的服务配置。
     */
    auto MakeDatagramServices(Prism::Contract::DatagramServices::ResolveFn Resolve,
                              std::chrono::milliseconds IdleTimeout)
        -> Prism::Contract::DatagramServices
    {
        return {IdleTimeout, std::move(Resolve), {}};
    }

    /**
     * @brief 构造固定回显端点的数据报服务。
     * @param EchoPort 回环 IPv4 回显端口。
     * @param IdleTimeout 数据报关联空闲超时。
     * @return 解析到回环回显端点的服务配置。
     */
    auto MakeDatagramServices(std::uint16_t EchoPort, std::chrono::milliseconds IdleTimeout)
        -> Prism::Contract::DatagramServices
    {
        Prism::Contract::DatagramServices Services;
        Services.IdleTimeout = IdleTimeout;
        Services.Resolve = [EchoPort](Prism::Network::Target)
            -> Net::awaitable<std::expected<Udp::endpoint, Prism::Fault::Failure>>
        { co_return Udp::endpoint(Net::ip::address_v4::loopback(), EchoPort); };
        return Services;
    }

    /**
     * @brief 按可选 resolver 选择 UDP 服务的解析路径。
     * @param Resolve 借用的异步解析回调。
     * @param EchoPort 固定回显端口。
     * @param IdleTimeout 数据报关联空闲超时。
     * @return resolver 存在时返回使用该回调的服务，否则返回固定回显端点服务。
     */
    [[nodiscard]] auto MakeDatagramServicesForResolver(
        const Prism::Contract::DatagramServices::ResolveFn &Resolve,
        const std::uint16_t EchoPort,
        const std::chrono::milliseconds IdleTimeout)
        -> Prism::Contract::DatagramServices
    {
        if (Resolve)
        {
            return MakeDatagramServices(Resolve, IdleTimeout);
        }
        return MakeDatagramServices(EchoPort, IdleTimeout);
    }

    /**
     * @brief 将一个目标地址和负载编码为 SOCKS5 UDP 数据报。
     * @param Target 调用期间借用的目标地址。
     * @param Payload 调用期间借用的文本负载。
     * @return 拥有型 SOCKS5 UDP 帧。
     */
    auto MakeFrame(const Socks5::Address &Target, std::string_view Payload)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Frame;
        Socks5::BuildUdpDatagram(
            Target,
            std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t *>(Payload.data()), Payload.size()),
            Frame);
        return Frame;
    }

    /** @brief 记录 UDP 往返的回显、来源地址和成功状态。 */
    struct UdpRoundtripResult final
    {
        /** @brief 成功解析的回复负载。 */
        std::string Echo;

        /** @brief SOCKS5 UDP 帧内携带的回复来源。 */
        Socks5::Address Source;

        /** @brief 发送、接收和解析是否全部成功。 */
        bool Ok{false};
    };

    /**
     * @brief 通过真实 UDP socket 与代理往返一次。
     * @param ClientSocket 借用的客户端 socket，须保持有效直至协程结束。
     * @param BindEndpoint 借用的代理地址，须保持有效直至协程结束。
     * @param Frame 借用的请求帧，须保持有效直至协程结束。
     * @return 返回收到的来源和载荷；发送失败、接收超时或解析失败时 Ok 为 false。
     * @note 两秒期限从发送完成后开始。
     */
    auto RunUdpRoundtrip(Udp::socket &ClientSocket, const Udp::endpoint &BindEndpoint,
                         const std::vector<std::uint8_t> &Frame)
        -> Net::awaitable<UdpRoundtripResult>
    {
        UdpRoundtripResult ResultValue;
        boost::system::error_code ErrorCode;
        co_await ClientSocket.async_send_to(
            Net::buffer(Frame), BindEndpoint,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (ErrorCode)
        {
            co_return ResultValue;
        }
        std::array<std::byte, 65535> Buffer{};
        Udp::endpoint SourceEndpoint;
        Net::steady_timer Watchdog(ClientSocket.get_executor());
        Watchdog.expires_after(std::chrono::seconds(2));
        auto Receive = ClientSocket.async_receive_from(
            Net::buffer(Buffer), SourceEndpoint,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        auto Wait = Watchdog.async_wait(Net::use_awaitable);
        const auto Race = co_await Net::experimental::awaitable_operators::operator||(
            std::move(Receive), std::move(Wait));
        if (Race.index() == 1 || ErrorCode)
        {
            co_return ResultValue;
        }
        const auto Received = std::get<0>(std::move(Race));
        Socks5::Address Source;
        std::span<const std::uint8_t> Payload;
        if (Socks5::ParseUdpDatagram(
                std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t *>(Buffer.data()), Received),
                Source, Payload) != Error::None)
        {
            co_return ResultValue;
        }
        ResultValue.Echo.assign(
            reinterpret_cast<const char *>(Payload.data()), Payload.size());
        ResultValue.Source = std::move(Source);
        ResultValue.Ok = true;
        co_return ResultValue;
    }

    /**
     * @brief 在期限内探测 UDP socket 是否收到数据报。
     * @param Socket 调用方持有的非阻塞 UDP socket。
     * @param Timeout 等待数据报的最大期限。
     * @return 期限内收到且无接收错误时返回 true，否则返回 false。
     */
    auto ReceiveUdpWithin(Udp::socket &Socket, std::chrono::milliseconds Timeout)
        -> Net::awaitable<bool>
    {
        std::array<std::byte, 65535> Buffer{};
        Udp::endpoint Source;
        boost::system::error_code ErrorCode;
        Net::steady_timer Wait(Socket.get_executor());
        Wait.expires_after(Timeout);
        auto Receive = Socket.async_receive_from(
            Net::buffer(Buffer), Source,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        auto WaitOperation = Wait.async_wait(Net::use_awaitable);
        const auto Result = co_await Net::experimental::awaitable_operators::operator||(
            std::move(Receive), std::move(WaitOperation));
        co_return Result.index() == 0 && !ErrorCode;
    }

    /** @brief 创建带指定解析、空闲期限和流量观察的 UDP 会话。 */
    struct Socks5UdpSessionFactory final
    {
        /** @brief 固定解析器使用的回显端口。 */
        std::uint16_t EchoPort;

        /** @brief 数据报关联空闲超时。 */
        std::chrono::milliseconds IdleTimeout;

        /** @brief 测试会话使用的可选流量观察记录器。 */
        std::shared_ptr<TrafficRecorder> Traffic;

        /** @brief 可选的异步目标解析回调。 */
        Prism::Contract::DatagramServices::ResolveFn Resolver;

        /**
         * @brief 构造带解析、空闲和流量观察配置的 Runtime 会话。
         * @param 1 未使用的会话准入参数。
         * @return 已装配 SOCKS5 UDP 接入工厂的新 Runtime 会话。
         */
        auto operator()(Prism::Runtime::SessionAdmission) const
            -> std::shared_ptr<Runtime::Session>
        {
            auto Datagrams = MakeDatagramServicesForResolver(Resolver, EchoPort, IdleTimeout);
            Datagrams.Traffic = Traffic;
            Runtime::SessionOptions Options;
            Options.Services->Bytes = std::make_shared<Prism::Memory::BytePool>(
                Prism::Memory::BytePoolOptions{.BlockCount = 8});
            Options.Services->AcceptProtocol = MakeSocks5UdpAccept(std::move(Datagrams));
            return std::make_shared<Runtime::Session>(std::move(Options));
        }
    };

} // namespace Socks5UdpTestSupport
