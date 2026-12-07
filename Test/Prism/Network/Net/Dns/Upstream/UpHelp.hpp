/**
 * @file UpHelp.hpp
 * @brief DNS 上游行为测试共享的报文应答与回环服务器夹具。
 */
#pragma once

#include <Prism/Network/Dns/Upstream/Upstream.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <TestSupport/Fixtures/Runtime/PortLease.hpp>
#include <vector>

#include "../Rules/ServerHelp.hpp"

namespace
{
    using Prism::Network::Dns::QType;
    using Prism::Network::Dns::QueryResult;
    using Prism::Network::Dns::Server;
    using Prism::Network::Dns::Upstream;
    using Prism::Network::Dns::UpstreamOptions;

    using Net::ip::tcp;
    using Net::ip::udp;

    /**
     * @brief 按网络字节序追加 16 位整数。
     * @param[in,out] Output 接收字节的缓冲。
     * @param Value 待编码的整数。
     */
    auto PutU16(std::vector<std::uint8_t>& Output, const std::uint16_t Value)
        -> void
    {
        Output.push_back(static_cast<std::uint8_t>(Value >> 8));
        Output.push_back(static_cast<std::uint8_t>(Value & 0xFF));
    }

    /**
     * @brief 复制 DNS 查询问题段并构造 NOERROR/NODATA 应答。
     * @param Query 调用期间借用的查询报文。
     * @return 构造的应答；查询头或问题段无效时返回空序列。
     */
    [[nodiscard]] auto BuildDnsNoDataResponse(const std::span<const std::uint8_t> Query)
        -> std::vector<std::uint8_t>
    {
        if (Query.size() < 12 || Query[4] != 0 || Query[5] != 1)
        {
            return {};
        }
        std::size_t Offset = 12;
        bool NameEnded = false;
        while (Offset < Query.size())
        {
            const auto LabelBytes = Query[Offset++];
            if (LabelBytes == 0)
            {
                NameEnded = true;
                break;
            }
            if (LabelBytes > 63 || LabelBytes > Query.size() - Offset)
            {
                return {};
            }
            Offset += LabelBytes;
        }
        if (!NameEnded || Query.size() - Offset < 4)
        {
            return {};
        }
        std::vector<std::uint8_t> Response;
        Response.reserve(Offset + 4);
        PutU16(Response, static_cast<std::uint16_t>((Query[0] << 8) | Query[1]));
        const auto QueryFlags = static_cast<std::uint16_t>((Query[2] << 8) | Query[3]);
        PutU16(Response, static_cast<std::uint16_t>((QueryFlags & 0x7900u) | 0x8080u));
        PutU16(Response, 1);
        PutU16(Response, 0);
        PutU16(Response, 0);
        PutU16(Response, 0);
        Response.insert(Response.end(), Query.begin() + 12,
            Query.begin() + static_cast<std::ptrdiff_t>(Offset + 4));
        return Response;
    }

    /** @brief 累积完整 DoT 长度前缀帧，并为每帧返回拥有型 DNS NODATA 应答。 */
    struct DotDnsAnswerResponder final
    {
        /** @brief 保存尚未组成完整 DoT 帧的字节。 */
        std::shared_ptr<std::vector<std::uint8_t>> Pending;

        /**
         * @brief 累积输入帧并构造 DNS 应答。
         * @param Data 调用期间借用的输入字节。
         * @param Length 输入字节数。
         * @return 完整帧的应答字节；无完整应答或帧无效时返回空值。
         */
        auto operator()(const std::byte* Data, const std::size_t Length)
            -> std::optional<std::vector<std::byte>>
        {
            if (Length == 0)
            {
                return std::nullopt;
            }
            const auto* Input = reinterpret_cast<const std::uint8_t*>(Data);
            Pending->insert(Pending->end(), Input, Input + Length);
            std::vector<std::byte> Output;
            std::size_t Consumed = 0;
            while (Pending->size() - Consumed >= 2)
            {
                const auto FrameBytes = static_cast<std::size_t>(
                    (static_cast<std::uint16_t>((*Pending)[Consumed]) << 8) | (*Pending)[Consumed + 1]);
                if (FrameBytes < 12)
                {
                    Pending->clear();
                    return std::nullopt;
                }
                if (Pending->size() - Consumed - 2 < FrameBytes)
                {
                    break;
                }
                const auto Query = std::span<const std::uint8_t>(Pending->data() + Consumed + 2, FrameBytes);
                const auto Response = BuildDnsNoDataResponse(Query);
                if (Response.empty() || Response.size() > 0xFFFFu)
                {
                    Pending->clear();
                    return std::nullopt;
                }
                Output.push_back(static_cast<std::byte>(Response.size() >> 8));
                Output.push_back(static_cast<std::byte>(Response.size() & 0xFFu));
                for (const auto Byte : Response)
                {
                    Output.push_back(static_cast<std::byte>(Byte));
                }
                Consumed += FrameBytes + 2;
            }
            if (Consumed != 0)
            {
                Pending->erase(Pending->begin(), Pending->begin() + static_cast<std::ptrdiff_t>(Consumed));
            }
            if (Output.empty())
            {
                return std::nullopt;
            }
            return Output;
        }
    };

    /**
     * @brief 创建带独立累积缓冲的 DoT 应答器。
     * @return 按输入数据生成应答的函数对象。
     */
    [[nodiscard]] auto MakeDotDnsAnswerResponder()
        -> std::function<std::optional<std::vector<std::byte>>(const std::byte*, std::size_t)>
    {
        return std::function<std::optional<std::vector<std::byte>>(const std::byte*, std::size_t)>(
            DotDnsAnswerResponder{std::make_shared<std::vector<std::uint8_t>>()});
    }

    /** @brief 复用 TLS 测试器的 HTTP 累积结果，并将查询正文转换为合法 NODATA 应答。 */
    struct DohDnsAnswerResponder final
    {
        /** @brief 累积 HTTP 输入并生成原始应答的函数对象。 */
        std::function<std::optional<std::vector<std::byte>>(const std::byte*, std::size_t)> EchoResponder;
        /** @brief 构造 DoH 应答时使用的状态行。 */
        std::string StatusLine;

        /**
         * @brief 将累积的 HTTP 查询正文转换为 DNS 应答。
         * @param Data 调用期间借用的输入字节。
         * @param Length 输入字节数。
         * @return 输入尚未完成时为空值；完成时返回应答，报文无效时返回空序列。
         */
        auto operator()(const std::byte* Data, const std::size_t Length)
            -> std::optional<std::vector<std::byte>>
        {
            auto EchoReply = EchoResponder(Data, Length);
            if (!EchoReply)
            {
                return std::nullopt;
            }
            const auto* ReplyText = reinterpret_cast<const char*>(EchoReply->data());
            const auto ReplyTextSize = EchoReply->size();
            const auto HeaderEnd = std::string_view(ReplyText, ReplyTextSize).find("\r\n\r\n");
            if (HeaderEnd == std::string_view::npos)
            {
                return std::vector<std::byte>{};
            }
            const auto BodyStart = HeaderEnd + 4;
            const auto BodyBytes = ReplyTextSize - BodyStart;
            const auto Query = std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(EchoReply->data() + BodyStart), BodyBytes);
            const auto DnsResponse = BuildDnsNoDataResponse(Query);
            if (DnsResponse.empty())
            {
                return std::vector<std::byte>{};
            }
            auto Headers = StatusLine + "\r\nContent-Type: application/dns-message\r\nContent-Length: ";
            Headers += std::to_string(DnsResponse.size());
            Headers += "\r\n\r\n";
            std::vector<std::byte> Output;
            Output.reserve(Headers.size() + DnsResponse.size());
            for (const auto Character : Headers)
            {
                Output.push_back(static_cast<std::byte>(Character));
            }
            for (const auto Byte : DnsResponse)
            {
                Output.push_back(static_cast<std::byte>(Byte));
            }
            return Output;
        }
    };

    /**
     * @brief 创建带指定 HTTP 状态行的 DoH 应答器。
     * @param StatusLine 调用期间借用并复制的状态行。
     * @return 按输入数据生成应答的函数对象。
     */
    [[nodiscard]] auto MakeDohDnsAnswerResponder(const std::string_view StatusLine)
        -> std::function<std::optional<std::vector<std::byte>>(const std::byte*, std::size_t)>
    {
        auto EchoResponder = Prism::Testing::Tls::MakeDohResponder(StatusLine);
        return std::function<std::optional<std::vector<std::byte>>(const std::byte*, std::size_t)>(
            DohDnsAnswerResponder{std::move(EchoResponder), std::string(StatusLine)});
    }

    /**
     * @class FakeDnsServer
     * @brief 回环模拟 DNS 服务器（UDP 必备，Truncate 行为附加 TCP）。
     * @details Close 关闭套接字；Drain 等待任务退出。
     */
    class FakeDnsServer : public std::enable_shared_from_this<FakeDnsServer>
    {
    public:
        /** @brief 指定模拟 DNS 上游的应答方式。 */
        enum class Behavior
        {
            /** @brief 返回固定 A 记录。 */
            Answer,
            /** @brief 返回合法的零应答报文。 */
            EmptyAnswer,
            /** @brief UDP 返回截断标志，TCP 返回完整应答。 */
            Truncate,
            /** @brief 收到 UDP 查询后不应答。 */
            Silent,
            /** @brief 返回 NXDOMAIN 和零条应答。 */
            NxDomain,
        };

        /**
         * @brief 创建尚未绑定端口的 DNS 测试服务端。
         * @param Ioc 驱动服务端任务的事件循环。
         * @param BehaviorValue 查询的应答方式。
         * @param Delay 应答前的等待时间，非正值不等待。
         */
        FakeDnsServer(Net::io_context& Ioc, const Behavior BehaviorValue,
            std::chrono::milliseconds Delay = std::chrono::milliseconds(0))
            : Ex_(Ioc.get_executor()), Tasks_(Ex_), QueryNotify_(Ex_, 1), Behavior_(BehaviorValue),
              Delay_(Delay), Udp_(Ioc)
        {
        }

        /** @brief 绑定端口并启动 UDP 循环；Truncate 行为同时启动 TCP accept 循环。 */
        auto Start()
            -> void
        {
            boost::system::error_code LastError;
            bool Bound = false;
            constexpr std::uint16_t FirstPort = 20000U;
            constexpr std::size_t Attempts = 10000U;
            for (std::size_t Attempt = 0; Attempt < Attempts && !Bound; ++Attempt)
            {
                const auto CandidatePort = static_cast<std::uint16_t>(FirstPort + Attempt);
                Bound = Prism::Testing::PortReservation::Instance().TryAcquire(CandidatePort,
                    [this, CandidatePort, &LastError] { return TryBindPort(CandidatePort, LastError); });
            }
            if (!Bound)
            {
                throw boost::system::system_error(LastError, "bind DNS UDP and optional TCP endpoint");
            }
            Port_ = Udp_.local_endpoint().port();
            Addr_ = Udp_.local_endpoint().address().to_string();
            auto Self = shared_from_this();
            Tasks_.Spawn(Self, Self->UdpLoop());
            if (Behavior_ == Behavior::Truncate)
            {
                Tasks_.Spawn(Self, Self->AcceptLoop());
            }
        }

        /**
         * @brief 查询已记录的监听端口。
         * @return Start 后记录的端口；启动前为零。
         */
        [[nodiscard]] auto Port() const
            -> std::uint16_t
        {
            return Port_;
        }

        /**
         * @brief 查询用于断言响应来源的地址。
         * @return 借用的地址字符串；有效期不超过本对象。
         */
        [[nodiscard]] auto Addr() const
            -> const std::string&
        {
            return Addr_;
        }

        /**
         * @brief 构造对应的 Upstream 服务器配置。
         * @return 包含已记录地址和端口的配置。
         */
        [[nodiscard]] auto MakeConfig() const
            -> Server
        {
            Server ServerConfig;
            ServerConfig.Address = Addr_;
            ServerConfig.Port = Port_;
            return ServerConfig;
        }

        /**
         * @brief 查询已经到达的 UDP 消息数。
         * @return 长度至少为 DNS 头大小的已接收消息数。
         */
        [[nodiscard]] auto QueryCount() const noexcept
            -> std::size_t
        {
            return QueryCount_;
        }

        /**
         * @brief 等待 UDP 查询抵达的通知。
         * @return 接收到通知后完成；等待失败时抛出异常。
         */
        auto WaitForQuery()
            -> Net::awaitable<void>
        {
            (void)co_await QueryNotify_.async_receive(Net::use_awaitable);
        }

        /** @brief 关闭 UDP/TCP 监听端点及所有已接受连接，唤醒挂起的循环。 */
        auto Close()
            -> void
        {
            Stopped_ = true;
            boost::system::error_code ErrorCode;
            Udp_.close(ErrorCode);
            if (Acceptor_)
            {
                Acceptor_->close(ErrorCode);
            }
            for (auto& Connection : Conns_)
            {
                Connection->close(ErrorCode);
            }
        }

        /**
         * @brief 等待 UDP、TCP accept 与已接受连接的任务退出。
         * @return 活动任务结束后完成；任务或等待异常向调用方传播。
         * @details 调用前关闭监听端点和活动连接。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<void>
        {
            co_await Tasks_.Drain();
        }

    private:
        /**
         * @brief 在租约回调内探测并绑定 UDP 与可选 TCP 监听端口。
         * @param CandidatePort 待探测绑定的本机端口号。
         * @param LastError 绑定失败时写入的错误码。
         * @return 全部监听端点绑定成功时返回 true，失败时关闭并清理后返回 false。
         */
        [[nodiscard]] auto TryBindPort(const std::uint16_t CandidatePort,
            boost::system::error_code& LastError)
            -> bool
        {
            const auto Loopback = Net::ip::make_address("127.0.0.1");
            boost::system::error_code ErrorCode;
            Udp_.close();
            Udp_.open(udp::v4(), ErrorCode);
            if (!ErrorCode)
            {
                Udp_.bind(udp::endpoint(Loopback, CandidatePort), ErrorCode);
            }
            if (ErrorCode)
            {
                LastError = ErrorCode;
                return false;
            }
            if (Behavior_ != Behavior::Truncate)
            {
                return true;
            }
            tcp::acceptor Candidate(Ex_);
            ErrorCode.clear();
            Candidate.open(tcp::v4(), ErrorCode);
            if (!ErrorCode)
            {
                Candidate.bind(tcp::endpoint(Loopback, CandidatePort), ErrorCode);
            }
            if (!ErrorCode)
            {
                Candidate.listen(Net::socket_base::max_listen_connections, ErrorCode);
            }
            if (ErrorCode)
            {
                LastError = ErrorCode;
                boost::system::error_code CloseError;
                Udp_.close(CloseError);
                return false;
            }
            Acceptor_.emplace(std::move(Candidate));
            return true;
        }

        /**
         * @brief 计算查询报文中问题段的结束偏移。
         * @param Query 调用期间借用的查询报文。
         * @return 跳过 QNAME、QTYPE 和 QCLASS 后的偏移，可能超过报文长度。
         */
        [[nodiscard]] static auto QuestionEnd(std::span<const std::uint8_t> Query)
            -> std::size_t
        {
            std::size_t Offset = 12;
            while (Offset < Query.size() && Query[Offset] != 0)
            {
                Offset += static_cast<std::size_t>(Query[Offset]) + 1;
            }
            return Offset + 5;
        }

        /**
         * @brief 回显问题段并按配置构造 DNS 应答。
         * @param Query 调用期间借用的查询报文。
         * @param Truncate 为 true 时设置截断标记且不加入地址记录。
         * @return 构造的应答；问题段不完整时返回空序列。
         */
        [[nodiscard]] auto BuildResponse(std::span<const std::uint8_t> Query, const bool Truncate) const
            -> std::vector<std::uint8_t>
        {
            const auto QuestionEndOffset = QuestionEnd(Query);
            if (QuestionEndOffset > Query.size())
            {
                return {};
            }
            std::vector<std::uint8_t> Output;
            const bool Nx = Behavior_ == Behavior::NxDomain;
            const bool Full = !Truncate && Behavior_ != Behavior::EmptyAnswer && !Nx;
            PutU16(Output, static_cast<std::uint16_t>((Query[0] << 8) | Query[1]));
            // QR|RD|RA（可附加 TC 或 NXDOMAIN Rcode）。
            std::uint16_t Flags = 0x8180u;
            if (Truncate)
            {
                Flags |= 0x0200u;
            }
            if (Nx)
            {
                Flags |= 0x0003u;
            }
            PutU16(Output, Flags);
            PutU16(Output, 1); // qdcount
            std::uint16_t AnswerCount = 0;
            if (Full)
            {
                AnswerCount = 1;
            }
            PutU16(Output, AnswerCount); // ancount
            PutU16(Output, 0);
            PutU16(Output, 0);
            Output.insert(Output.end(), Query.begin() + 12,
                Query.begin() + static_cast<std::ptrdiff_t>(QuestionEndOffset));
            if (Full)
            {
                PutU16(Output, 0xC00Cu); // 压缩指针指向问题段名字
                PutU16(Output, 1);       // type A
                PutU16(Output, 1);       // class IN
                PutU32Ttl(Output);
                PutU16(Output, 4); // rdlength
                Output.insert(Output.end(), {1, 2, 3, 4});
            }
            return Output;
        }

        /**
         * @brief 按网络字节序追加固定 60 秒的 TTL。
         * @param[in,out] Output 接收字节的缓冲。
         */
        auto PutU32Ttl(std::vector<std::uint8_t>& Output) const
            -> void
        {
            Output.push_back(0);
            Output.push_back(0);
            Output.push_back(0);
            Output.push_back(60);
        }

        /**
         * @brief 按配置模拟上游应答延迟。
         * @return 等待延迟结束；计时等待失败时抛出异常。
         */
        auto MaybeDelay()
            -> Net::awaitable<void>
        {
            if (Delay_.count() > 0)
            {
                Net::steady_timer Timer(Ex_);
                Timer.expires_after(Delay_);
                co_await Timer.async_wait(Net::use_awaitable);
            }
        }

        /**
         * @brief 接收 UDP 查询并按配置发送应答。
         * @return 接收失败、停止或收到过短报文时结束。
         */
        auto UdpLoop()
            -> Net::awaitable<void>
        {
            std::vector<std::uint8_t> Buffer(4096);
            udp::endpoint Sender;
            for (;;)
            {
                boost::system::error_code ErrorCode;
                const auto ByteCount = co_await Udp_.async_receive_from(Net::buffer(Buffer), Sender,
                    Net::redirect_error(Net::use_awaitable, ErrorCode));
                if (ErrorCode || Stopped_ || ByteCount < 12)
                {
                    co_return;
                }
                ++QueryCount_;
                (void)QueryNotify_.try_send(boost::system::error_code{});
                const bool Truncate = Behavior_ == Behavior::Truncate;
                if (Behavior_ == Behavior::Silent)
                {
                    continue;
                }
                co_await MaybeDelay();
                if (Stopped_)
                {
                    co_return;
                }
                auto Response = BuildResponse({Buffer.data(), ByteCount}, Truncate);
                if (Response.empty())
                {
                    continue;
                }
                (void)co_await Udp_.async_send_to(Net::buffer(Response), Sender,
                    Net::redirect_error(Net::use_awaitable, ErrorCode));
            }
        }

        /**
         * @brief 接受 TCP 连接并启动各自的查询任务。
         * @return 接受失败或服务端停止时结束。
         */
        auto AcceptLoop()
            -> Net::awaitable<void>
        {
            for (;;)
            {
                boost::system::error_code ErrorCode;
                auto Socket = std::make_shared<tcp::socket>(
                    co_await Acceptor_->async_accept(Net::redirect_error(Net::use_awaitable, ErrorCode)));
                if (ErrorCode || Stopped_)
                {
                    co_return;
                }
                Conns_.push_back(Socket);
                auto Self = shared_from_this();
                Tasks_.Spawn(Self, Self->TcpConn(Socket));
            }
        }

        /**
         * @brief 接收 TCP DNS 帧并发送带长度前缀的应答。
         * @param Socket 按值持有的连接套接字。
         * @return 读取失败或服务端停止时结束。
         */
        auto TcpConn(std::shared_ptr<tcp::socket> Socket)
            -> Net::awaitable<void>
        {
            for (;;)
            {
                std::array<std::uint8_t, 2> LengthBuffer{};
                boost::system::error_code ErrorCode;
                co_await Net::async_read(*Socket, Net::buffer(LengthBuffer),
                    Net::redirect_error(Net::use_awaitable, ErrorCode));
                if (ErrorCode || Stopped_)
                {
                    co_return;
                }
                const auto Len = static_cast<std::size_t>((LengthBuffer[0] << 8) | LengthBuffer[1]);
                std::vector<std::uint8_t> Body(Len);
                co_await Net::async_read(*Socket, Net::buffer(Body),
                    Net::redirect_error(Net::use_awaitable, ErrorCode));
                if (ErrorCode || Stopped_)
                {
                    co_return;
                }
                co_await MaybeDelay();
                auto Response = BuildResponse(Body, false);
                std::vector<std::uint8_t> Frame;
                PutU16(Frame, static_cast<std::uint16_t>(Response.size()));
                Frame.insert(Frame.end(), Response.begin(), Response.end());
                (void)co_await Net::async_write(*Socket, Net::buffer(Frame),
                    Net::redirect_error(Net::use_awaitable, ErrorCode));
            }
        }

        /** @brief 驱动服务器任务的执行器。 */
        Net::any_io_executor Ex_;
        /** @brief 持有并汇合 UDP、TCP 接受及连接任务。 */
        DnsServerTaskGroup Tasks_;
        /** @brief 用于通知查询到达的通道。 */
        Net::experimental::channel<void(boost::system::error_code)> QueryNotify_;
        /** @brief 查询应答方式。 */
        Behavior Behavior_;
        /** @brief 应答前模拟的延迟。 */
        std::chrono::milliseconds Delay_;
        /** @brief 接收查询的 UDP 套接字。 */
        udp::socket Udp_;
        /** @brief Truncate 模式下使用的 TCP 监听器。 */
        std::optional<tcp::acceptor> Acceptor_;
        /** @brief 已接受并由关闭流程管理的 TCP 连接。 */
        std::vector<std::shared_ptr<tcp::socket>> Conns_;
        /** @brief 已接收的有效长度 UDP 消息数。 */
        std::size_t QueryCount_{0};
        /** @brief 启动时记录的监听端口。 */
        std::uint16_t Port_{0};
        /** @brief 启动时记录的监听地址。 */
        std::string Addr_;
        /** @brief 是否已请求停止服务端。 */
        bool Stopped_{false};
    };

    /** @brief 保存上游查询取消场景的客户端、服务器和观察结果。 */
    struct CancellationScenario final
    {
        /** @brief 查询期间持有的上游客户端。 */
        std::shared_ptr<Upstream> Client;
        /** @brief 场景使用的第一个 DNS 服务端。 */
        std::shared_ptr<FakeDnsServer> First;
        /** @brief 场景使用的第二个 DNS 服务端。 */
        std::shared_ptr<FakeDnsServer> Second;
        /** @brief 用于检查上游所有者是否已释放的弱引用。 */
        std::weak_ptr<Upstream> WeakOwner;
        /** @brief 接收解析异常的借用输出。 */
        std::exception_ptr* Failure;
        /** @brief 记录异常是否表示取消的借用输出。 */
        bool* OperationAborted;
        /** @brief 记录上游所有者是否已释放的借用输出。 */
        bool* OwnerExpired;
        /** @brief 记录服务端排空完成的借用输出。 */
        bool* Returned;
        /** @brief 记录解析是否正常完成的借用输出。 */
        bool* CompletedNormally;
    };

    /**
     * @brief 执行上游解析取消场景并排空两个服务端。
     * @param Scenario 按值持有的场景；借用输出须保持有效至协程结束。
     * @return 解析处理和服务端排空结束后完成。
     */
    auto RunCancellationScenario(CancellationScenario Scenario)
        -> Net::awaitable<void>
    {
        try
        {
            (void)co_await Scenario.Client->Resolve("caller-cancel.example.com", QType::A);
            *Scenario.CompletedNormally = true;
        }
        catch (...)
        {
            *Scenario.Failure = std::current_exception();
            try
            {
                std::rethrow_exception(*Scenario.Failure);
            }
            catch (const boost::system::system_error& Error)
            {
                EXPECT_EQ(Error.code(), Net::experimental::error::channel_cancelled);
                *Scenario.OperationAborted = Error.code() == Net::experimental::error::channel_cancelled;
            }
            catch (const std::system_error& Error)
            {
                *Scenario.OperationAborted =
                    Error.code() == std::make_error_code(std::errc::operation_canceled);
            }
            catch (...)
            {
            }
        }
        Scenario.Client.reset();
        *Scenario.OwnerExpired = Scenario.WeakOwner.expired();
        Scenario.First->Close();
        Scenario.Second->Close();
        co_await Scenario.First->Drain();
        co_await Scenario.Second->Drain();
        *Scenario.Returned = true;
        co_return;
    }

    /** @brief 持有取消触发前需要观察的 DNS 服务器和取消信号。 */
    struct CancellationTrigger final
    {
        /** @brief 等待查询的第一个 DNS 服务端。 */
        std::shared_ptr<FakeDnsServer> First;
        /** @brief 等待查询的第二个 DNS 服务端。 */
        std::shared_ptr<FakeDnsServer> Second;
        /** @brief 两个查询均到达后触发的取消信号。 */
        std::shared_ptr<Net::cancellation_signal> Cancellation;
    };

    /**
     * @brief 等待两个服务端各收到查询后发出取消。
     * @param Trigger 按值持有的服务端和取消信号。
     * @return 两次通知和取消发送完成后结束。
     */
    auto RunCancelTrigger(CancellationTrigger Trigger)
        -> Net::awaitable<void>
    {
        co_await Trigger.First->WaitForQuery();
        co_await Trigger.Second->WaitForQuery();
        Trigger.Cancellation->emit(Net::cancellation_type::all);
        co_return;
    }

} // namespace
