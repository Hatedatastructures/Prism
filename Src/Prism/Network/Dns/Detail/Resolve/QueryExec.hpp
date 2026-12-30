/**
 * @file QueryExec.hpp
 * @brief DNS 单上游传输查询与超时竞速 owner。
 * @note 端点解析、建连与收发共用一次尝试的绝对截止时刻。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Network/Dns/Config.hpp>
#include <Prism/Network/Dns/Detail/Deadline.hpp>
#include <Prism/Network/Dns/Detail/Message/Wire.hpp>
#include <Prism/Network/Dns/Detail/Resolve/Exchange.hpp>
#include <Prism/Network/Dns/Detail/Resolve/Fallback.hpp>
#include <Prism/Network/Dns/Detail/Upstream/PacketLink.hpp>
#include <Prism/Network/Dns/Detail/Upstream/TcpLink.hpp>
#include <Prism/Network/Dns/Detail/Upstream/TlsLink.hpp>
#include <Prism/Network/Dns/Message/Answer.hpp>
#include <Prism/Network/Dns/Upstream/ConnPool.hpp>
#include <Prism/Network/Dns/Upstream/Doh.hpp>
#include <Prism/Network/Dns/Upstream/Transport.hpp>
#include <Prism/Network/Dns/Upstream/Types.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

namespace Prism::Network::Dns::Detail
{

    namespace Net = boost::asio;
    namespace Ssl = Net::ssl;

    /** @brief 单 executor 内解析并缓存 DNS 上游 TCP 端点。 */
    class EndpointResolver final
    {
    public:
        /**
         * @brief 创建绑定指定执行域的端点解析器。
         * @param Executor 驱动解析操作的执行域。
         */
        explicit EndpointResolver(Net::any_io_executor Executor) : Ex_(std::move(Executor))
        {
        }

        /**
         * @brief 解析并缓存 DNS 上游的 TCP 端点。
         * @param Host 要解析的主机名或地址。
         * @param Port 上游 TCP 端口。
         * @param[out] Error 缓存未命中时的解析错误；缓存命中时保持不变。
         * @return 等待解析或缓存命中；成功返回端点，解析失败或结果为空时返回空端点。
         */
        [[nodiscard]] auto Resolve(const std::string_view Host, const std::uint16_t Port,
            boost::system::error_code& Error)
            -> Net::awaitable<Net::ip::tcp::endpoint>;

        /**
         * @brief 驱逐指定上游端点的缓存条目（连接失败时调用）。
         * @param Host 上游主机名或字面量。
         * @param Port 上游端口。
         */
        auto Evict(std::string_view Host, std::uint16_t Port)
            -> void;

    private:
        /** @brief 带过期时间戳的已解析上游端点缓存项。 */
        struct CachedEndpoint final
        {
            /** @brief 已解析的 TCP 端点。 */
            Net::ip::tcp::endpoint Endpoint{};
            /** @brief 缓存过期时刻。 */
            std::chrono::steady_clock::time_point ExpiresAt{};
        };

        /** @brief 驱动解析操作的执行域。 */
        Net::any_io_executor Ex_;
        /** @brief 按主机和端口缓存带 TTL 的已解析端点。 */
        std::unordered_map<std::string, CachedEndpoint> EndpointCache_;
    };

    /**
     * @struct QueryOpts
     * @brief 单上游传输查询 owner 的冻结预算：连接池上限与默认超时
     */
    struct QueryOpts
    {
        /** @brief 每服务器最大闲置连接数；零表示禁用连接池。 */
        std::size_t MaxConnsPerServer{4};
        /** @brief 每个协议连接池的闲置连接总数上限。 */
        std::size_t MaxIdleConnsPerPool{64};
        /** @brief 未配置服务器独立超时时使用的默认查询超时。 */
        std::chrono::milliseconds DefaultTimeout{4000};
    };

    /** @brief DNS 连接池闲置连接存活时长（10s 缩短公网 NAT 半开窗口）。 */
    inline constexpr std::chrono::milliseconds PoolIdleTtl{10000};

    /**
     * @brief 从 owner 预算生成单个协议连接池预算
     * @param Options owner 冻结预算
     * @param IdleTtl 闲置存活时长
     * @return 连接池预算
     */
    [[nodiscard]] inline auto MakePoolOptions(const QueryOpts& Options,
        const std::chrono::milliseconds IdleTtl)
        -> ConnPoolOptions
    {
        ConnPoolOptions PoolOptions;
        PoolOptions.MaxPerServer = Options.MaxConnsPerServer;
        PoolOptions.MaxTotal = Options.MaxIdleConnsPerPool;
        PoolOptions.IdleTtl = IdleTtl;
        return PoolOptions;
    }

    /**
     * @class QueryExec
     * @brief 一个 DNS 上游的传输查询 owner
     * @note 非线程安全，所有操作应在同一 io_context 内执行。
     */
    class QueryExec
    {
    public:
        /** @brief 单执行器最大并发上游查询数，防止突发缓存未命中耗尽系统临时端口或内核缓冲。 */
        static constexpr std::size_t MaxConcurrentQueries{256U};

        /**
         * @brief 创建单个 DNS 上游的传输查询 owner。
         * @param Executor 驱动解析、建连和收发的执行域。
         * @param Options 连接池上限和默认查询超时。
         */
        explicit QueryExec(Net::any_io_executor Executor, const QueryOpts Options)
            : Ex_(std::move(Executor)), Endpoint_(Ex_), Timeout_(Options.DefaultTimeout),
              TcpPool_(MakePoolOptions(Options, PoolIdleTtl)),
              TlsPool_(MakePoolOptions(Options, PoolIdleTtl)),
              DohPool_(MakePoolOptions(Options, PoolIdleTtl)),
              Pool_(Prism::Memory::BytePoolOptions{.BlockCount = 128}),
              QueryGate_(Ex_, MaxConcurrentQueries)
        {
            for (std::size_t Index = 0; Index < MaxConcurrentQueries; ++Index)
            {
                (void)QueryGate_.try_send(boost::system::error_code{});
            }
        }

        /**
         * @brief 更新默认查询超时
         * @param Timeout 新的默认超时时长
         */
        auto SetTimeout(const std::chrono::milliseconds Timeout)
            -> void
        {
            Timeout_ = Timeout;
        }

        /**
         * @brief 计算上游本次查询的有效超时
         * @param ServerConfig 上游配置
         * @return Server 独立超时优先，否则返回默认超时
         */
        [[nodiscard]] auto TimeoutFor(const Server& ServerConfig) const
            -> std::chrono::milliseconds
        {
            if (ServerConfig.TimeoutMs > 0)
            {
                return std::chrono::milliseconds(ServerConfig.TimeoutMs);
            }
            return Timeout_;
        }

        /**
         * @brief 闲置连接总数
         * @return TCP、DoT、DoH 三个连接池中的闲置连接数总和
         */
        [[nodiscard]] auto IdleConnCount() const
            -> std::size_t
        {
            return TcpPool_.IdleCount() + TlsPool_.IdleCount() + DohPool_.IdleCount();
        }

        /**
         * @brief 清理全部过期闲置连接
         * @return 清理数量
         */
        auto ClearIdleConns()
            -> std::size_t
        {
            return TcpPool_.ClearExpired() + TlsPool_.ClearExpired() + DohPool_.ClearExpired();
        }

        /**
         * @brief 执行一个上游的 DNS 查询
         * @param ServerConfig 上游服务器配置
         * @param Wire 已构建查询报文（只借用到本次尝试完成）
         * @param Identity 当前 query 拥有身份；ID、type、class 与 wire 同源
         * @return 等待后返回经报文校验和 RCODE 处理的结果；超时竞速返回 Timeout。
         * @note 解析、建连和收发共享绝对 deadline，外部取消不会被伪装成超时。
         */
        [[nodiscard]] auto Query(const Server& ServerConfig, const std::span<const std::uint8_t> Wire,
            const QueryKey& Identity)
            -> Net::awaitable<QueryResult>
        {
            const auto Deadline = TryExpiry::FromBudget(TimeoutFor(ServerConfig));
            co_return co_await RaceDeadline(
                QueryAttempt(AttemptRequest{ServerConfig, Wire, Identity, Deadline}), Deadline);
        }

    private:
        /**
         * @brief 生成上游连接池的查找键。
         * @param ServerConfig 上游服务器配置。
         * @return 包含地址、端口、主机名、路径和证书策略的键。
         */
        [[nodiscard]] static auto PoolKey(const Server& ServerConfig)
            -> std::string
        {
            std::string Key = ServerConfig.Address + '|' + std::to_string(ServerConfig.Port) + '|' +
                ServerConfig.Hostname + '|' + ServerConfig.HttpPath + '|';
            if (ServerConfig.SkipCertCheck)
            {
                Key += '1';
            }
            else
            {
                Key += '0';
            }
            return Key;
        }

        /**
         * @brief 以绝对 deadline 对一次尝试做超时竞速
         * @param Task 尝试协程（解析、建连、收发）
         * @param Deadline 本次尝试的绝对截止时刻
         * @return 尝试结果；到期取消尝试并返回 Error=Timeout 的占位结果
         */
        [[nodiscard]] auto RaceDeadline(Net::awaitable<QueryResult> Task, const TryExpiry Deadline)
            -> Net::awaitable<QueryResult>
        {
            using Net::experimental::awaitable_operators::operator||;

            Net::steady_timer Timer(Ex_);
            Timer.expires_at(Deadline.At());
            auto Outcome = co_await (std::move(Task) || Timer.async_wait(Net::use_awaitable));
            if (Outcome.index() == 1)
            {
                QueryResult TimedOut;
                TimedOut.Error = Prism::Fault::Failure{Prism::Fault::Code::Timeout, {}};
                co_return TimedOut;
            }
            co_return std::move(std::get<0>(Outcome));
        }

        /**
         * @brief 按上游协议分派一次受并发额度保护的尝试。
         * @param Request 借用输入与共享绝对 deadline。
         * @return 查询结果。
         */
        [[nodiscard]] auto QueryAttempt(AttemptRequest Request)
            -> Net::awaitable<QueryResult>
        {
            boost::system::error_code GateError;
            co_await QueryGate_.async_receive(Net::redirect_error(Net::use_awaitable, GateError));
            if (GateError)
            {
                co_return FailResult(Request.ServerConfig.Address, GateError);
            }
            struct QueryPermitRelease final
            {
                Net::experimental::channel<void(boost::system::error_code)>& Gate;

                ~QueryPermitRelease() noexcept
                {
                    (void)Gate.try_send(boost::system::error_code{});
                }
            } PermitGuard{QueryGate_};

            switch (Request.ServerConfig.Proto)
            {
            case Protocol::Tcp:
                co_return co_await QueryTcp(Request);
            case Protocol::Tls:
                co_return co_await QueryTls(Request);
            case Protocol::Https:
                co_return co_await QueryHttps(Request);
            case Protocol::Udp:
                break;
            }
            co_return co_await QueryUdp(Request);
        }

        /**
         * @brief 构造已建连的 TCP 传输
         * @param EndpointValue 已解析的 TCP 端点
         * @param ServerValue 上游配置
         * @param Deadline 本次尝试的绝对截止时刻
         * @return 已连接的 TCP 传输或错误
         */
        [[nodiscard]] auto MakeTcp(const Net::ip::tcp::endpoint& EndpointValue, const Server& ServerValue,
            const TryExpiry Deadline)
            -> Net::awaitable<EcResult<std::shared_ptr<TcpLink>>>
        {
            auto Link = std::make_shared<TcpLink>(Ex_);
            if (auto ErrorCode = co_await Link->Connect(EndpointValue, ServerValue, Deadline))
            {
                Link->Close();
                Endpoint_.Evict(ServerValue.Address, ServerValue.Port);
                co_return std::unexpected(ErrorCode);
            }
            co_return Link;
        }

        /**
         * @brief 构造已建连的 DoT 传输
         * @param EndpointValue 已解析的 TCP 端点
         * @param ServerValue 上游配置
         * @param Deadline 本次尝试的绝对截止时刻
         * @return 已连接的 TLS 传输或错误
         */
        [[nodiscard]] auto MakeTls(const Net::ip::tcp::endpoint& EndpointValue, const Server& ServerValue,
            const TryExpiry Deadline)
            -> Net::awaitable<EcResult<std::shared_ptr<TlsLink>>>
        {
            auto Link = std::make_shared<TlsLink>(Ex_, GetSslContext(ServerValue));
            if (auto ErrorCode = co_await Link->Connect(EndpointValue, ServerValue, Deadline))
            {
                Link->Close();
                Endpoint_.Evict(ServerValue.Address, ServerValue.Port);
                co_return std::unexpected(ErrorCode);
            }
            co_return Link;
        }

        /**
         * @brief 构造已建连的 DoH 传输
         * @param EndpointValue 已解析的 TCP 端点
         * @param ServerValue 上游配置
         * @param Deadline 本次尝试的绝对截止时刻
         * @return 已连接的 DoH 传输或错误
         */
        [[nodiscard]] auto MakeDoh(const Net::ip::tcp::endpoint& EndpointValue, const Server& ServerValue,
            const TryExpiry Deadline)
            -> Net::awaitable<EcResult<std::shared_ptr<Doh>>>
        {
            DohOptions Options;
            Options.Executor = Ex_;
            Options.Context = GetSslContext(ServerValue);
            Options.HttpPath = ServerValue.HttpPath;
            if (ServerValue.Hostname.empty())
            {
                Options.HostHeader = ServerValue.Address;
            }
            else
            {
                Options.HostHeader = ServerValue.Hostname;
            }
            auto Link = std::make_shared<Doh>(std::move(Options));
            if (auto ErrorCode = co_await Link->Connect(EndpointValue, ServerValue, Deadline))
            {
                Link->Close();
                Endpoint_.Evict(ServerValue.Address, ServerValue.Port);
                co_return std::unexpected(ErrorCode);
            }
            co_return Link;
        }

        /**
         * @brief UDP 查询，TC 截断时回退 TCP（同一 deadline 内）
         * @param Request 借用输入与共享绝对 deadline
         * @return 查询结果
         */
        [[nodiscard]] auto QueryUdp(const AttemptRequest& Request)
            -> Net::awaitable<QueryResult>
        {
            const auto& ServerConfig = Request.ServerConfig;
            const auto Start = std::chrono::steady_clock::now();
            boost::system::error_code ErrorCode;
            auto EndpointValue =
                co_await Endpoint_.Resolve(ServerConfig.Address, ServerConfig.Port, ErrorCode);
            if (!ErrorCode)
            {
                const Net::ip::udp::endpoint UdpEndpoint(EndpointValue.address(), ServerConfig.Port);
                UdpLink Udp(Ex_);
                ErrorCode = co_await Udp.Connect(UdpEndpoint, ServerConfig, Request.Deadline);
                if (!ErrorCode)
                {
                    if (auto SendError = co_await Udp.Send(Request.Wire, Request.Deadline))
                    {
                        ErrorCode = SendError;
                    }
                    else if (auto Received = co_await Udp.Receive(Request.Deadline))
                    {
                        auto Scan = CheckScan(*Received, Request.Identity);
                        if (Scan)
                        {
                            if (Scan->Truncated)
                            {
                                co_return co_await QueryTcp(Request);
                            }
                            co_return BuildCheckedResult(std::move(*Scan), ServerConfig.Address, Start);
                        }
                        ErrorCode = make_error_code(Error::BadMessage);
                    }
                    else
                    {
                        ErrorCode = Received.error();
                    }
                }
            }
            if (!ErrorCode)
            {
                ErrorCode = make_error_code(Error::IoError);
            }
            co_return FailResult(ServerConfig.Address, ErrorCode);
        }

        /**
         * @brief TCP 查询，使用两字节长度前缀和连接池
         * @param Request 借用输入与共享绝对 deadline
         * @return 查询结果
         */
        [[nodiscard]] auto QueryTcp(const AttemptRequest& Request)
            -> Net::awaitable<QueryResult>
        {
            const auto& ServerConfig = Request.ServerConfig;
            const auto Start = std::chrono::steady_clock::now();
            boost::system::error_code ErrorCode;
            auto EndpointValue =
                co_await Endpoint_.Resolve(ServerConfig.Address, ServerConfig.Port, ErrorCode);
            if (!ErrorCode)
            {
                auto Received = co_await ExchangePooled(
                    PooledExchangeRequest<TcpLink>{TcpPool_, PoolKey(ServerConfig), EndpointValue,
                        ServerConfig, Request.Wire, CheckedAnswerRequest{Request.Identity, Pool_},
                        Request.Deadline},
                    [&](const Net::ip::tcp::endpoint& EndpointValue2, const Server& ServerValue)
                    { return MakeTcp(EndpointValue2, ServerValue, Request.Deadline); });
                if (!Received)
                {
                    ErrorCode = Received.error();
                }
                else
                {
                    co_return BuildCheckedResult(std::move(*Received), ServerConfig.Address, Start);
                }
            }
            if (!ErrorCode)
            {
                ErrorCode = make_error_code(Error::IoError);
            }
            co_return FailResult(ServerConfig.Address, ErrorCode);
        }

        /**
         * @brief DoT 查询，使用 TLS 承载 TCP 帧和连接池
         * @param Request 借用输入与共享绝对 deadline
         * @return 查询结果
         */
        [[nodiscard]] auto QueryTls(const AttemptRequest& Request)
            -> Net::awaitable<QueryResult>
        {
            const auto& ServerConfig = Request.ServerConfig;
            const auto Start = std::chrono::steady_clock::now();
            boost::system::error_code ErrorCode;
            auto EndpointValue =
                co_await Endpoint_.Resolve(ServerConfig.Address, ServerConfig.Port, ErrorCode);
            if (!ErrorCode)
            {
                auto Received = co_await ExchangePooled(
                    PooledExchangeRequest<TlsLink>{TlsPool_, PoolKey(ServerConfig), EndpointValue,
                        ServerConfig, Request.Wire, CheckedAnswerRequest{Request.Identity, Pool_},
                        Request.Deadline},
                    [&](const Net::ip::tcp::endpoint& EndpointValue2, const Server& ServerValue)
                    { return MakeTls(EndpointValue2, ServerValue, Request.Deadline); });
                if (!Received)
                {
                    ErrorCode = Received.error();
                }
                else
                {
                    co_return BuildCheckedResult(std::move(*Received), ServerConfig.Address, Start);
                }
            }
            if (!ErrorCode)
            {
                ErrorCode = make_error_code(Error::IoError);
            }
            co_return FailResult(ServerConfig.Address, ErrorCode);
        }

        /**
         * @brief DoH 查询，使用 HTTP POST 和连接池
         * @param Request 借用输入与共享绝对 deadline
         * @return 查询结果
         */
        [[nodiscard]] auto QueryHttps(const AttemptRequest& Request)
            -> Net::awaitable<QueryResult>
        {
            const auto& ServerConfig = Request.ServerConfig;
            const auto Start = std::chrono::steady_clock::now();
            boost::system::error_code ErrorCode;
            auto EndpointValue =
                co_await Endpoint_.Resolve(ServerConfig.Address, ServerConfig.Port, ErrorCode);
            if (!ErrorCode)
            {
                auto Received = co_await ExchangePooled(
                    PooledExchangeRequest<Doh>{DohPool_, PoolKey(ServerConfig), EndpointValue, ServerConfig,
                        Request.Wire, CheckedAnswerRequest{Request.Identity, Pool_}, Request.Deadline},
                    [&](const Net::ip::tcp::endpoint& EndpointValue2, const Server& ServerValue)
                    { return MakeDoh(EndpointValue2, ServerValue, Request.Deadline); });
                if (!Received)
                {
                    ErrorCode = Received.error();
                }
                else
                {
                    co_return BuildCheckedResult(std::move(*Received), ServerConfig.Address, Start);
                }
            }
            if (!ErrorCode)
            {
                ErrorCode = make_error_code(Error::IoError);
            }
            co_return FailResult(ServerConfig.Address, ErrorCode);
        }

        /**
         * @brief 校验应答属于完整当前问题
         * @param Wire 应答字节；只借用到同步返回，不保存引用
         * @param Identity 当前 query 拥有身份；ID、QR/opcode、完整 question、type/class 同次校验
         * @return 成功返回独占地址块；畸形或不关联返回 ProtocolError，池额度不足返回 ResourceUnavailable
         * @note 本操作不取消 I/O 或关闭载体。
         */
        [[nodiscard]] auto CheckScan(const std::span<const std::uint8_t> Wire, const QueryKey& Identity)
            -> std::expected<AnswerSet, Fault::Failure>
        {
            return CheckAnswers(Wire, CheckedAnswerRequest{Identity, Pool_});
        }

        /**
         * @brief 获取或创建 TLS 上下文
         * @param ServerConfig 目标服务器配置
         * @return 共享 TLS 上下文
         */
        [[nodiscard]] auto GetSslContext(const Server& ServerConfig)
            -> std::shared_ptr<Ssl::context>;

        /** @brief 驱动解析、建连和收发的执行域。 */
        Net::any_io_executor Ex_;
        /** @brief 解析并缓存当前上游端点。 */
        EndpointResolver Endpoint_;
        /** @brief 服务器未配置独立超时时使用的默认值。 */
        std::chrono::milliseconds Timeout_;
        /** @brief 按主机名和证书策略缓存共享 TLS 上下文。 */
        std::map<std::string, std::shared_ptr<Ssl::context>> SslCtxs_;
        /** @brief TCP 上游的闲置连接池。 */
        ConnPool<TcpLink> TcpPool_;
        /** @brief DoT 上游的闲置连接池。 */
        ConnPool<TlsLink> TlsPool_;
        /** @brief DoH 上游的闲置连接池。 */
        ConnPool<Doh> DohPool_;
        /** @brief 校验应答时使用的临时字节池。 */
        Prism::Memory::BytePool Pool_;
        /** @brief 限制同执行器并发在途上游查询与套接字数的令牌通道。 */
        Net::experimental::channel<void(boost::system::error_code)> QueryGate_;
    };

} // namespace Prism::Network::Dns::Detail
