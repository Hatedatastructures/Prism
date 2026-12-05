/**
 * @file AuthHelp.hpp
 * @brief 多个 Operations HTTP 测试共享的本地 listener、Bootstrap 和请求夹具。
 */
#pragma once

#include <Prism/Operations/HttpServer.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Testing::OperationsHttp
{

    namespace Net = boost::asio;
    /** @brief 测试请求使用的 TCP 类型。 */
    using Tcp = Net::ip::tcp;
    /** @brief 被测试的 Operations HTTP 服务类型。 */
    using HttpServer = Prism::Operations::HttpServer;
    /** @brief 提供测试处理函数的路由器类型。 */
    using Router = Prism::Operations::Router;

    /** @brief 保存一次测试请求收到的响应及错误。 */
    struct Exchange final
    {
        /** @brief 已读取的响应文本，读取中断时可能不完整。 */
        std::string Response;
        /** @brief 启动、请求准备、连接、写入或协程异常记录的错误。 */
        boost::system::error_code Error;
    };

    /** @brief 控制测试请求是否自动获取命令令牌。 */
    enum class TokenMode
    {
        /** @brief 无授权头的 POST 请求先尝试获取令牌。 */
        FetchForPost,
        /** @brief 保留原始请求，不自动获取令牌。 */
        Omit
    };

    /** @brief 保存一次同步测试调用的服务、请求和令牌模式。 */
    struct ExchangePlan final
    {
        /** @brief 借用的测试服务，须保持有效至同步调用返回。 */
        HttpServer& Server;
        /** @brief 按值持有的原始 HTTP 请求。 */
        std::string Request;
        /** @brief 自动获取令牌的策略。 */
        TokenMode Token{TokenMode::FetchForPost};
    };

    /** @brief 保存协程输入；服务与结果由调用方持有。 */
    struct ExchangeInput final
    {
        /** @brief 借用的服务，须保持有效至协程结束。 */
        HttpServer& Server;
        /** @brief 借用的结果存储，须保持有效至协程结束。 */
        Exchange& Result;
        /** @brief 按值持有并可原地补全的 HTTP 请求。 */
        std::string Request;
        /** @brief 自动获取令牌的策略。 */
        TokenMode Token;
    };

    /**
     * @brief 为单进程 listener 测试创建固定身份。
     * @return 固定测试身份的共享只读对象。
     * @note 需要令牌的请求仍从 Bootstrap 响应中读取。
     */
    [[nodiscard]] inline auto MakeTestBootstrap()
        -> std::shared_ptr<const Prism::Operations::BootstrapIdentity>
    {
        Prism::Operations::BootstrapIdentity::Incarnation Incarnation{};
        Prism::Operations::BootstrapIdentity::CommandToken Token{};
        for (std::size_t Index = 0; Index < Incarnation.size(); ++Index)
        {
            Incarnation[Index] = static_cast<std::uint8_t>(Index + 1U);
        }
        for (std::size_t Index = 0; Index < Token.size(); ++Index)
        {
            Token[Index] = static_cast<std::uint8_t>(0x80U + Index);
        }
        Prism::Operations::BootstrapIdentity::Options Options;
        Options.InstanceKey = "operations-test-instance";
        Options.Process = Prism::ProcessId{1};
        Options.ProcessIncarnation = std::move(Incarnation);
        Options.Token = std::move(Token);
        return std::make_shared<const Prism::Operations::BootstrapIdentity>(std::move(Options));
    }

    /**
     * @brief 构造测试 socket 使用的 authority。
     * @param Endpoint 提供地址和端口的端点。
     * @return 地址与端口；IPv6 地址带方括号。
     */
    [[nodiscard]] inline auto MakeAuthority(const Tcp::endpoint& Endpoint)
        -> std::string
    {
        auto Address = Endpoint.address().to_string();
        if (Endpoint.address().is_v6())
        {
            Address = "[" + Address + "]";
        }
        Address.append(":").append(std::to_string(Endpoint.port()));
        return Address;
    }

    /**
     * @brief 读取 HTTP 响应头及 Content-Length 指定的正文。
     * @param Socket 借用的已连接套接字，须保持有效直至协程结束。
     * @return 收集到的响应文本；读取失败或 EOF 时可能不完整。
     * @note 只在读头阶段限制 65536 字节；正文读取不另设上限。
     * @note 只识别固定大小写的 Content-Length，格式错误时可能抛出异常。
     */
    [[nodiscard]] inline auto ReadResponse(Tcp::socket& Socket)
        -> Net::awaitable<std::string>
    {
        std::array<char, 4096> Buffer{};
        std::string Response;
        while (Response.find("\r\n\r\n") == std::string::npos)
        {
            boost::system::error_code Error;
            const auto Count = co_await Socket.async_read_some(
                Net::buffer(Buffer), Net::redirect_error(Net::use_awaitable, Error));
            if (Error || Count == 0U || Response.size() + Count > 65536U)
            {
                co_return Response;
            }
            Response.append(Buffer.data(), Count);
        }
        const auto HeaderEnd = Response.find("\r\n\r\n");
        const auto LengthStart = Response.find("Content-Length:");
        if (LengthStart == std::string::npos)
        {
            co_return Response;
        }
        const auto ValueStart = Response.find_first_not_of(" \t", LengthStart + 15U);
        const auto ValueEnd = Response.find("\r\n", ValueStart);
        const auto Length =
            static_cast<std::size_t>(std::stoull(Response.substr(ValueStart, ValueEnd - ValueStart)));
        const auto BodyStart = HeaderEnd + 4U;
        while (Response.size() < BodyStart + Length)
        {
            boost::system::error_code Error;
            const auto Count = co_await Socket.async_read_some(
                Net::buffer(Buffer), Net::redirect_error(Net::use_awaitable, Error));
            if (Error || Count == 0U)
            {
                break;
            }
            Response.append(Buffer.data(), Count);
        }
        co_return Response;
    }

    /**
     * @brief 通过真实 GET Bootstrap 响应读取测试 listener 的令牌。
     * @param Endpoint 借用的服务端点，须保持有效直至协程结束。
     * @return 找到 64 字符令牌时返回其副本；连接、写入或格式检查失败时返回空值。
     * @note 响应解析异常会向调用方传播。
     */
    [[nodiscard]] inline auto ReadBootstrapToken(const Tcp::endpoint& Endpoint)
        -> Net::awaitable<std::optional<std::string>>
    {
        Tcp::socket Socket(co_await Net::this_coro::executor);
        boost::system::error_code Error;
        co_await Socket.async_connect(Endpoint, Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return std::nullopt;
        }
        const auto Request = "GET /Operations/Bootstrap HTTP/1.1\r\nHost: " + MakeAuthority(Endpoint) +
            "\r\nConnection: close\r\n\r\n";
        co_await Net::async_write(Socket, Net::buffer(Request),
                                  Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return std::nullopt;
        }
        const auto Response = co_await ReadResponse(Socket);
        constexpr std::string_view Key{"\"command_token\":\""};
        const auto Begin = Response.find(Key);
        if (Begin == std::string::npos)
        {
            co_return std::nullopt;
        }
        const auto First = Begin + Key.size();
        const auto End = Response.find('"', First);
        if (End == std::string::npos || End - First != 64U)
        {
            co_return std::nullopt;
        }
        co_return Response.substr(First, End - First);
    }

    /**
     * @brief 替换占位 Host，并按需附加 Bearer 令牌。
     * @param[in,out] Request 将原地修改的 HTTP 请求。
     * @param Endpoint 用于生成 Host 的服务端点。
     * @param Token 要追加的可选令牌。
     * @return 不需令牌或找到头结束符时返回 true，否则返回 false。
     * @note 返回 false 前仍可能已替换 Host。
     */
    [[nodiscard]] inline auto PrepareRequest(std::string& Request, const Tcp::endpoint& Endpoint,
                                             const std::optional<std::string>& Token)
        -> bool
    {
        const auto LocalHost = Request.find("Host: localhost\r\n");
        if (LocalHost != std::string::npos)
        {
            Request.replace(LocalHost, 17U, "Host: " + MakeAuthority(Endpoint) + "\r\n");
        }
        if (!Token)
        {
            return true;
        }
        const auto HeaderEnd = Request.find("\r\n\r\n");
        if (HeaderEnd == std::string::npos)
        {
            return false;
        }
        Request.insert(HeaderEnd + 2U, "Authorization: Bearer " + std::string(*Token) + "\r\n");
        return true;
    }

    /**
     * @brief 创建绑定 loopback 临时端口并带固定测试身份的服务。
     * @param RouterValue 按值接收的路由器。
     * @param Io 驱动服务的事件循环，须在服务和异步操作存活期间有效。
     * @return 使用指定路由器和测试身份的服务对象。
     */
    [[nodiscard]] inline auto MakeServer(Router RouterValue, Net::io_context& Io)
        -> HttpServer
    {
        HttpServer::Options Options{Io.get_executor(),
                                    Tcp::endpoint(Net::ip::address_v4::loopback(), 0),
                                    std::move(RouterValue),
                                    std::chrono::milliseconds{5000},
                                    std::chrono::milliseconds{5000},
                                    MakeTestBootstrap()};
        return HttpServer(Options);
    }

    /**
     * @brief 尝试启动服务并发送一条测试请求。
     * @param Input 按值保存请求；借用的服务和结果须保持有效直至协程结束。
     * @return 正常返回表示启动失败，或请求及关闭、排空尝试已结束。
     * @note 关闭和排空的结果被忽略；协程异常向完成回调传播。
     */
    inline auto RunHttpExchange(ExchangeInput Input)
        -> Net::awaitable<void>
    {
        const auto Started = co_await Input.Server.Start();
        if (!Started)
        {
            Input.Result.Error = Started.error();
            co_return;
        }
        std::optional<std::string> Token;
        if (Input.Token == TokenMode::FetchForPost && Input.Request.starts_with("POST ") &&
            Input.Request.find("Authorization:") == std::string::npos)
        {
            Token = co_await ReadBootstrapToken(*Started);
            if (!Token)
            {
                Input.Result.Error = make_error_code(boost::system::errc::permission_denied);
                (void)Input.Server.CloseAdmission();
                (void)co_await Input.Server.Drain(HttpServer::Deadline::max());
                co_return;
            }
        }
        if (!PrepareRequest(Input.Request, *Started, Token))
        {
            Input.Result.Error = make_error_code(boost::system::errc::invalid_argument);
            (void)Input.Server.CloseAdmission();
            (void)co_await Input.Server.Drain(HttpServer::Deadline::max());
            co_return;
        }
        Tcp::socket Socket(co_await Net::this_coro::executor);
        co_await Socket.async_connect(*Started, Net::redirect_error(Net::use_awaitable, Input.Result.Error));
        if (!Input.Result.Error)
        {
            co_await Net::async_write(Socket, Net::buffer(Input.Request),
                                      Net::redirect_error(Net::use_awaitable, Input.Result.Error));
        }
        if (!Input.Result.Error)
        {
            Input.Result.Response = co_await ReadResponse(Socket);
        }
        boost::system::error_code CloseError;
        Socket.close(CloseError);
        (void)Input.Server.CloseAdmission();
        (void)co_await Input.Server.Drain(HttpServer::Deadline::max());
    }

    /**
     * @brief 驱动一条测试请求及其服务收尾。
     * @param Io 驱动操作的事件循环。
     * @param Plan 请求计划；借用的服务须保持有效直至调用返回。
     * @return 收到的响应及记录的错误；不完整读取不一定设置错误。
     * @note 完成回调会停止 Io，并将协程异常映射为 operation_canceled。
     */
    [[nodiscard]] inline auto RunExchangeCore(Net::io_context& Io, ExchangePlan Plan)
        -> Exchange
    {
        Exchange Result;
        Io.restart();
        Net::co_spawn(
            Io, RunHttpExchange(ExchangeInput{Plan.Server, Result, std::move(Plan.Request), Plan.Token}),
            [&](std::exception_ptr Failure)
            {
                if (Failure)
                {
                    Result.Error = make_error_code(boost::system::errc::operation_canceled);
                }
                Io.stop();
            });
        Io.run();
        return Result;
    }

    /**
     * @brief 为缺少授权头的 POST 测试自动获取令牌并执行请求。
     * @param Io 驱动操作的事件循环。
     * @param Server 借用的测试服务，须保持有效直至调用返回。
     * @param Request 按值接收的原始请求。
     * @return 收到的响应及记录的错误。
     */
    [[nodiscard]] inline auto RunExchange(Net::io_context& Io, HttpServer& Server, std::string Request)
        -> Exchange
    {
        return RunExchangeCore(Io, ExchangePlan{Server, std::move(Request), TokenMode::FetchForPost});
    }

    /**
     * @brief 执行请求时不自动获取令牌。
     * @param Io 驱动操作的事件循环。
     * @param Server 借用的测试服务，须保持有效直至调用返回。
     * @param Request 按值接收的原始请求。
     * @return 收到的响应及记录的错误。
     */
    [[nodiscard]] inline auto RunExchangeWithoutToken(Net::io_context& Io, HttpServer& Server,
                                                      std::string Request)
        -> Exchange
    {
        return RunExchangeCore(Io, ExchangePlan{Server, std::move(Request), TokenMode::Omit});
    }

} // namespace Prism::Testing::OperationsHttp
