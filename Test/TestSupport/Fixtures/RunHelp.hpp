/**
 * @file RunHelp.hpp
 * @brief Runtime 和协议集成测试共用的协程、echo 上游与链路状态。
 * @details 仅供测试代码使用。
 * @note StartTcpEchoUpstream 的 detached 接受循环按值持有 acceptor。
 */

#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/write.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <variant>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Net/Services/DialEgress.hpp>
#include <Prism/Net/HostText.hpp>
#include <Prism/Net/Target.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Foundation/Utility/FlowSink.hpp>

namespace Prism::Testing
{
    /** @brief 简化测试辅助函数中的 Asio 类型引用。 */
    namespace net = boost::asio;

    /**
     * @brief 驱动协程；完成回调停止事件循环并暂存异常。
     * @tparam Coro 待驱动协程的参数化类型。
     * @param Ioc 驱动用的事件循环；已停止时调用方须先重启。
     * @param Coro 待驱动的协程。
     * @note run 返回后重新抛出协程异常。
     */
    inline auto RunCoro(net::io_context& Ioc, auto Coro)
        -> void
    {
        std::exception_ptr Exception;
        net::co_spawn(Ioc, std::move(Coro),
                      [&](std::exception_ptr Error)
                      {
                          Exception = Error;
                          Ioc.stop();
                      });
        Ioc.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    /**
     * @brief TCP echo 服务器：读到的数据原样写回（循环直至 EOF/错误）
     * @param Sock 已接受的连接（所有权移交）
     * @return 等待读写循环结束。
     */
    inline auto TcpEchoServer(net::ip::tcp::socket Sock)
        -> net::awaitable<void>
    {
        std::array<std::byte, 4096> Buffer{};
        boost::system::error_code ErrorCode;
        while (true)
        {
            const auto N = co_await Sock.async_read_some(net::buffer(Buffer),
                                                         net::redirect_error(net::use_awaitable, ErrorCode));
            if (N != 0)
            {
                boost::system::error_code WriteError;
                co_await net::async_write(Sock, net::buffer(Buffer, N),
                                          net::redirect_error(net::use_awaitable, WriteError));
                if (WriteError)
                {
                    break;
                }
            }
            if (ErrorCode || N == 0)
            {
                break;
            }
        }
    }

    /**
     * @brief UDP echo 服务器：收到的数据报原样回发来源端点
     * @param Sock 已绑定的 UDP socket（所有权移交）
     * @return 等待接收或发送出错后结束循环。
     */
    inline auto UdpEchoServer(net::ip::udp::socket Sock)
        -> net::awaitable<void>
    {
        std::array<std::byte, 65535> Buffer{};
        boost::system::error_code ErrorCode;
        while (true)
        {
            net::ip::udp::endpoint Source;
            const auto N = co_await Sock.async_receive_from(
                net::buffer(Buffer), Source, net::redirect_error(net::use_awaitable, ErrorCode));
            if (ErrorCode)
            {
                break;
            }
            co_await Sock.async_send_to(net::buffer(Buffer, N), Source,
                                        net::redirect_error(net::use_awaitable, ErrorCode));
            if (ErrorCode)
            {
                break;
            }
        }
    }

    /**
     * @brief 运行共享 acceptor 的 TCP echo 接受循环
     * @param Acc 由协程共享持有的监听器。
     * @return 等待接受连接失败后结束；各连接的 echo 协程独立派发。
     */
    inline auto TcpEchoAcceptLoop(std::shared_ptr<net::ip::tcp::acceptor> Acc)
        -> net::awaitable<void>
    {
        while (true)
        {
            boost::system::error_code ErrorCode;
            auto Sock = co_await Acc->async_accept(net::redirect_error(net::use_awaitable, ErrorCode));
            if (ErrorCode)
            {
                co_return;
            }
            net::co_spawn(Acc->get_executor(), TcpEchoServer(std::move(Sock)), net::detached);
        }
    }

    /**
     * @brief 启动 IPv4 echo 上游，每个连接派发独立协程。
     * @param Ioc 驱动 io_context
     * @return 在 IPv4 通配地址上分配的监听端口。
     * @note acceptor 由 detached 接受协程按值持有，避免函数返回后监听器悬垂。
     */
    [[nodiscard]] inline auto StartTcpEchoUpstream(net::io_context& Ioc)
        -> std::uint16_t
    {
        auto Acc =
            std::make_shared<net::ip::tcp::acceptor>(Ioc, net::ip::tcp::endpoint(net::ip::tcp::v4(), 0));
        const auto Port = Acc->local_endpoint().port();
        net::co_spawn(Acc->get_executor(), TcpEchoAcceptLoop(Acc), net::detached);
        return Port;
    }

    /**
     * @brief 逐条接受并处理 TCP echo 连接。
     * @param Acceptor 调用方持有的监听器，须保持有效至协程结束。
     * @return 等待接受连接失败后结束；每条连接处理完成后才接受下一条。
     */
    inline auto AcceptEchoLoop(net::ip::tcp::acceptor& Acceptor)
        -> net::awaitable<void>
    {
        while (true)
        {
            boost::system::error_code ErrorCode;
            auto Sock = co_await Acceptor.async_accept(net::redirect_error(net::use_awaitable, ErrorCode));
            if (ErrorCode)
            {
                co_return;
            }
            co_await TcpEchoServer(std::move(Sock));
        }
    }

    /**
     * @brief 持续接受连接并立即关闭，模拟上游中断。
     * @param Acceptor 借用的监听器，须保持有效直至协程完成。
     * @return 接受失败时结束；关闭操作抛出的异常向调用方传播。
     */
    inline auto AcceptAndClose(net::ip::tcp::acceptor& Acceptor)
        -> net::awaitable<void>
    {
        while (true)
        {
            boost::system::error_code ErrorCode;
            auto Sock = co_await Acceptor.async_accept(net::redirect_error(net::use_awaitable, ErrorCode));
            if (ErrorCode)
            {
                co_return;
            }
            Sock.close();
        }
    }

    /** @brief 尾部读取的计时状态和传输结果。 */
    struct TailReadOutcome final
    {
        /** @brief 读取是否被 500 毫秒看门狗抢先终止。 */
        bool TimedOut{false};

        /** @brief 读取操作交付的字节数和失败值。 */
        Prism::IoResult Result{};
    };

    /**
     * @brief 尾部读取与 500 毫秒定时器竞速。
     * @param Sock 非空数据面传输的共享指针，借用至协程结束。
     * @param Buffer 读取缓冲，借用至协程结束。
     * @return 等待竞速结束；超时请求关闭并返回 Timeout，否则返回读取结果。
     */
    inline auto TailReadOutcomeGuarded(const Prism::SharedIoCarrier& Sock, std::span<std::byte> Buffer)
        -> net::awaitable<TailReadOutcome>
    {
        using boost::asio::experimental::awaitable_operators::operator||;
        net::steady_timer Watchdog(Sock->Executor());
        Watchdog.expires_after(std::chrono::milliseconds(500));
        auto Result = co_await (Sock->ReadSome(Buffer) || Watchdog.async_wait(net::use_awaitable));
        if (Result.index() == 1)
        {
            (void)Sock->Close();
            co_return TailReadOutcome{true, {0, {Prism::Fault::Code::Timeout}}};
        }
        co_return TailReadOutcome{false, std::get<0>(std::move(Result))};
    }

    /**
     * @struct ChainState
     * @brief 协议纵向链路测试共享状态（记录客户端请求目标 + echo 端口）
     */
    struct ChainState
    {
        /** @brief 回环上游拨号使用的执行器。 */
        net::any_io_executor Executor;

        /** @brief 回环 echo 上游监听端口。 */
        std::uint16_t EchoPort{0};

        /** @brief 最近一次客户端请求的目标主机。 */
        std::string RequestedHost;

        /** @brief 最近一次客户端请求的目标端口文本。 */
        std::string RequestedPort;
    };

    /** @brief 纵向链路共享状态的共享所有权。 */
    using ChainStatePtr = std::shared_ptr<ChainState>;

    /**
     * @brief 连接纵向链路测试的回环上游（记录请求目标后拨 127.0.0.1:EchoPort）
     * @param State 共享状态的引用，借用至协程结束；写入请求目标。
     * @param Target 客户端请求的目标，借用至协程结束。
     * @return 等待回环上游拨号；成功返回传输，失败返回拨号错误。
     */
    [[nodiscard]] inline auto DialUpstream(const ChainStatePtr& State, const Prism::Network::Target& Target)
        -> net::awaitable<std::expected<Prism::SharedIoCarrier, Prism::Fault::Failure>>
    {
        const auto Text = Prism::Network::ToText(Target.Host);
        State->RequestedHost = Text.View();
        State->RequestedPort = std::to_string(Target.Port);
        Prism::Network::DialEgress Dialer({State->Executor, {}, std::chrono::seconds(10)});
        co_return co_await Dialer.Connect({*Prism::Network::ParseHost("127.0.0.1"), State->EchoPort});
    }

    /**
     * @brief 在测试正式协议边界把协议错误转换为领域失败。
     * @param Value 协议私有错误码；本函数同步读取，不保留输入。
     * @return 只保留映射后的 Fault 分类；协议解析错误没有伪造原生 cause。
     */
    [[nodiscard]] inline auto FailureFromProtocolError(const Prism::Error Value) noexcept
        -> Prism::Fault::Failure
    {
        return {Prism::Fault::ToCode(Prism::make_error_code(Value)), {}};
    }

    /**
     * @struct ConnectResult
     * @brief 纵向链路运行结果（唯一 typed 失败 + 回显数据 + 上游记录的请求目标）
     */
    struct ConnectResult
    {
        /** @brief 唯一业务失败值；成功时无领域码和原生错误。 */
        Prism::Fault::Failure Failure{};

        /** @brief 回环链路收到的回显文本。 */
        std::string Echo;

        /** @brief 上游记录的请求主机。 */
        std::string Host;

        /** @brief 上游记录的请求端口文本。 */
        std::string Port;
    };

    /**
     * @struct TrafficRecorder
     * @brief 流量统计桩（校验 relay/udp 数据面结束后上报）
     */
    struct TrafficRecorder : Prism::Foundation::FlowSink
    {
        /** @brief 最近一次上报的流量事件。 */
        Prism::Foundation::TrafficEvent LastEvent{};

        /** @brief 所有数值事件累计的上行字节。 */
        std::size_t Up{0};

        /** @brief 所有数值事件累计的下行字节。 */
        std::size_t Down{0};

        /** @brief Completed 终结事件的累计次数。 */
        int Calls{0};

        /** @brief Bytes 增量事件的累计次数。 */
        int ByteCalls{0};

        /** @brief 动态统计 owner 退休回执的累计次数。 */
        int RetirementCalls{0};

        /** @brief 最近一次接收的动态统计退休输入。 */
        Prism::Foundation::TrafficRetirement LastRetirement{Prism::Foundation::SessionTrafficOwner{}};

        /**
         * @brief 累加并记录一次流量事件。
         * @param Event 按值接收的流量事件。
         */
        auto Report(Prism::Foundation::TrafficEvent Event) noexcept
            -> void override
        {
            LastEvent = Event;
            Up += Event.Up;
            Down += Event.Down;
            if (Event.Kind == Prism::Foundation::TrafficEventKind::Completed)
                ++Calls;
            else
                ++ByteCalls;
        }

        /**
         * @brief 保存退休输入并记录调用次数。
         * @param Owner 按值接收的退休输入，保留至下次调用或对象销毁。
         * @return 完成记录后返回成功；不执行资源关闭。
         */
        auto Retire(Prism::Foundation::TrafficRetirement Owner)
            -> net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            LastRetirement = std::move(Owner);
            ++RetirementCalls;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
    };

    /** @brief VLESS 和 VMess 测试 UUID 的固定字节数。 */
    inline constexpr std::size_t UuidLen = 16;

    /**
     * @brief 构造固定测试 UUID。
     * @return 按顺序填充 1 至 16 的字节数组。
     */
    [[nodiscard]] inline auto MakeUuid()
        -> std::array<std::uint8_t, UuidLen>
    {
        std::array<std::uint8_t, UuidLen> Value{};
        for (std::size_t I = 0; I < Value.size(); ++I)
        {
            Value[I] = static_cast<std::uint8_t>(I + 1);
        }
        return Value;
    }

    /**
     * @brief 字节数组转十六进制字符串（VMess/VLESS 认证身份格式）
     * @param Bytes 输入字节
     * @return 小写十六进制串（长度 ×2）
     */
    [[nodiscard]] inline auto ToHex(const std::array<std::uint8_t, UuidLen>& Bytes)
        -> std::string
    {
        static constexpr char Digits[] = "0123456789abcdef";
        std::string Output(Bytes.size() * 2, '0');
        for (std::size_t I = 0; I < Bytes.size(); ++I)
        {
            Output[I * 2] = Digits[Bytes[I] >> 4];
            Output[I * 2 + 1] = Digits[Bytes[I] & 0x0f];
        }
        return Output;
    }
} // namespace Prism::Testing
