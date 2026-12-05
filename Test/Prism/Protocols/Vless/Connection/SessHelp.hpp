#pragma once

/**
 * @file SessHelp.hpp
 * @brief VLESS Conn/Dgram 测试共享辅助。
 * @details 为连接、数据报和超时测试提供辅助。
 * @note 本头不承载 TEST 宏。
 */

#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Contract/Ingress/StrmFact.hpp>
#include <Prism/Protocols/Vless/Ingress.hpp>
#include <Prism/Protocols/Vless/Vless.hpp>
#include <TestSupport/Prism/MockTrans.hpp>

namespace
{
    namespace Prism = ::Prism;
    namespace Net = boost::asio;
    namespace Vless = Prism::Vless;
    using Prism::AsBytes;
    using Prism::AsU8;
    using Prism::Error;
    using Prism::MakeMemoryPair;
    using Prism::MemStream;
    using Prism::MockTrans;
    using CompletionChannel =
        Net::experimental::channel<void(boost::system::error_code, bool)>;

    /**
     * @brief 创建共享持有的内存流两端。
     * @param Executor 用于创建两端执行域的执行器。
     * @return 两端的共享句柄。
     */
    [[nodiscard]] auto MakeSharedMemoryPair(Net::any_io_executor Executor)
        -> std::pair<std::shared_ptr<MemStream>, std::shared_ptr<MemStream>>
    {
        auto [First, Second] = MakeMemoryPair(std::move(Executor));
        return {
            std::make_shared<MemStream>(std::move(First)),
            std::make_shared<MemStream>(std::move(Second))};
    }

    /**
     * @brief 驱动测试协程，完成后停止事件循环并重抛异常。
     * @tparam A 测试协程类型。
     * @param IoContext 驱动测试的事件循环。
     * @param Coroutine 待运行的协程。
     */
    template <typename A>
    auto RunCoro(Net::io_context &IoContext, A Coroutine)
        -> void
    {
        std::exception_ptr Exception;
        auto CompletionHandler = [&Exception, &IoContext](std::exception_ptr ErrorValue) -> void
        {
            Exception = ErrorValue;
            IoContext.stop();
        };
        Net::co_spawn(IoContext, std::move(Coroutine), std::move(CompletionHandler));
        IoContext.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    /**
     * @brief 启动服务端协程并通过通道报告是否发生异常。
     * @param Executor 驱动协程和完成通道的执行器。
     * @param Coroutine 待运行的协程。
     * @return 接收完成状态的共享通道；无异常为 true，否则为 false。
     */
    [[nodiscard]] auto SpawnServer(
        Net::any_io_executor Executor,
        Net::awaitable<void> Coroutine)
        -> std::shared_ptr<CompletionChannel>
    {
        const auto Done =
            std::make_shared<CompletionChannel>(Executor, 1);
        auto CompletionHandler =
            [Done](std::exception_ptr Exception) -> void
        {
            (void)Done->try_send(
                boost::system::error_code{},
                Exception == nullptr);
        };
        Net::co_spawn(
            Executor,
            std::move(Coroutine),
            std::move(CompletionHandler));
        return Done;
    }

    /**
     * @brief 构造从 0x10 开始依次递增的测试 UUID。
     * @return 测试 UUID。
     */
    auto TestUuid()
        -> std::array<std::uint8_t, Vless::UuidLen>
    {
        std::array<std::uint8_t, Vless::UuidLen> Uuid{};
        for (std::size_t Index = 0; Index < Uuid.size(); ++Index)
        {
            Uuid[Index] = static_cast<std::uint8_t>(0x10 + Index);
        }
        return Uuid;
    }

    /**
     * @brief 构造测试使用的 VLESS 目标地址。
     * @param Type 地址类型。
     * @param Host 主机文本或地址内容。
     * @param Port 目标端口。
     * @return 按值持有主机内容的地址。
     */
    auto MakeAddress(Vless::AddressType Type, std::string Host, std::uint16_t Port)
        -> Vless::Address
    {
        Vless::Address Address{};
        Address.Type = Type;
        Address.Host = std::move(Host);
        Address.Port = Port;
        return Address;
    }

    /**
     * @brief 为原始客户端测试构造请求头字节。
     * @param Uuid 请求使用的 UUID。
     * @param Command 请求命令。
     * @param Target 目标地址；MUX 命令不写入地址。
     * @return 编码后的请求头；此辅助函数不校验地址内容。
     */
    auto BuildRawRequest(const std::array<std::uint8_t, Vless::UuidLen> &Uuid, Vless::Command Command,
                         const Vless::Address &Target)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Wire;
        Wire.push_back(Vless::ProtocolVersion);
        Wire.insert(Wire.end(), Uuid.begin(), Uuid.end());
        Wire.push_back(0x00); // addnl len
        Wire.push_back(static_cast<std::uint8_t>(Command));
        if (Command == Vless::Command::Mux)
        {
            return Wire;
        }
        Wire.push_back(static_cast<std::uint8_t>(Target.Port >> 8));
        Wire.push_back(static_cast<std::uint8_t>(Target.Port & 0xFF));
        Wire.push_back(static_cast<std::uint8_t>(Target.Type));
        switch (Target.Type)
        {
        case Vless::AddressType::Ipv4: {
            std::uint32_t Octet = 0;
            for (const char Character : Target.Host)
            {
                if (Character == '.')
                {
                    Wire.push_back(static_cast<std::uint8_t>(Octet));
                    Octet = 0;
                }
                else
                {
                    Octet = Octet * 10 + static_cast<std::uint32_t>(Character - '0');
                }
            }
            Wire.push_back(static_cast<std::uint8_t>(Octet));
            break;
        }
        case Vless::AddressType::Ipv6:
            Wire.insert(Wire.end(), Target.Host.begin(), Target.Host.end());
            break;
        case Vless::AddressType::Domain:
        default:
            Wire.push_back(static_cast<std::uint8_t>(Target.Host.size()));
            Wire.insert(Wire.end(), Target.Host.begin(), Target.Host.end());
            break;
        }
        return Wire;
    }

} // namespace
