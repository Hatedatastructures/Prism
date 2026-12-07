/** @file SessTask.hpp @brief Trojan 会话测试的地址与无返回值任务辅助。 */
#pragma once

#include <Prism/Protocols/Proxy/Trojan/Trojan.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Prism/Ingress/MockTrans.hpp>
#include <tuple>
#include <vector>

namespace
{
    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;
    /** @brief Trojan 协议命名空间别名。 */
    namespace Trojan = Prism::Trojan;
    /** @brief 将字节文本视图转换为二进制字节视图。 */
    using Prism::AsBytes;
    /** @brief 将受支持的字节源转换为 uint8_t 视图。 */
    using Prism::AsU8;
    /** @brief 测试使用的统一协议错误枚举。 */
    using Prism::Error;
    /** @brief 创建内存传输对供协议会话测试使用。 */
    using Prism::MakeMemoryPair;
    /** @brief 测试使用的内存流传输实现。 */
    using Prism::MemStream;
    /** @brief 测试使用的可观测传输实现。 */
    using Prism::MockTrans;
    /** @brief 测试使用的共享 I/O 载体类型。 */
    using Prism::SharedIoTransport;

    /**
     * @brief 构造 Trojan 测试目标地址。
     * @param Type 地址类型。
     * @param Host 主机文本。
     * @param Port 目标端口。
     * @return 按输入字段构造的地址。
     */
    auto MakeAddress(Trojan::AddressType Type, std::string Host, std::uint16_t Port)
        -> Trojan::Address
    {
        Trojan::Address Address{};
        Address.Type = Type;
        Address.Host = std::move(Host);
        Address.Port = Port;
        return Address;
    }

    /** @brief 通知无返回值协程已经结束的容量一通道。 */
    using CompletionChannel = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 保存无返回值协程的完成通知和异常。 */
    struct EagerVoidTask final
    {
        /** @brief 在协程结束时发送一次完成通知的共享通道。 */
        std::shared_ptr<CompletionChannel> Done;
        /** @brief 协程完成回调保存的首个异常；空值表示成功。 */
        std::shared_ptr<std::exception_ptr> Failure;
    };
} // namespace
