#pragma once

/**
 * @file DgramKit.hpp
 * @brief Hysteria2 数据报测试共享辅助。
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
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Hysteria2/Dgram.hpp>
#include <Prism/Protocols/Quic/Datagram/DgramLink.hpp>
#include <TestSupport/Prism/MockTrans.hpp>
#include <TestSupport/Prism/Quic/MemDgram.hpp>

namespace Net = boost::asio;

namespace
{
    namespace Prism = ::Prism;
    namespace Hysteria2 = Prism::Hysteria2;

    using Address = Hysteria2::Address;
    using AddressType = Hysteria2::AddressType;
    using CompletionChannel =
        Net::experimental::channel<void(boost::system::error_code, bool)>;
    using DgramLink = Prism::Quic::DgramLink;
    using Dgram = Hysteria2::Dgram<>;
    using Error = Prism::Error;
    using ExecutorType = Net::any_io_executor;
    using MemDgram = Prism::Testing::MemDgram;
    using MemStream = Prism::MemStream;
    using MockTrans = Prism::MockTrans;

    using Prism::AsBytes;
    using Prism::AsU8;
    using Prism::MakeMemoryPair;

    /**
     * @brief 关闭数据报连接并等待连接和底层载体退休。
     * @param Connection 按值持有至排空结束的数据报连接。
     * @return 关闭派发和两层活动均检查完毕后完成。
     */
    auto CloseProvider(std::shared_ptr<Dgram> Connection)
        -> Net::awaitable<void>
    {
        const auto Lower = Connection->Stream();
        const auto Closed = Connection->Close();
        EXPECT_TRUE(Closed);
        if (!Closed)
        {
            co_return;
        }
        const auto Dispatched = co_await Connection->AwaitCloseDispatch();
        EXPECT_TRUE(Dispatched);
        if (!Dispatched)
        {
            co_return;
        }
        const auto Activity = Connection->Activity();
        EXPECT_TRUE(Activity);
        if (!Activity)
        {
            co_return;
        }
        const auto Drained = co_await Activity->Drain();
        EXPECT_TRUE(Drained);
        EXPECT_TRUE(Activity->IsRetired());
        EXPECT_TRUE(Lower);
        if (!Lower)
        {
            co_return;
        }
        const auto LowerDispatched = co_await Lower->AwaitCloseDispatch();
        EXPECT_TRUE(LowerDispatched);
        if (!LowerDispatched)
        {
            co_return;
        }
        const auto LowerActivity = Lower->Activity();
        EXPECT_TRUE(LowerActivity);
        if (!LowerActivity)
        {
            co_return;
        }
        const auto LowerDrained = co_await LowerActivity->Drain();
        EXPECT_TRUE(LowerDrained);
        EXPECT_TRUE(LowerActivity->IsRetired());
    }

    /**
     * @brief 关闭并排空数据报两端。
     * @param Client 按值持有的客户端连接。
     * @param Server 按值持有的服务端连接。
     * @return 两端连接和底层载体均检查完成后返回。
     */
    auto CloseProviders(std::shared_ptr<Dgram> Client, std::shared_ptr<Dgram> Server)
        -> Net::awaitable<void>
    {
        co_await CloseProvider(std::move(Client));
        co_await CloseProvider(std::move(Server));
    }

    /**
     * @brief 运行测试协程并传播其异常。
     * @tparam Awaitable 测试协程类型。
     * @param IoContext 驱动协程的事件循环。
     * @param Coroutine 按值移交的测试协程。
     * @note 主协程完成即停止本次事件循环，可能留下尚未执行的回调。
     */
    template <typename Awaitable>
    auto RunCoroutine(Net::io_context &IoContext, Awaitable Coroutine)
        -> void
    {
        std::exception_ptr Exception;
        auto CompletionHandler =
            [&Exception, &IoContext](std::exception_ptr ErrorValue) -> void
        {
            Exception = ErrorValue;
            IoContext.stop();
        };
        Net::co_spawn(
            IoContext,
            std::move(Coroutine),
            std::move(CompletionHandler));
        IoContext.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    /**
     * @brief 启动服务端协程并报告异常状态。
     * @param Executor 协程及完成通道使用的执行器。
     * @param Coroutine 按值移交的服务端协程。
     * @return 共享完成通道；收到 true 表示协程正常结束。
     */
    [[nodiscard]] auto SpawnServer(
        ExecutorType Executor,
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
     * @brief 构造 Hysteria2 目标地址。
     * @param Type 主机地址类型。
     * @param Host 按值移交的主机文本。
     * @param Port 目标端口。
     * @return 拥有主机文本的目标地址。
     */
    [[nodiscard]] auto MakeAddress(
        const AddressType Type,
        std::string Host,
        const std::uint16_t Port)
        -> Address
    {
        Address AddressValue{};
        AddressValue.Type = Type;
        AddressValue.Host = std::move(Host);
        AddressValue.Port = Port;
        return AddressValue;
    }

} // namespace
