/**
 * @file TtMemTest.cpp
 * @brief CarrierMemory 中 TrustTunnel 独立握手关闭场景。
 */
#include "MemHelp.hpp"
#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <exception>
#include <memory>
#include <string>
#include <utility>

#include <Prism/Protocols/Trusttunnel/Tunnel.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>

namespace
{
    namespace Net = boost::asio;
    namespace Trusttunnel = Prism::Trusttunnel;
    using Prism::MakeMemoryPair;
    using Prism::MemStream;
    using Prism::Tests::Integration::Layering::CarrierMemorySupport::CompletionChannel;
    using Prism::Tests::Integration::Layering::CarrierMemorySupport::RunCoroutine;
    using Prism::Tests::Integration::Layering::CarrierMemorySupport::WaitForCompletion;

    /** @brief 保存服务端完成信号、异常及解析出的目标。 */
    struct TrustTunnelHandshakeState final
    {
        /** @brief 服务端完成时发送信号的通道。 */
        std::shared_ptr<CompletionChannel> ServerCompletion;
        /** @brief 服务端协程结束时交付的异常。 */
        std::shared_ptr<std::exception_ptr> ServerException;
        /** @brief 服务端接受的目标地址。 */
        std::shared_ptr<std::string> Target;
    };

    /** @brief 服务端握手所需的内存传输和共享状态。 */
    struct TrustTunnelServerRequest final
    {
        /** @brief 移交给服务端的内存传输。 */
        MemStream ServerMemory;
        /** @brief 客户端和服务端共用的结果状态。 */
        std::shared_ptr<TrustTunnelHandshakeState> State;
    };

    /**
     * @brief 接受 TrustTunnel 握手并请求关闭连接。
     * @param Request 按值接收的服务端传输与共享状态。
     * @return 接入和关闭尝试结束后完成；关闭成功时等待活动排空。
     */
    auto RunTrustTunnelServer(TrustTunnelServerRequest Request)
        -> Net::awaitable<void>
    {
        auto Accepted = co_await Trusttunnel::Accept(
            std::make_shared<MemStream>(std::move(Request.ServerMemory)),
            Trusttunnel::ServerConfig{"tu_user", "tu_pass"});
        if (!Accepted)
        {
            EXPECT_TRUE(false) << "Accept err=" << static_cast<int>(Accepted.error().Code);
            co_return;
        }
        *Request.State->Target = std::move(Accepted->Target);
        auto Connection = std::move(Accepted->Connection);
        const auto CloseResult = Connection->Close();
        EXPECT_TRUE(CloseResult);
        if (CloseResult)
        {
            const auto DrainResult = co_await Connection->Activity()->Drain();
            EXPECT_TRUE(DrainResult);
        }
    }

    /**
     * @brief 保存服务端协程异常并尝试发送完成信号。
     * @param State 握手共享状态。
     * @param Exception 服务端完成时交付的异常，可为空。
     */
    auto CompleteTrustTunnelServer(
        const std::shared_ptr<TrustTunnelHandshakeState>& State,
        std::exception_ptr Exception)
        -> void
    {
        *State->ServerException = std::move(Exception);
        (void)State->ServerCompletion->try_send(
            boost::system::error_code{});
    }

    /** @brief 一次双端握手的传输和共享状态。 */
    struct TrustTunnelHandshakeRequest final
    {
        /** @brief 借用的事件循环。 */
        Net::io_context& IoContext;
        /** @brief 移交给客户端的内存传输。 */
        MemStream ClientMemory;
        /** @brief 移交给服务端的内存传输。 */
        MemStream ServerMemory;
        /** @brief 客户端和服务端共用的结果状态。 */
        std::shared_ptr<TrustTunnelHandshakeState> State;
    };

    /**
     * @brief 驱动双端握手并等待服务端完成。
     * @param Request 按值接收的传输与状态；其中事件循环须保持有效直至协程完成。
     * @return 握手流程结束后完成；服务端异常会重新抛出。
     */
    auto RunTrustTunnelHandshake(TrustTunnelHandshakeRequest Request)
        -> Net::awaitable<void>
    {
        const auto State = Request.State;
        Net::co_spawn(
            Request.IoContext,
            RunTrustTunnelServer(TrustTunnelServerRequest{
                std::move(Request.ServerMemory), State}),
            [State](std::exception_ptr Exception)
            { CompleteTrustTunnelServer(State, std::move(Exception)); });
        auto Connected = co_await Trusttunnel::Connect(
            {std::make_shared<MemStream>(std::move(Request.ClientMemory)),
             Trusttunnel::ClientConfig{"tu_user", "tu_pass"}, "example.com", 443});
        if (!Connected)
        {
            EXPECT_TRUE(false) << "Connect err=" << static_cast<int>(Connected.error().Code);
            co_await WaitForCompletion(State->ServerCompletion);
            if (*State->ServerException)
            {
                std::rethrow_exception(*State->ServerException);
            }
            co_return;
        }
        auto Connection = std::move(*Connected);
        co_await WaitForCompletion(State->ServerCompletion);
        if (*State->ServerException)
        {
            std::rethrow_exception(*State->ServerException);
        }
        EXPECT_EQ(*State->Target, "example.com");
        const auto CloseResult = Connection->Close();
        EXPECT_TRUE(CloseResult);
        if (CloseResult)
        {
            const auto DrainResult = co_await Connection->Activity()->Drain();
            EXPECT_TRUE(DrainResult);
        }
    }

    TEST(TrustTunnelConn, HandshakeDirect)
    {
        Net::io_context IoContext;
        auto [ClientMemory, ServerMemory] = MakeMemoryPair(IoContext.get_executor());
        auto State = std::make_shared<TrustTunnelHandshakeState>();
        State->ServerCompletion = std::make_shared<CompletionChannel>(
            IoContext.get_executor(), 1);
        State->ServerException = std::make_shared<std::exception_ptr>();
        State->Target = std::make_shared<std::string>();
        RunCoroutine(IoContext, RunTrustTunnelHandshake(
            TrustTunnelHandshakeRequest{
                IoContext, std::move(ClientMemory), std::move(ServerMemory), State}));
    }
} // namespace
