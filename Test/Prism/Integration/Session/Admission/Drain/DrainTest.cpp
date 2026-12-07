/** @file DrainTest.cpp @brief 验证丢弃接入 plane 后仍由 provider drain 关闭传输。 */
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Protocols/Proxy/Socks5/Binding.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Fixtures/Wire/Transport.hpp>
#include <TestSupport/Prism/Provider/ProvBind.hpp>
#include <utility>

namespace
{
    namespace Net = boost::asio;

    /**
     * @brief 构造带有限字节池的 SOCKS5 入站接入值。
     * @param Inbound 移交的入站传输共享引用。
     * @return 包含传输和八块字节池的接入参数。
     */
    [[nodiscard]] auto MakeStreamAcceptInput(Prism::SharedIoTransport Inbound)
        -> Prism::Contract::StreamAcceptInput
    {
        return {std::move(Inbound), {},
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8})};
    }

    /**
     * @brief 驱动端点的关闭回执或排空，并检查结果。
     * @param Io 驱动端点操作的事件循环。
     * @param Transport 待检查的共享内存端点。
     */
    auto FinalizeTransport(Net::io_context& Io, const std::shared_ptr<Prism::MemStream>& Transport)
        -> void
    {
        if (Transport->IsOpen())
        {
            Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Io, Transport));
            return;
        }
        EXPECT_TRUE(Prism::Testing::DriveDrain(Io, Transport));
    }

    /** @brief 保存接入 plane 丢弃场景所需的 owner 与内存端点。 */
    struct DroppedPlaneProbe final
    {
        std::shared_ptr<Prism::Socks5::Binding> Owner;
        std::shared_ptr<Prism::MemStream> Client;
        std::shared_ptr<Prism::MemStream> Server;

        /**
         * @brief 驱动接入、丢弃 plane 及 owner 关闭排空。
         * @return 等待场景完成；捕获异常后完成关闭尝试并重新抛出。
         * @note 调用方须使本对象存活至协程结束。
         */
        auto Run()
            -> Net::awaitable<void>
        {
            std::exception_ptr Failure;
            bool Accepted = false;
            try
            {
                const std::array<std::uint8_t, 13> Wire{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 7};
                const auto Write = co_await Client->WriteSome(std::as_bytes(std::span(Wire)));
                EXPECT_TRUE(Write.Failure.Succeeded());
                EXPECT_EQ(Write.Bytes, Wire.size());

                {
                    auto Result = co_await Owner->Accept(MakeStreamAcceptInput(Server));
                    EXPECT_TRUE(Result);
                    if (Result)
                    {
                        Accepted = true;
                        EXPECT_TRUE(Result->Transport());
                    }
                }
                co_await Net::post(co_await Net::this_coro::executor, Net::use_awaitable);
                if (Accepted)
                    EXPECT_TRUE(Server->IsOpen());
            }
            catch (...)
            {
                Failure = std::current_exception();
            }

            Owner->Close();
            try
            {
                const auto Drain = co_await Owner->Drain();
                EXPECT_TRUE(Drain);
                if (Accepted)
                {
                    const auto ActivityDrain = co_await Server->Activity()->Drain();
                    EXPECT_TRUE(ActivityDrain);
                    EXPECT_FALSE(Server->IsOpen());
                }
            }
            catch (...)
            {
                if (!Failure)
                {
                    Failure = std::current_exception();
                }
            }
            if (Accepted)
            {
                EXPECT_FALSE(Server->IsOpen());
            }
            if (Failure)
            {
                std::rethrow_exception(Failure);
            }
        }
    };

    /** @brief 拥有两次工厂接入的双方端点，验证数据面移动时的唯一关闭者。 */
    struct MovedPlaneProbe final
    {
        std::shared_ptr<Prism::Socks5::Binding> Owner;
        std::array<std::shared_ptr<Prism::MemStream>, 2> Clients, Servers;

        auto Run()
            -> Net::awaitable<void>
        {
            std::exception_ptr Failure;
            try
            {
                const std::array<std::uint8_t, 13> Wire{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 7};
                const auto FirstWrite = co_await Clients[0]->WriteSome(std::as_bytes(std::span(Wire)));
                const auto SecondWrite = co_await Clients[1]->WriteSome(std::as_bytes(std::span(Wire)));
                EXPECT_TRUE(FirstWrite.Failure.Succeeded());
                EXPECT_EQ(FirstWrite.Bytes, Wire.size());
                EXPECT_TRUE(SecondWrite.Failure.Succeeded());
                EXPECT_EQ(SecondWrite.Bytes, Wire.size());
                auto First = co_await Owner->Accept(MakeStreamAcceptInput(Servers[0]));
                auto Second = co_await Owner->Accept(MakeStreamAcceptInput(Servers[1]));
                EXPECT_TRUE(First);
                EXPECT_TRUE(Second);
                if (First && Second)
                {
                    Prism::Contract::ProtocolDataPlane Destination = std::move(*First);
                    EXPECT_FALSE(First->HasTransport());
                    Destination = std::move(*Second);
                    EXPECT_FALSE(Second->HasTransport());
                    co_await Net::post(co_await Net::this_coro::executor, Net::use_awaitable);
                    EXPECT_TRUE(Servers[0]->IsOpen());
                    EXPECT_TRUE(Servers[1]->IsOpen());
                    Destination = Prism::Contract::ProtocolDataPlane{};
                    co_await Net::post(co_await Net::this_coro::executor, Net::use_awaitable);
                    EXPECT_TRUE(Servers[1]->IsOpen());
                }
            }
            catch (...)
            {
                Failure = std::current_exception();
            }

            Owner->Close();
            try
            {
                for (const auto& Server : Servers)
                {
                    const auto ActivityDrain = co_await Server->Activity()->Drain();
                    EXPECT_TRUE(ActivityDrain);
                    EXPECT_FALSE(Server->IsOpen());
                }
                const auto DrainResult = co_await Owner->Drain();
                EXPECT_TRUE(DrainResult);
            }
            catch (...)
            {
                if (!Failure)
                    Failure = std::current_exception();
            }
            if (Failure)
                std::rethrow_exception(Failure);
        }
    };
} // namespace

TEST(ProviderAcceptPath, DroppingAcceptedPlaneRequiresOwnerCloseBeforeDrain)
{
    Net::io_context Io;
    Prism::Socks5::ServerConfig Config;
    Config.EnableUdp = false;
    auto Owner = Prism::Testing::MakeSocks5Binding(Config);
    auto [ClientValue, ServerValue] = Prism::MakeMemoryPair(Io.get_executor());
    auto Client = std::make_shared<Prism::MemStream>(std::move(ClientValue));
    auto Server = std::make_shared<Prism::MemStream>(std::move(ServerValue));
    auto Failure = std::exception_ptr{};
    Net::co_spawn(Io, DroppedPlaneProbe{Owner, Client, Server}.Run(),
        [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
    Io.run();
    EXPECT_FALSE(Failure);
    FinalizeTransport(Io, Client);
    FinalizeTransport(Io, Server);
}

TEST(ProviderAcceptPath, MoveAssignmentPreservesPlaneUntilBindingClose)
{
    Net::io_context Io;
    Prism::Socks5::ServerConfig Config;
    Config.EnableUdp = false;
    auto Owner = Prism::Testing::MakeSocks5Binding(Config);
    auto [C1, S1] = Prism::MakeMemoryPair(Io.get_executor());
    auto [C2, S2] = Prism::MakeMemoryPair(Io.get_executor());
    auto Client1 = std::make_shared<Prism::MemStream>(std::move(C1));
    auto Client2 = std::make_shared<Prism::MemStream>(std::move(C2));
    auto Server1 = std::make_shared<Prism::MemStream>(std::move(S1));
    auto Server2 = std::make_shared<Prism::MemStream>(std::move(S2));
    MovedPlaneProbe Probe{Owner, {Client1, Client2}, {Server1, Server2}};
    Net::co_spawn(Io, Probe.Run(), [](std::exception_ptr Error) { EXPECT_FALSE(Error); });
    Io.run();
    FinalizeTransport(Io, Client1);
    FinalizeTransport(Io, Client2);
    FinalizeTransport(Io, Server1);
    FinalizeTransport(Io, Server2);
}
