/** @file WriterViewTest.cpp @brief AnyTLS 借用帧在返回异步发送前完成复制的回归。 */
#include <Prism/Lifecycle/Task/Registry.hpp>
#include <Prism/Protocols/Anytls/Detail/Session/Writer.hpp>
#include <Prism/Protocols/Anytls/Frame.hpp>
#include <Prism/Transport/MemoryStream.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <exception>
#include <memory>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    struct SendViewScenario final
    {
        Net::any_io_executor Executor;
        Prism::SharedTransmission Client;
        Prism::SharedTransmission Server;
        std::shared_ptr<Prism::Anytls::Detail::FrameWriter> Writer;
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks;
        Net::awaitable<Prism::Anytls::Detail::WriteResult> Pending;
        std::array<std::byte, 10> Received{};
        Prism::Anytls::Detail::WriteResult Sent{};
        Prism::IoResult Read{};
        bool WriterClosed{false};
        bool TasksDrained{false};
        bool ClientClosed{false};
        bool ClientDrained{false};
        bool ServerDrained{false};
    };

    [[nodiscard]] auto RunSendViewScenario(std::shared_ptr<SendViewScenario> State) -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator&&;
        auto Sending = Net::co_spawn(State->Executor, std::move(State->Pending), Net::use_awaitable);
        auto Receiving = State->Client->ReadExact(State->Received);
        auto [Sent, Read] = co_await (std::move(Sending) && std::move(Receiving));
        State->Sent = std::move(Sent);
        State->Read = std::move(Read);

        const auto Closed = State->Writer->Close();
        State->WriterClosed = Closed.has_value();
        const auto Drained = co_await State->Tasks->Drain();
        State->TasksDrained = Drained.has_value();
        State->ClientClosed = State->Client->Close().has_value();
        State->ClientDrained = (co_await State->Client->Activity()->Drain()).has_value();
        State->ServerDrained = (co_await State->Server->Activity()->Drain()).has_value();
    }
} // namespace

TEST(AnytlsSessionOwner, FrameWriterSendViewOwnsPayloadBeforeReturning)
{
    Net::io_context Io;
    auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(Io.get_executor());
    auto Client = std::make_shared<Prism::MemoryStream>(std::move(ClientRaw));
    auto Stream = std::make_shared<Prism::MemoryStream>(std::move(ServerRaw));
    auto Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Io.get_executor());
    auto Writer = std::make_shared<Prism::Anytls::Detail::FrameWriter>(Stream, Tasks);
    std::vector<std::byte> Payload{std::byte{0x11}, std::byte{0x22}, std::byte{0x33}};
    auto State =
        std::make_shared<SendViewScenario>(SendViewScenario{Io.get_executor(), Client, Stream, Writer, Tasks,
            Writer->SendView(Prism::Anytls::FrameView{Prism::Anytls::Command::Push, 1U, Payload})});
    std::fill(Payload.begin(), Payload.end(), std::byte{0xEE});

    std::exception_ptr Failure;
    Net::co_spawn(Io, RunSendViewScenario(State),
        [&Failure](std::exception_ptr Error)
        {
            if (Error)
                Failure = std::move(Error);
        });
    Io.run();

    const std::array<std::byte, 10> Expected{std::byte{0x02}, std::byte{0x00}, std::byte{0x00},
        std::byte{0x00}, std::byte{0x01}, std::byte{0x00}, std::byte{0x03}, std::byte{0x11}, std::byte{0x22},
        std::byte{0x33}};
    EXPECT_FALSE(Failure);
    EXPECT_EQ(State->Sent.PayloadBytes, 3U);
    EXPECT_FALSE(State->Sent.Failure.Failed());
    EXPECT_EQ(State->Read.Bytes, Expected.size());
    EXPECT_FALSE(State->Read.Failure.Failed());
    EXPECT_EQ(State->Received, Expected);
    EXPECT_TRUE(State->WriterClosed);
    EXPECT_TRUE(State->TasksDrained);
    EXPECT_TRUE(State->ClientClosed);
    EXPECT_TRUE(State->ClientDrained);
    EXPECT_TRUE(State->ServerDrained);
}
