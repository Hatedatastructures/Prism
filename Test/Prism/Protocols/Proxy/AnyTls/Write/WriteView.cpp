/** @file WriteView.cpp @brief AnyTLS 借用帧在返回异步发送前完成复制的回归。 */
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Frame.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Write/Framing.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <exception>
#include <memory>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    /** @brief 借用帧复制测试的资源和结果。 */
    struct SendViewScenario final
    {
        /** @brief 驱动发送协程的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 接收编码帧的测试载体。 */
        Prism::SharedIoTransport Client;
        /** @brief 发送编码帧的测试载体。 */
        Prism::SharedIoTransport Server;
        /** @brief 受测帧写入器。 */
        std::shared_ptr<Prism::Anytls::Detail::FrameWrite> Writer;
        /** @brief 跟踪写入任务的注册表。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks;
        /** @brief 等待执行的帧发送操作。 */
        Net::awaitable<Prism::Anytls::Detail::WriteResult> Pending;
        /** @brief 接收的编码帧。 */
        std::array<std::byte, 10> Received{};
        /** @brief 发送操作的结果。 */
        Prism::Anytls::Detail::WriteResult Sent{};
        /** @brief 接收操作的结果。 */
        Prism::IoResult Read{};
        /** @brief 写入器关闭请求是否成功。 */
        bool WriterClosed{false};
        /** @brief 写入任务是否排空成功。 */
        bool TasksDrained{false};
        /** @brief 接收端关闭请求是否成功。 */
        bool ClientClosed{false};
        /** @brief 接收端活动是否排空成功。 */
        bool ClientDrained{false};
        /** @brief 发送端活动是否排空成功。 */
        bool ServerDrained{false};
    };

    /**
     * @brief 并行收发测试帧，并记录关闭与排空结果。
     * @param State 在整个测试协程期间保活的场景状态。
     * @return 等待收发和清理操作结束。
     */
    [[nodiscard]] auto RunSendViewScenario(std::shared_ptr<SendViewScenario> State)
        -> Net::awaitable<void>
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
    auto Client = std::make_shared<Prism::MemStream>(std::move(ClientRaw));
    auto Stream = std::make_shared<Prism::MemStream>(std::move(ServerRaw));
    auto Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Io.get_executor());
    auto Writer = std::make_shared<Prism::Anytls::Detail::FrameWrite>(Stream, Tasks);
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
