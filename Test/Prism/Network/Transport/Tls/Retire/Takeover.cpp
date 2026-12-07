/** @file Takeover.cpp @brief TLS 数据面激活、排他及收发终态契约。 */
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/Activity/ConnLifetime.hpp>
#include <Prism/Network/Transport/Activity/Takeover.hpp>
#include <Prism/Network/Transport/Encrypted.hpp>
#include <Prism/Network/Transport/Relay/Session.hpp>
#include <Prism/Network/Transport/Stream/Connector.hpp>
#include <Prism/Network/Transport/Stream/PreviewIo.hpp>
#include <Prism/Network/Transport/Stream/TcpStream.hpp>
#include <Prism/Network/Transport/TlsStream.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ssl/context.hpp>
#include <gtest/gtest.h>

#include <TestSupport/Fixtures/Stream/MemStream.hpp>

#include "TlsAct.hpp"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
// clang-format off
#include <windows.h>
#include <psapi.h>
// clang-format on
#endif

#include <Prism/Network/Transport/Reliable.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ssl.hpp>

#include <algorithm>
#include <cstddef>
#include <exception>
#include <filesystem>
#include <memory>
#include <span>
#include <TestSupport/Fixtures/Wire/Transport.hpp>
#include <utility>
#include <vector>

#include "TkFixture.hpp"

namespace
{
    /**
     * @brief 验证接管等待在途 facade 读取退出。
     * @param Fixture 协程持有的 TLS 端点和载体。
     * @return 等待结束表示读取、接管及关闭检查完成；异步失败时抛出异常。
     */
    auto CheckBusyTakeover(std::shared_ptr<TakeoverFixture> Fixture)
        -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        ResultChannel Done(Fixture->Executor_, 1);
        std::array<std::byte, 1> Received{};
        Fixture->Server_->ReadSome(Received, [&Done](Prism::IoResult Result)
            { EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Result)); });
        EXPECT_FALSE(Fixture->Server_->IsIdle());
        const std::array<std::byte, 1> Payload{std::byte{0x5a}};
        auto [Plane, Sent] =
            co_await (Prism::Transport::Detail::TlsAct::Activate(Fixture->Server_, Fixture->ServerLeaf_) &&
                Fixture->Client_->async_write_some(Net::buffer(Payload), Net::use_awaitable));
        EXPECT_TRUE(Plane) << "activation must wait for the in-flight read to retire";
        const auto Result = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Sent, 1U);
        EXPECT_EQ(Result.Bytes, 1U);
        EXPECT_FALSE(Result.Failure.Failed());
        EXPECT_EQ(Received, Payload);
        Plane.reset();
        co_await Fixture->Close();
    }

    /**
     * @brief 验证激活期间及释放数据面后 facade 写入被拒绝。
     * @param Fixture 协程持有的 TLS 端点和载体。
     * @return 等待结束表示激活结果及关闭检查完成；异步失败时抛出异常。
     */
    auto CheckActiveTakeover(std::shared_ptr<TakeoverFixture> Fixture)
        -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        const bool WasNonBlocking = Fixture->ServerLeaf_->NativeSocket().non_blocking();
        auto Encrypted = std::make_shared<Prism::Transport::Encrypted>(Fixture->Server_);
        auto Activated = co_await Prism::Transport::Encrypted::Activate(Encrypted);
        EXPECT_TRUE(Activated);
        if (!Activated)
        {
            co_await Fixture->Close();
            co_return;
        }
        auto Plane = std::move(*Activated);
        EXPECT_TRUE(Fixture->ServerLeaf_->NativeSocket().non_blocking());
        ResultChannel Done(Fixture->Executor_, 1);
        const std::array<std::byte, 1> Payload{std::byte{0x5a}};
        Fixture->Server_->WriteSome(Payload, [&Done](Prism::IoResult Result)
            { EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Result)); });
        const auto Result = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Result.Bytes, 0U);
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Canceled);
        Plane.reset();
        EXPECT_EQ(Fixture->ServerLeaf_->NativeSocket().non_blocking(), WasNonBlocking);
        Fixture->Server_->WriteSome(Payload, [&Done](Prism::IoResult Value)
            { EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Value)); });
        const auto Rejected = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Rejected.Bytes, 0U);
        EXPECT_EQ(Rejected.Failure.Code, Prism::Fault::Code::Canceled);
        co_await Fixture->Close();
    }

    /**
     * @brief 验证接管等待在途 relay 读取退出。
     * @param Fixture 协程持有的 TLS 端点和载体。
     * @return 等待结束表示读取、接管及关闭检查完成；异步失败时抛出异常。
     */
    auto CheckRelayTakeover(std::shared_ptr<TakeoverFixture> Fixture)
        -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        ResultChannel Done(Fixture->Executor_, 1);
        std::array<std::byte, 1> Received{};
        Net::co_spawn(Fixture->Executor_, Fixture->Server_->ReadRelay(Received),
            [&Done](std::exception_ptr Error, Prism::IoResult Result)
            {
                EXPECT_FALSE(Error);
                EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Result));
            });
        co_await Net::post(Fixture->Executor_, Net::use_awaitable);
        const std::array<std::byte, 1> Payload{std::byte{0x73}};
        auto [Plane, Sent] =
            co_await (Prism::Transport::Detail::TlsAct::Activate(Fixture->Server_, Fixture->ServerLeaf_) &&
                Fixture->Client_->async_write_some(Net::buffer(Payload), Net::use_awaitable));
        EXPECT_TRUE(Plane) << "activation must wait for the in-flight relay read to retire";
        const auto Result = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Sent, 1U);
        EXPECT_EQ(Result.Bytes, 1U);
        EXPECT_FALSE(Result.Failure.Failed());
        EXPECT_EQ(Received, Payload);
        Plane.reset();
        co_await Fixture->Close();
    }

    /**
     * @brief 验证接管拒绝与 TLS 连接无关的叶载体。
     * @param Fixture 协程持有的 TLS 端点和载体。
     * @return 等待结束表示接管及关闭结果已检查；异步失败时抛出异常。
     */
    auto CheckUnrelatedLeaf(std::shared_ptr<TakeoverFixture> Fixture)
        -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        auto Plane =
            co_await Prism::Transport::Detail::TlsAct::Activate(Fixture->Server_, Fixture->ClientLeaf_);
        EXPECT_FALSE(Plane) << "takeover must use the leaf actually owned by the TLS connector";
        co_await Fixture->Close();
    }

    /**
     * @brief 验证接管不会绕过不透明载体。
     * @param Fixture 协程持有的 TLS 端点和载体。
     * @return 等待结束表示接管及关闭结果已检查；异步失败时抛出异常。
     */
    auto CheckOpaqueCarrier(std::shared_ptr<TakeoverFixture> Fixture)
        -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        co_await Net::post(Fixture->Executor_, Net::use_awaitable);
        EXPECT_TRUE(Fixture->Server_->IsIdle());
        auto Plane =
            co_await Prism::Transport::Detail::TlsAct::Activate(Fixture->Server_, Fixture->ServerLeaf_);
        EXPECT_FALSE(Plane) << "takeover must not bypass an opaque TLS carrier";
        co_await Fixture->Close();
    }

    /**
     * @brief 运行指定 TLS 接管场景并检查协程完成。
     * @param Scenario 1 检查 facade 读取，2 检查 relay 读取，3 检查无关叶，4 检查不透明层；其他值检查活动接管。
     */
    auto RunTakeoverScenario(int Scenario)
        -> void
    {
        Net::io_context Context;
        Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
        auto Fixture = std::make_shared<TakeoverFixture>(Executor, Scenario == 4);
        std::exception_ptr Error;
        bool Done = false;
        auto Completion = [&Error, &Done](std::exception_ptr Value)
        {
            Error = Value;
            Done = true;
        };
        if (Scenario == 4)
            Net::co_spawn(Executor, CheckOpaqueCarrier(Fixture), Completion);
        else if (Scenario == 3)
            Net::co_spawn(Executor, CheckUnrelatedLeaf(Fixture), Completion);
        else if (Scenario == 2)
            Net::co_spawn(Executor, CheckRelayTakeover(Fixture), Completion);
        else if (Scenario == 1)
            Net::co_spawn(Executor, CheckBusyTakeover(Fixture), Completion);
        else
            Net::co_spawn(Executor, CheckActiveTakeover(Fixture), Completion);
        Context.run();
        EXPECT_TRUE(Done);
        if (Error)
            std::rethrow_exception(Error);
    }
} // namespace

/** @brief 验证接管等待在途 facade 读取。 */
TEST(TlsDataPlaneTakeover, WaitsForInFlightFacadeRead)
{
    RunTakeoverScenario(1);
}

/** @brief 验证数据面接管引擎时拒绝 facade 写入。 */
TEST(TlsDataPlaneTakeover, RejectsFacadeWriteWhilePlaneOwnsEngine)
{
    RunTakeoverScenario(0);
}

/** @brief 验证接管等待在途 relay 读取。 */
TEST(TlsDataPlaneTakeover, WaitsForInFlightRelayRead)
{
    RunTakeoverScenario(2);
}

/** @brief 验证接管拒绝不属于该 TLS 流的叶载体。 */
TEST(TlsDataPlaneTakeover, RejectsUnrelatedLeaf)
{
    RunTakeoverScenario(3);
}

/** @brief 验证不透明载体不会被接管绕过。 */
TEST(TlsDataPlaneTakeover, RejectsOpaqueCarrier)
{
    RunTakeoverScenario(4);
}

namespace
{
    /**
     * @brief 验证已建立 TLS 连接的预读前缀先于后续载荷交付。
     * @param Fixture 协程持有的 TLS 端点和载体。
     * @return 等待结束表示前缀、载荷及关闭结果已检查；准备或异步失败时抛出异常。
     */
    auto CheckEstablishedPrefix(std::shared_ptr<TakeoverFixture> Fixture)
        -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        auto Pool = std::make_shared<Prism::Memory::BytePool>();
        auto Encrypted = std::make_shared<Prism::Transport::Encrypted>(Fixture->Server_);
        const std::array Prefix{std::byte{0x41}, std::byte{0x42}};
        auto Root = Prism::Transport::PreviewIo::Create(Encrypted, {Prefix, Pool, {}});
        if (!Root)
            throw std::runtime_error("preview creation failed");
        auto Selected = co_await Prism::Transport::Takeover::Select(*Root);
        if (!Selected)
            throw std::runtime_error("activation failed");
        auto Plane = std::move(*Selected);
        std::array<std::byte, 2> ReadPrefix{};
        const auto First = co_await Plane->ReadSome(ReadPrefix);
        EXPECT_EQ(First.Bytes, Prefix.size());
        EXPECT_EQ(ReadPrefix, Prefix);
        const std::array Payload{std::byte{0x59}};
        std::array<std::byte, 1> Received{};
        const auto [Sent, Read] =
            co_await (Fixture->Client_->async_write_some(Net::buffer(Payload), Net::use_awaitable) &&
                Plane->ReadSome(Received));
        EXPECT_EQ(Sent, Payload.size());
        EXPECT_EQ(Read.Bytes, Payload.size());
        EXPECT_FALSE(Read.Failure.Failed());
        EXPECT_EQ(Received, Payload);
        Plane.reset();
        const auto ServerClose = co_await Prism::Testing::CloseFixture(*Root);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(Fixture->ClientLeaf_);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Fixture->Client_->Activity()->Drain()).has_value());
    }

    /**
     * @brief 验证 TLS 激活后 facade 保持封止且不能重复激活。
     * @param Fixture 协程持有的 TLS 端点和载体。
     * @return 等待结束表示激活及相应断言已执行；激活失败时提前返回，异步异常向调用方传播。
     */
    auto CheckSealedActivation(std::shared_ptr<TakeoverFixture> Fixture)
        -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        auto Encrypted = std::make_shared<Prism::Transport::Encrypted>(Fixture->Server_);
        auto Activated = co_await Prism::Transport::Encrypted::Activate(Encrypted);
        EXPECT_TRUE(Activated);
        if (!Activated)
            co_return;
        EXPECT_FALSE(Encrypted->ReleaseStream());
        auto Plane = std::move(*Activated);
        const std::array<std::byte, 1> Payload{std::byte{0x62}};
        std::array<std::byte, 1> Received{};
        const auto [Sent, Read] =
            co_await (Fixture->Client_->async_write_some(Net::buffer(Payload), Net::use_awaitable) &&
                Plane->ReadSome(Received));
        EXPECT_EQ(Sent, 1U);
        EXPECT_EQ(Read.Bytes, 1U);
        EXPECT_FALSE(Read.Failure.Failed());
        EXPECT_EQ(Received, Payload);
        Plane.reset();
        ResultChannel Done(Fixture->Executor_, 1);
        Encrypted->WriteSome(Payload, [&Done](Prism::IoResult Value)
            { EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Value)); });
        const auto Rejected = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Rejected.Failure.Code, Prism::Fault::Code::Canceled);
        const auto Repeated = co_await Prism::Transport::Encrypted::Activate(Encrypted);
        EXPECT_FALSE(Repeated);
        if (!Repeated)
            EXPECT_EQ(Repeated.error().Code, Prism::Fault::Code::InvalidArgument);
        const auto ServerClose = co_await Prism::Testing::CloseFixture(Encrypted);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(Fixture->ClientLeaf_);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Fixture->Client_->Activity()->Drain()).has_value());
    }

    /**
     * @brief 检查跨执行域空写入期间目标执行器是否运行。
     * @param Stream 借用的数据流，须保持有效直至任务完成。
     * @param Target 接收观察回调的目标执行器。
     * @return 等待写入结束后，已运行目标回调时为 true，否则为 false。
     */
    auto CheckCrossStrandWrite(Prism::Transport::ByteStream& Stream, Net::any_io_executor Target)
        -> Net::awaitable<bool>
    {
        auto TargetRan = std::make_shared<bool>(false);
        Net::post(Target, [TargetRan] { *TargetRan = true; });
        const auto Result = co_await Stream.WriteSome({});
        EXPECT_EQ(Result.Bytes, 0U);
        EXPECT_FALSE(Result.Failure.Failed());
        co_return *TargetRan;
    }

    /**
     * @brief 验证中继会话独占 TLS 数据面并完成双向传输。
     * @param Fixture 协程持有的 TLS 端点和载体。
     * @return 等待结束表示传输、会话结束及关闭断言完成；准备或异步失败时抛出异常。
     */
    auto CheckRelaySessionTakeover(std::shared_ptr<TakeoverFixture> Fixture)
        -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        auto Encrypted = std::make_shared<Prism::Transport::Encrypted>(Fixture->Server_);
        auto Session = co_await Prism::Transport::RelaySession::Open(Encrypted, Fixture->Executor_);
        if (!Session)
            throw std::runtime_error("relay session open failed");
        if (!(co_await Session->ActivateTls()))
            throw std::runtime_error("TLS activation failed");
        auto Lifetime = std::make_shared<Prism::Transport::ConnLifetime>(Fixture->Executor_);
        if (!Session->PrepareStream(Lifetime))
            throw std::runtime_error("relay prepare failed");
        auto Result = Session->CommitStream();
        if (!Result)
            throw std::runtime_error("relay commit failed");
        auto Stream = std::move(*Result);

        auto Yielded = std::make_shared<bool>(false);
        Net::post(Fixture->Executor_, [Yielded] { *Yielded = true; });
        const auto EmptyWrite = co_await Stream->WriteSome({});
        EXPECT_EQ(EmptyWrite.Bytes, 0U);
        EXPECT_FALSE(EmptyWrite.Failure.Failed());
        EXPECT_FALSE(*Yielded) << "same-executor empty TLS write must not schedule another task";
        const auto Other = Net::make_strand(Fixture->Executor_);
        const auto TargetRan = co_await Net::co_spawn(Other,
            CheckCrossStrandWrite(*Stream, Fixture->Executor_), Net::use_awaitable);
        EXPECT_TRUE(TargetRan) << "cross-executor TLS write must enter the target strand";

        const std::array<std::byte, 1> Probe{std::byte{0x35}};
        ResultChannel Done(Fixture->Executor_, 1);
        Fixture->Server_->WriteSome(Probe, [&Done](Prism::IoResult Value)
            { EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Value)); });
        const auto Facade = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Facade.Bytes, 0U);
        EXPECT_EQ(Facade.Failure.Code, Prism::Fault::Code::Canceled)
            << "relay session must transfer TLS driving ownership to the data plane";
        if (Facade.Bytes != 0)
        {
            std::array<std::byte, 1> Discard{};
            co_await Fixture->Client_->async_read_some(Net::buffer(Discard), Net::use_awaitable);
        }
        const std::array<std::byte, 1> Payload{std::byte{0x62}};
        std::array<std::byte, 1> Received{};
        const auto [Sent, Read] =
            co_await (Fixture->Client_->async_write_some(Net::buffer(Payload), Net::use_awaitable) &&
                Stream->ReadSome(Received));
        EXPECT_EQ(Sent, 1U);
        EXPECT_EQ(Read.Bytes, 1U);
        EXPECT_FALSE(Read.Failure.Failed());
        EXPECT_EQ(Received, Payload);
        const std::array<std::byte, 2> Reply{std::byte{0x17}, std::byte{0x29}};
        std::array<std::byte, 2> ReplyReceived{};
        const auto [Written, ReplyRead] = co_await (Stream->WriteSome(Reply) &&
            Fixture->Client_->async_read_some(Net::buffer(ReplyReceived), Net::use_awaitable));
        EXPECT_EQ(Written.Bytes, Reply.size());
        EXPECT_FALSE(Written.Failure.Failed());
        EXPECT_EQ(ReplyRead, Reply.size());
        EXPECT_EQ(ReplyReceived, Reply);
        Stream.reset();
        co_await Net::post(Fixture->Executor_, Net::use_awaitable);
        EXPECT_TRUE((co_await Session->FinishTransferred()).has_value());
        const auto ServerClose = co_await Prism::Testing::CloseFixture(Encrypted);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(Fixture->ClientLeaf_);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Fixture->Client_->Activity()->Drain()).has_value());
    }

    /**
     * @brief 验证放弃未提交的中继会话后 facade 仍保持封止。
     * @param Fixture 协程持有的 TLS 端点和载体。
     * @return 等待结束表示中止、封止及关闭断言完成；准备或异步失败时抛出异常。
     */
    auto CheckUncommittedRelaySession(std::shared_ptr<TakeoverFixture> Fixture)
        -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        auto Encrypted = std::make_shared<Prism::Transport::Encrypted>(Fixture->Server_);
        auto Session = co_await Prism::Transport::RelaySession::Open(Encrypted, Fixture->Executor_);
        if (!Session)
            throw std::runtime_error("relay session open failed");
        if (!(co_await Session->ActivateTls()))
            throw std::runtime_error("TLS activation failed");
        auto Lifetime = std::make_shared<Prism::Transport::ConnLifetime>(Fixture->Executor_);
        if (!Session->PrepareStream(Lifetime))
            throw std::runtime_error("relay prepare failed");
        EXPECT_TRUE((co_await Session->AbortUncommitted()).has_value());
        Session.reset();

        const std::array<std::byte, 1> Payload{std::byte{0x47}};
        ResultChannel Done(Fixture->Executor_, 1);
        Fixture->Server_->WriteSome(Payload, [&Done](Prism::IoResult Value)
            { EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Value)); });
        const auto Rejected = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Rejected.Bytes, 0U);
        EXPECT_EQ(Rejected.Failure.Code, Prism::Fault::Code::Canceled);
        const auto ServerClose = co_await Prism::Testing::CloseFixture(Encrypted);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(Fixture->ClientLeaf_);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Fixture->Client_->Activity()->Drain()).has_value());
    }

    /** @brief 等待中的读写测试所触发的结束方式。 */
    enum class PendingEnd
    {
        /** @brief 从当前操作的取消槽发出取消。 */
        Cancel,

        /** @brief 请求客户端写半关闭。 */
        HalfClose,

        /** @brief 通过客户端套接字复位连接。 */
        Reset
    };

    /** @brief 通知读写操作已发起的测试通道。 */
    using StartedChannel = Net::experimental::channel<Net::any_io_executor, void(boost::system::error_code)>;

    /**
     * @brief 尝试发送开始信号，然后发起一次读取。
     * @param Stream 借用的数据流。
     * @param Buffer 借用的读取缓冲区。
     * @param Started 借用的开始信号通道。
     * @return 等待一次读取后交付字节数和错误。
     * @note 数据流、缓冲区和通道须保持有效直至任务完成。
     */
    auto StartAttachedRead(Prism::Transport::ByteStream& Stream, std::span<std::byte> Buffer,
        StartedChannel& Started)
        -> Net::awaitable<Prism::IoResult>
    {
        (void)Started.try_send(boost::system::error_code{});
        co_return co_await Stream.ReadSome(Buffer);
    }

    /**
     * @brief 验证接管后的在途读取对取消、半关闭和复位的响应。
     * @param Fixture 协程持有的 TLS 端点和载体。
     * @param End 本次测试触发的结束方式。
     * @return 等待结束表示读取、会话结束及关闭断言完成；准备或异步失败时抛出异常。
     */
    auto CheckAttachedPendingRead(std::shared_ptr<TakeoverFixture> Fixture, PendingEnd End)
        -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        auto Encrypted = std::make_shared<Prism::Transport::Encrypted>(Fixture->Server_);
        auto Session = co_await Prism::Transport::RelaySession::Open(Encrypted, Fixture->Executor_);
        if (!Session || !(co_await Session->ActivateTls()))
            throw std::runtime_error("TLS relay open failed");
        auto Lifetime = std::make_shared<Prism::Transport::ConnLifetime>(Fixture->Executor_);
        if (!Session->PrepareStream(Lifetime))
            throw std::runtime_error("TLS relay prepare failed");
        auto Commit = Session->CommitStream();
        if (!Commit)
            throw std::runtime_error("TLS relay commit failed");
        auto Stream = std::move(*Commit);
        std::array<std::byte, 32> Buffer{};
        StartedChannel Started(Fixture->Executor_, 1);
        ResultChannel Done(Fixture->Executor_, 1);
        Net::cancellation_signal Cancellation;
        std::exception_ptr Error;
        Net::co_spawn(Fixture->Executor_, StartAttachedRead(*Stream, Buffer, Started),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [&Done, &Error](std::exception_ptr Failure, Prism::IoResult Result)
                {
                    Error = Failure;
                    (void)Done.try_send(boost::system::error_code{}, Result);
                }));
        co_await Started.async_receive(Net::use_awaitable);
        co_await Net::post(Fixture->Executor_, Net::use_awaitable);
        EXPECT_FALSE(Done.ready());
        if (End == PendingEnd::Cancel)
            Cancellation.emit(Net::cancellation_type::terminal);
        else if (End == PendingEnd::HalfClose)
            co_await Fixture->Client_->AsyncWriteShutdown(Net::use_awaitable);
        else
        {
            boost::system::error_code SocketError;
            Fixture->ClientLeaf_->NativeSocket().set_option(Net::socket_base::linger(true, 0), SocketError);
            EXPECT_FALSE(SocketError);
            Fixture->ClientLeaf_->NativeSocket().close(SocketError);
            EXPECT_FALSE(SocketError);
        }
        const auto Read = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Error);
        EXPECT_EQ(Read.Bytes, 0U);
        if (End == PendingEnd::Cancel)
            EXPECT_EQ(Read.Failure.Code, Prism::Fault::Code::Canceled);
        if (End == PendingEnd::HalfClose)
            EXPECT_EQ(Read.Failure.Code, Prism::Fault::Code::Eof);
        if (End == PendingEnd::Reset)
            EXPECT_EQ(Read.Failure.Code, Prism::Fault::Code::ConnectionReset);
        Stream.reset();
        co_await Net::post(Fixture->Executor_, Net::use_awaitable);
        EXPECT_TRUE((co_await Session->FinishTransferred()).has_value());
        const auto ServerClose = co_await Prism::Testing::CloseFixture(Encrypted);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(Fixture->ClientLeaf_);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Fixture->Client_->Activity()->Drain()).has_value());
    }

    /**
     * @brief 尝试发送开始信号，然后发起一次写入。
     * @param Stream 借用的数据流。
     * @param Buffer 借用的写入缓冲区。
     * @param Started 借用的开始信号通道。
     * @return 等待一次写入后交付字节数和错误。
     * @note 数据流、缓冲区和通道须保持有效直至任务完成。
     */
    auto StartAttachedWrite(Prism::Transport::ByteStream& Stream, std::span<const std::byte> Buffer,
        StartedChannel& Started)
        -> Net::awaitable<Prism::IoResult>
    {
        (void)Started.try_send(boost::system::error_code{});
        co_return co_await Stream.WriteSome(Buffer);
    }

    /**
     * @brief 验证接管后的在途写入对取消、半关闭和复位的响应。
     * @param Fixture 协程持有的 TLS 端点和载体。
     * @param End 本次测试触发的结束方式。
     * @return 等待结束表示写入、会话结束及关闭断言完成；准备或异步失败时抛出异常。
     */
    auto CheckAttachedPendingWrite(std::shared_ptr<TakeoverFixture> Fixture, PendingEnd End)
        -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        boost::system::error_code SocketError;
        Fixture->ServerLeaf_->NativeSocket().set_option(Net::socket_base::send_buffer_size(4096),
            SocketError);
        EXPECT_FALSE(SocketError);
        auto Encrypted = std::make_shared<Prism::Transport::Encrypted>(Fixture->Server_);
        auto Session = co_await Prism::Transport::RelaySession::Open(Encrypted, Fixture->Executor_);
        if (!Session || !(co_await Session->ActivateTls()))
            throw std::runtime_error("TLS relay open failed");
        auto Lifetime = std::make_shared<Prism::Transport::ConnLifetime>(Fixture->Executor_);
        if (!Session->PrepareStream(Lifetime))
            throw std::runtime_error("TLS relay prepare failed");
        auto Commit = Session->CommitStream();
        if (!Commit)
            throw std::runtime_error("TLS relay commit failed");
        auto Stream = std::move(*Commit);
        std::vector<std::byte> Buffer(4U * 1024U * 1024U, std::byte{0x73});
        StartedChannel Started(Fixture->Executor_, 1);
        ResultChannel Done(Fixture->Executor_, 1);
        Net::cancellation_signal Cancellation;
        std::exception_ptr Error;
        Net::co_spawn(Fixture->Executor_, StartAttachedWrite(*Stream, Buffer, Started),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [&Done, &Error](std::exception_ptr Failure, Prism::IoResult Result)
                {
                    Error = Failure;
                    (void)Done.try_send(boost::system::error_code{}, Result);
                }));
        co_await Started.async_receive(Net::use_awaitable);
        co_await Net::post(Fixture->Executor_, Net::use_awaitable);
        EXPECT_FALSE(Done.ready());
        if (End == PendingEnd::Cancel)
            Cancellation.emit(Net::cancellation_type::terminal);
        else if (End == PendingEnd::Reset)
        {
            Fixture->ClientLeaf_->NativeSocket().set_option(Net::socket_base::linger(true, 0), SocketError);
            EXPECT_FALSE(SocketError);
            Fixture->ClientLeaf_->NativeSocket().close(SocketError);
            EXPECT_FALSE(SocketError);
        }
        else
        {
            co_await Fixture->Client_->AsyncWriteShutdown(Net::use_awaitable);
            std::vector<std::byte> Received(Buffer.size());
            const auto [Written, Count] = co_await (Done.async_receive(Net::use_awaitable) &&
                Net::async_read(*Fixture->Client_, Net::buffer(Received), Net::use_awaitable));
            EXPECT_FALSE(Error);
            EXPECT_FALSE(Written.Failure.Failed());
            EXPECT_EQ(Written.Bytes, Buffer.size());
            EXPECT_EQ(Count, Buffer.size());
            EXPECT_EQ(Received, Buffer);
        }
        if (End != PendingEnd::HalfClose)
        {
            const auto Written = co_await Done.async_receive(Net::use_awaitable);
            EXPECT_FALSE(Error);
            EXPECT_LT(Written.Bytes, Buffer.size());
            if (End == PendingEnd::Cancel)
                EXPECT_EQ(Written.Failure.Code, Prism::Fault::Code::Canceled);
            if (End == PendingEnd::Reset)
                EXPECT_EQ(Written.Failure.Code, Prism::Fault::Code::ConnectionReset);
        }
        Stream.reset();
        co_await Net::post(Fixture->Executor_, Net::use_awaitable);
        EXPECT_TRUE((co_await Session->FinishTransferred()).has_value());
        const auto ServerClose = co_await Prism::Testing::CloseFixture(Encrypted);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(Fixture->ClientLeaf_);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Fixture->Client_->Activity()->Drain()).has_value());
    }
} // namespace

/** @brief 验证已建立连接的预读前缀先于 TLS 载荷。 */
TEST(TlsDataPlaneTakeover, EstablishedActivationPreservesPrefixBeforeTlsPayload)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    auto Fixture = std::make_shared<TakeoverFixture>(Executor, false);
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckEstablishedPrefix(Fixture),
        [&Error, &Done](std::exception_ptr Value)
        {
            Error = Value;
            Done = true;
        });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error)
        std::rethrow_exception(Error);
}

/** @brief 验证 TLS 激活后 facade 不再重新开放。 */
TEST(TlsDataPlaneTakeover, SealedActivationConsumesHandshakeAndNeverReopensFacade)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    auto Fixture = std::make_shared<TakeoverFixture>(Executor, false);
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckSealedActivation(Fixture),
        [&Error, &Done](std::exception_ptr Value)
        {
            Error = Value;
            Done = true;
        });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error)
        std::rethrow_exception(Error);
}

/** @brief 验证中继会话独占 TLS 数据面。 */
TEST(TlsDataPlaneTakeover, RelaySessionUsesExclusiveTlsDataPlane)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    auto Fixture = std::make_shared<TakeoverFixture>(Executor, false);
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckRelaySessionTakeover(Fixture),
        [&Error, &Done](std::exception_ptr Value)
        {
            Error = Value;
            Done = true;
        });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error)
        std::rethrow_exception(Error);
}

/** @brief 验证放弃未提交中继会话后 facade 仍封止。 */
TEST(TlsDataPlaneTakeover, UncommittedRelaySessionKeepsTlsFacadeSealed)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    auto Fixture = std::make_shared<TakeoverFixture>(Executor, false);
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckUncommittedRelaySession(Fixture),
        [&Error, &Done](std::exception_ptr Value)
        {
            Error = Value;
            Done = true;
        });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error)
        std::rethrow_exception(Error);
}

namespace
{
    /** @brief 运行并检查在途读取或写入的挂起终态场景。 */
    template <typename ProbeFn>
    auto RunPendingEndpointScenario(ProbeFn Probe, PendingEnd End)
        -> void
    {
        Net::io_context Context;
        Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
        auto Fixture = std::make_shared<TakeoverFixture>(Executor, false);
        std::exception_ptr Error;
        bool Done = false;
        Net::co_spawn(Executor, Probe(Fixture, End),
            [&Error, &Done](std::exception_ptr Value)
            {
                Error = Value;
                Done = true;
            });
        Context.run();
        EXPECT_TRUE(Done);
        if (Error)
            std::rethrow_exception(Error);
    }

    auto ExpectAttachedPendingRead(PendingEnd End)
        -> void
    {
        RunPendingEndpointScenario(CheckAttachedPendingRead, End);
    }

    auto ExpectAttachedPendingWrite(PendingEnd End)
        -> void
    {
        RunPendingEndpointScenario(CheckAttachedPendingWrite, End);
    }
} // namespace

TEST(TlsDataPlaneTakeover, AttachedPendingReadCanceledAndRetired)
{
    ExpectAttachedPendingRead(PendingEnd::Cancel);
}

TEST(TlsDataPlaneTakeover, AttachedPendingReadObservesPeerHalfClose)
{
    ExpectAttachedPendingRead(PendingEnd::HalfClose);
}

TEST(TlsDataPlaneTakeover, AttachedPendingReadObservesPeerReset)
{
    ExpectAttachedPendingRead(PendingEnd::Reset);
}

TEST(TlsDataPlaneTakeover, AttachedPendingWriteCanceledAndRetired)
{
    ExpectAttachedPendingWrite(PendingEnd::Cancel);
}

TEST(TlsDataPlaneTakeover, AttachedPendingWriteSurvivesPeerHalfClose)
{
    ExpectAttachedPendingWrite(PendingEnd::HalfClose);
}

TEST(TlsDataPlaneTakeover, AttachedPendingWriteObservesPeerReset)
{
    ExpectAttachedPendingWrite(PendingEnd::Reset);
}
