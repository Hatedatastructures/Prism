/** @file PrepFail.cpp @brief 第二方向准备失败后关闭两端并退休。 */
#include "XferHelp.hpp"

#include <Prism/Foundation/Executor/CloseStore.hpp>
#include <Prism/Foundation/Executor/IoCtxOwner.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Net/Relay/Relay.hpp>
#include <Prism/Transport/BufferPool.hpp>
#include <Prism/Transport/PreviewIo.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/RelaySess.hpp>

#include <boost/asio.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <new>
#include <span>
#include <system_error>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;

    constexpr std::array FailureReplyBytes{std::byte{0x46}, std::byte{0x41}, std::byte{0x49}};
    constexpr std::array SuccessReplyPrefix{std::byte{0x53}, std::byte{0x55}};

    /** @brief 持有载体并在别名所有权释放时增加计数。 */
    struct AliasPin final
    {
        AliasPin(Prism::SharedIoCarrier Value, std::shared_ptr<std::size_t> Count)
            : Carrier(std::move(Value)), Released(std::move(Count))
        {
        }

        ~AliasPin()
        {
            ++*Released;
        }

        Prism::SharedIoCarrier Carrier;
        std::shared_ptr<std::size_t> Released;
    };

    /** @brief 模拟查询执行器时抛出异常的入站载体。 */
    class ThrowingInbound final : public Prism::IoCarrier
    {
    public:
        explicit ThrowingInbound(std::shared_ptr<Prism::Transport::Reliable> Inner)
            : IoCarrier(Inner->Executor()), Inner_(std::move(Inner))
        {
        }

        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            throw std::bad_alloc{};
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_->IsOpen();
        }

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Inner_->Executor(), std::move(Handler), {0, {Prism::Fault::Code::Canceled}});
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Inner_->Executor(), std::move(Handler), {0, {Prism::Fault::Code::Canceled}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Inner_->Executor(), std::move(Handler), {0, {Prism::Fault::Code::Canceled}});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Inner_->Close();
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        std::shared_ptr<Prism::Transport::Reliable> Inner_;
    };

    enum class RejectionMode
    {
        ClosedSocket,
        ExecutorFailure,
        Registration,
        RegistrationReplyFailure,
        RegistrationThrows,
        RegistrationCanceled,
        SessionCanceled,
        CloseIntent,
        CoroutineCanceled,
        Reply,
        ReplyThrows
    };

    /** @brief 持有预提交回退测试的 socket、缓冲池和完成状态。 */
    struct Fixture final
    {
        explicit Fixture(Net::any_io_executor Executor)
            : Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0)), FirstClient(Executor),
              SecondClient(Executor), Done(Executor, 1), Bytes(std::make_shared<Prism::Memory::BytePool>()),
              Buffers(std::make_shared<Prism::Transport::BufferPool>(Bytes))
        {
        }

        Tcp::acceptor Acceptor;
        Tcp::socket FirstClient;
        Tcp::socket SecondClient;
        Prism::Test::Relay::Signal Done;
        Net::cancellation_signal Cancellation;
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        std::shared_ptr<Prism::Transport::BufferPool> Buffers;
        std::shared_ptr<Prism::Transport::Reliable> First;
        std::shared_ptr<Prism::Transport::Reliable> Second;
        Prism::SharedIoCarrier FaultingInbound;
        std::shared_ptr<Prism::IoCarrier> Preview;
        std::shared_ptr<Prism::Test::Relay::SecondTransferSnapshotFailure> Outbound;
        Prism::Network::Relay::Result Output;
        std::exception_ptr Error;
        std::size_t ReplyCalls{0};
        std::size_t CarrierRegistrations{0};
        bool SessionCanceled{false};
        bool CloseRequested{false};
        Prism::Fault::Failure ReplyStatus{};
        std::weak_ptr<AliasPin> OutboundPin;
        std::shared_ptr<std::size_t> PinReleased{std::make_shared<std::size_t>(0U)};
        std::array<std::shared_ptr<Prism::Transport::RelaySessionRetirement>, 2> Retirements;
    };

    [[nodiscard]] auto RegisterAlias(const std::shared_ptr<Fixture>& State,
                                     Prism::Network::Relay::Registration& Item)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (Item.Outbound)
        {
            ++State->CarrierRegistrations;
            auto Pin = std::make_shared<AliasPin>(Item.Outbound, State->PinReleased);
            State->OutboundPin = Pin;
            auto* Target = Item.Outbound.get();
            Item.Outbound = Prism::SharedIoCarrier(std::move(Pin), Target);
        }
        if (Item.Retirement)
            State->Retirements[Item.Direction] = Item.Retirement;
        return {};
    }

    /**
     * @brief 按测试模式处理出站连接的注册。
     * @param State 保存计数和取消状态的测试环境。
     * @param Mode 指定注册失败或取消方式。
     * @param Item 待注册项；没有出站连接时直接返回成功。
     * @return 成功返回空结果；指定失败模式返回取消或资源不可用错误。
     * @details 抛异常模式抛出 std::bad_alloc。
     */
    [[nodiscard]] auto RegisterRejected(const std::shared_ptr<Fixture>& State, const RejectionMode Mode,
                                        Prism::Network::Relay::Registration& Item)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Item.Outbound)
            return {};
        ++State->CarrierRegistrations;
        if (Mode == RejectionMode::RegistrationThrows)
            throw std::bad_alloc{};
        if (Mode == RejectionMode::RegistrationCanceled)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        if (Mode == RejectionMode::SessionCanceled)
            State->SessionCanceled = true;
        if (Mode == RejectionMode::CloseIntent)
            State->CloseRequested = true;
        if (Mode == RejectionMode::CoroutineCanceled)
            State->Cancellation.emit(Net::cancellation_type::terminal);
        if (Mode == RejectionMode::Registration || Mode == RejectionMode::RegistrationReplyFailure)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        return {};
    }

    [[nodiscard]] auto SendRawReply(const std::shared_ptr<Fixture> State, const RejectionMode Mode,
                                    Prism::Fault::Failure Status)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        ++State->ReplyCalls;
        State->ReplyStatus = Status;
        if (Status.Failed())
        {
            const auto Written = co_await State->First->WriteExact(FailureReplyBytes);
            if (Written.Failure.Failed())
                co_return Written.Failure;
            if (Written.Bytes != FailureReplyBytes.size())
                co_return Prism::Fault::Failure{Prism::Fault::Code::IoError};
            if (Mode == RejectionMode::RegistrationReplyFailure)
                co_return Prism::Fault::Failure{Prism::Fault::Code::Timeout,
                                                std::make_error_code(std::errc::timed_out)};
            co_return Prism::Fault::Failure{};
        }
        const auto Written = co_await State->First->WriteExact(SuccessReplyPrefix);
        if (Written.Failure.Failed())
            co_return Written.Failure;
        if (Written.Bytes != SuccessReplyPrefix.size())
            co_return Prism::Fault::Failure{Prism::Fault::Code::IoError};
        if (Mode == RejectionMode::ReplyThrows)
            throw std::bad_alloc{};
        co_return Prism::Fault::Failure{Prism::Fault::Code::IoError};
    }

    [[nodiscard]] auto ConnectPair(const std::shared_ptr<Fixture>& State)
        -> Net::awaitable<bool>
    {
        const auto Endpoint = State->Acceptor.local_endpoint();
        co_await State->FirstClient.async_connect(Endpoint, Net::use_awaitable);
        auto First = co_await State->Acceptor.async_accept(Net::use_awaitable);
        co_await State->SecondClient.async_connect(Endpoint, Net::use_awaitable);
        auto Second = co_await State->Acceptor.async_accept(Net::use_awaitable);
        State->First = std::make_shared<Prism::Transport::Reliable>(std::move(First));
        State->Second = std::make_shared<Prism::Transport::Reliable>(std::move(Second));
        co_return true;
    }

    auto CloseClients(const std::shared_ptr<Fixture>& State)
        -> void
    {
        boost::system::error_code Error;
        State->FirstClient.close(Error);
        Error.clear();
        State->SecondClient.close(Error);
    }

    [[nodiscard]] auto RunScenario(const std::shared_ptr<Fixture>& State)
        -> Net::awaitable<void>
    {
        if (!co_await ConnectPair(State))
        {
            CloseClients(State);
            co_return;
        }

        constexpr std::array Prefix{std::byte{0x51}, std::byte{0x52}};
        auto Preview = Prism::Transport::PreviewIo::Create(State->Second, {Prefix, State->Bytes, {}});
        EXPECT_TRUE(Preview);
        if (!Preview)
        {
            CloseClients(State);
            co_return;
        }
        State->Preview = *Preview;
        Preview->reset();
        State->Outbound = std::make_shared<Prism::Test::Relay::SecondTransferSnapshotFailure>(State->Preview);

        const auto Executor = co_await Net::this_coro::executor;
        Prism::Network::Relay::Request Request{.Inbound = State->First,
                                               .Outbound = State->Outbound,
                                               .BufferSize = 16U * 1024U,
                                               .Bytes = State->Bytes,
                                               .RelayBuffers = State->Buffers};
        Net::co_spawn(Executor, Prism::Network::Relay::Run(std::move(Request)),
                      [State](std::exception_ptr Error, Prism::Network::Relay::Result Output)
                      {
                          State->Error = std::move(Error);
                          State->Output = std::move(Output);
                          (void)State->Done.try_send(boost::system::error_code{});
                      });

        co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(State->Error, nullptr);
        EXPECT_EQ(State->Outbound->SnapshotCalls(), 2U);
        EXPECT_EQ(State->Output.Failure.Code, Prism::Fault::Code::NotSupported);
        EXPECT_EQ(State->Output.Total[0], 0U);
        EXPECT_EQ(State->Output.Total[1], 0U);
        std::array<std::byte, 1> Probe{};
        boost::system::error_code Error;
        const auto FirstCount = co_await State->FirstClient.async_read_some(
            Net::buffer(Probe), Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(FirstCount, 0U);
        EXPECT_TRUE(Error);
        Error.clear();
        const auto SecondCount = co_await State->SecondClient.async_read_some(
            Net::buffer(Probe), Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(SecondCount, 0U);
        EXPECT_TRUE(Error);
        EXPECT_TRUE(State->First->Activity()->IsRetired());
        EXPECT_TRUE(State->Outbound->Activity()->IsRetired());
        EXPECT_TRUE(State->Preview->Activity()->IsRetired());
        EXPECT_TRUE(State->Second->Activity()->IsRetired());
        EXPECT_TRUE(co_await State->First->Activity()->Drain());
        EXPECT_TRUE(co_await State->Outbound->Activity()->Drain());
        EXPECT_EQ(State->Buffers->ActiveLeases(), 0U);
        State->Outbound.reset();
        State->Preview.reset();
        EXPECT_EQ(State->Bytes->UsedBytes(), 0U);
        CloseClients(State);
    }

    [[nodiscard]] auto RunRawScenario(const std::shared_ptr<Fixture>& State, const bool FailPrepare)
        -> Net::awaitable<void>
    {
        if (!co_await ConnectPair(State))
            co_return;
        auto Socket = State->Second->ReleaseSocket();
        EXPECT_TRUE(Socket);
        if (!Socket)
        {
            CloseClients(State);
            co_return;
        }
        State->Second.reset();
        Prism::SharedIoCarrier Inbound = State->First;
        if (FailPrepare)
        {
            State->Outbound = std::make_shared<Prism::Test::Relay::SecondTransferSnapshotFailure>(Inbound);
            Inbound = State->Outbound;
        }
        const auto Executor = co_await Net::this_coro::executor;
        Prism::Network::Relay::Request Request{.Inbound = std::move(Inbound),
                                               .Outbound = std::move(*Socket),
                                               .BufferSize = 16U * 1024U,
                                               .Bytes = State->Bytes,
                                               .RelayBuffers = State->Buffers};
        Request.Register = [State](Prism::Network::Relay::Registration& Item)
        { return RegisterAlias(State, Item); };
        Request.Reply = [State](Prism::Fault::Failure Status) -> Net::awaitable<Prism::Fault::Failure>
        {
            ++State->ReplyCalls;
            State->ReplyStatus = Status;
            co_return Prism::Fault::Failure{};
        };
        Net::co_spawn(Executor, Prism::Network::Relay::Run(std::move(Request)),
                      [State](std::exception_ptr Error, Prism::Network::Relay::Result Output)
                      {
                          State->Error = std::move(Error);
                          State->Output = std::move(Output);
                          (void)State->Done.try_send(boost::system::error_code{});
                      });
        constexpr std::array Upload{std::byte{0x11}, std::byte{0x12}};
        constexpr std::array Download{std::byte{0x21}, std::byte{0x22}, std::byte{0x23}};
        std::array<std::byte, Upload.size()> SeenUpload{};
        std::array<std::byte, Download.size()> SeenDownload{};
        co_await Net::async_write(State->FirstClient, Net::buffer(Upload), Net::use_awaitable);
        co_await Net::async_read(State->SecondClient, Net::buffer(SeenUpload), Net::use_awaitable);
        EXPECT_EQ(SeenUpload, Upload);
        EXPECT_FALSE(State->OutboundPin.expired());
        boost::system::error_code Error;
        State->FirstClient.shutdown(Tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        std::array<std::byte, 1> Probe{};
        (void)co_await State->SecondClient.async_read_some(Net::buffer(Probe),
                                                           Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);
        co_await Net::async_write(State->SecondClient, Net::buffer(Download), Net::use_awaitable);
        co_await Net::async_read(State->FirstClient, Net::buffer(SeenDownload), Net::use_awaitable);
        EXPECT_EQ(SeenDownload, Download);
        Error.clear();
        State->SecondClient.shutdown(Tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        Error.clear();
        (void)co_await State->FirstClient.async_read_some(Net::buffer(Probe),
                                                          Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);
        co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(State->Error, nullptr);
        EXPECT_TRUE(State->Output.Failure.Succeeded());
        EXPECT_EQ(State->Output.Total[0], Upload.size());
        EXPECT_EQ(State->Output.Total[1], Download.size());
        EXPECT_EQ(State->ReplyCalls, 1U);
        EXPECT_TRUE(State->ReplyStatus.Succeeded());
        EXPECT_EQ(State->CarrierRegistrations, 1U);
        if (FailPrepare)
            EXPECT_EQ(State->Outbound->SnapshotCalls(), 2U);
        EXPECT_TRUE(State->Retirements[0]);
        EXPECT_TRUE(State->Retirements[1]);
        if (State->Retirements[0])
            EXPECT_TRUE(State->Retirements[0]->IsRetired());
        if (State->Retirements[1])
            EXPECT_TRUE(State->Retirements[1]->IsRetired());
        EXPECT_TRUE(State->First->Activity()->IsRetired());
        EXPECT_EQ(State->Buffers->ActiveLeases(), 0U);
        CloseClients(State);
    }

    struct RawRejectedExpectation final
    {
        bool Canceled{false};
        bool SetupFailed{false};
    };

    [[nodiscard]] auto VerifyRawRejected(const std::shared_ptr<Fixture>& State, const RejectionMode Mode)
        -> RawRejectedExpectation
    {
        const bool Canceled = Mode == RejectionMode::RegistrationCanceled ||
            Mode == RejectionMode::SessionCanceled || Mode == RejectionMode::CloseIntent ||
            Mode == RejectionMode::CoroutineCanceled;
        const bool SetupFailed = Mode == RejectionMode::ClosedSocket ||
            Mode == RejectionMode::ExecutorFailure || Mode == RejectionMode::Registration ||
            Mode == RejectionMode::RegistrationReplyFailure || Mode == RejectionMode::RegistrationThrows ||
            Canceled;
        auto Expected = Prism::Fault::Code::ResourceUnavailable;
        if (Mode == RejectionMode::ClosedSocket)
        {
            Expected = Prism::Fault::Code::BadGateway;
        }
        else if (Canceled)
        {
            Expected = Prism::Fault::Code::Canceled;
        }
        else if (Mode == RejectionMode::Reply)
        {
            Expected = Prism::Fault::Code::IoError;
        }
        EXPECT_EQ(State->Error, nullptr);
        EXPECT_EQ(State->Output.Failure.Code, Expected);
        EXPECT_EQ(State->Output.SetupFailed, SetupFailed);
        EXPECT_EQ(State->Output.ReplyFailed, !SetupFailed);
        unsigned int ExpectedReplyCalls = 1U;
        if (Canceled)
        {
            ExpectedReplyCalls = 0U;
        }
        EXPECT_EQ(State->ReplyCalls, ExpectedReplyCalls);
        if (!Canceled)
        {
            auto ExpectedReplyStatus = Prism::Fault::Code::Success;
            if (SetupFailed)
            {
                ExpectedReplyStatus = Expected;
            }
            EXPECT_EQ(State->ReplyStatus.Code, ExpectedReplyStatus);
        }
        auto ExpectedFailureReply = Prism::Fault::Code::Success;
        if (Mode == RejectionMode::RegistrationReplyFailure)
        {
            ExpectedFailureReply = Prism::Fault::Code::Timeout;
        }
        EXPECT_EQ(State->Output.FailureReply.Code, ExpectedFailureReply);
        if (Mode == RejectionMode::RegistrationReplyFailure)
            EXPECT_EQ(State->Output.FailureReply.Native, std::make_error_code(std::errc::timed_out));
        unsigned int ExpectedCarrierRegistrations = 1U;
        if (Mode == RejectionMode::ClosedSocket || Mode == RejectionMode::ExecutorFailure)
        {
            ExpectedCarrierRegistrations = 0U;
        }
        EXPECT_EQ(State->CarrierRegistrations, ExpectedCarrierRegistrations);
        return {Canceled, SetupFailed};
    }

    [[nodiscard]] auto RunRawRejected(const std::shared_ptr<Fixture>& State, const RejectionMode Mode)
        -> Net::awaitable<void>
    {
        if (!co_await ConnectPair(State))
            co_return;
        auto Socket = State->Second->ReleaseSocket();
        EXPECT_TRUE(Socket);
        if (!Socket)
        {
            CloseClients(State);
            co_return;
        }
        State->Second.reset();
        if (Mode == RejectionMode::ClosedSocket)
        {
            boost::system::error_code Error;
            Socket->close(Error);
            EXPECT_FALSE(Error);
        }
        const auto Executor = co_await Net::this_coro::executor;
        if (Mode == RejectionMode::ExecutorFailure)
            State->FaultingInbound = std::make_shared<ThrowingInbound>(State->First);
        Prism::SharedIoCarrier Inbound;
        if (State->FaultingInbound)
        {
            Inbound = State->FaultingInbound;
        }
        else
        {
            Inbound = State->First;
        }
        Prism::Network::Relay::Request Request{.Inbound = std::move(Inbound),
                                               .Outbound = std::move(*Socket),
                                               .BufferSize = 16U * 1024U,
                                               .Bytes = State->Bytes,
                                               .RelayBuffers = State->Buffers};
        Request.Register = [State, Mode](Prism::Network::Relay::Registration& Item)
            -> std::expected<void, Prism::Fault::Failure> { return RegisterRejected(State, Mode, Item); };
        Request.Reply = [State, Mode](Prism::Fault::Failure Status)
        { return SendRawReply(State, Mode, Status); };
        Request.IsCancelled = [State]() noexcept { return State->SessionCanceled || State->CloseRequested; };
        Net::co_spawn(Executor, Prism::Network::Relay::Run(std::move(Request)),
                      Net::bind_cancellation_slot(
                          State->Cancellation.slot(),
                          [State](std::exception_ptr Error, Prism::Network::Relay::Result Output)
                          {
                              State->Error = std::move(Error);
                              State->Output = std::move(Output);
                              (void)State->Done.try_send(boost::system::error_code{});
                          }));
        co_await State->Done.async_receive(Net::use_awaitable);
        const auto Rejection = VerifyRawRejected(State, Mode);
        EXPECT_TRUE(co_await State->First->Activity()->Drain());
        EXPECT_TRUE(State->First->Activity()->IsRetired());
        if (State->FaultingInbound)
            EXPECT_TRUE(State->FaultingInbound->Activity()->IsRetired());
        if (Rejection.Canceled)
        {
            EXPECT_FALSE(State->Output.FailureReply.Failed());
        }
        else if (Rejection.SetupFailed)
        {
            std::array<std::byte, FailureReplyBytes.size()> Seen{};
            co_await Net::async_read(State->FirstClient, Net::buffer(Seen), Net::use_awaitable);
            EXPECT_EQ(Seen, FailureReplyBytes);
        }
        else
        {
            std::array<std::byte, SuccessReplyPrefix.size()> Seen{};
            co_await Net::async_read(State->FirstClient, Net::buffer(Seen), Net::use_awaitable);
            EXPECT_EQ(Seen, SuccessReplyPrefix);
        }
        std::array<std::byte, 1> Probe{};
        boost::system::error_code Error;
        EXPECT_EQ(co_await State->FirstClient.async_read_some(Net::buffer(Probe),
                                                              Net::redirect_error(Net::use_awaitable, Error)),
                  0U);
        EXPECT_TRUE(Error);
        Error.clear();
        EXPECT_EQ(co_await State->SecondClient.async_read_some(
                      Net::buffer(Probe), Net::redirect_error(Net::use_awaitable, Error)),
                  0U);
        EXPECT_TRUE(Error);
        CloseClients(State);
    }

    auto RunRawRejectionTest(const RejectionMode Mode)
        -> void
    {
        auto ProcessStorage = Prism::Executor::CloseStore::ProcessStorage();
        const auto InitialProcessPending = ProcessStorage->Pending();
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        auto Context = Prism::Executor::IoCtxOwner::Create(Storage);
        auto Strand = Net::make_strand(Net::any_io_executor(Context->Io.get_executor()));
        auto State = std::make_shared<Fixture>(Strand);
        std::exception_ptr Error;
        Net::co_spawn(Strand, RunRawRejected(State, Mode),
                      [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Context->Io.run();
        if (Error)
            std::rethrow_exception(Error);
        Storage->Retry();
        Context->Io.restart();
        Context->Io.run();
        EXPECT_EQ(Storage->Pending(), 0U);
        EXPECT_EQ(ProcessStorage->Pending(), InitialProcessPending);
    }

    auto RunRawTest(const bool FailPrepare)
        -> void
    {
        auto ProcessStorage = Prism::Executor::CloseStore::ProcessStorage();
        const auto InitialProcessPending = ProcessStorage->Pending();
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        auto Context = Prism::Executor::IoCtxOwner::Create(Storage);
        auto Strand = Net::make_strand(Net::any_io_executor(Context->Io.get_executor()));
        auto State = std::make_shared<Fixture>(Strand);
        std::exception_ptr Error;
        Net::co_spawn(Strand, RunRawScenario(State, FailPrepare),
                      [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Context->Io.run();
        if (Error)
            std::rethrow_exception(Error);
        Storage->Retry();
        Context->Io.restart();
        Context->Io.run();
        EXPECT_EQ(Storage->Pending(), 0U);
        EXPECT_EQ(ProcessStorage->Pending(), InitialProcessPending);
        EXPECT_TRUE(State->OutboundPin.expired());
        EXPECT_EQ(*State->PinReleased, 1U);
    }
}

TEST(StreamRelayTransfer, ClosedRawSocketSendsFailureReply)
{
    RunRawRejectionTest(RejectionMode::ClosedSocket);
}

TEST(StreamRelayTransfer, ExecutorPreparationFailureRepliesAndDrainsOwnedRequest)
{
    RunRawRejectionTest(RejectionMode::ExecutorFailure);
}

TEST(StreamRelayTransfer, RawSocketRegistrationFailureClosesBoth)
{
    RunRawRejectionTest(RejectionMode::Registration);
}

TEST(StreamRelayTransfer, RawSocketRegistrationThrowSendsFailureReply)
{
    RunRawRejectionTest(RejectionMode::RegistrationThrows);
}

TEST(StreamRelayTransfer, CanceledRegistrationNeverStartsReply)
{
    RunRawRejectionTest(RejectionMode::RegistrationCanceled);
}

TEST(StreamRelayTransfer, SessionCancellationAfterRegistrationNeverStartsReply)
{
    RunRawRejectionTest(RejectionMode::SessionCanceled);
}

TEST(StreamRelayTransfer, SessionCloseIntentAfterRegistrationNeverStartsReply)
{
    RunRawRejectionTest(RejectionMode::CloseIntent);
}

TEST(StreamRelayTransfer, CoroutineCancellationAfterRegistrationNeverStartsReply)
{
    RunRawRejectionTest(RejectionMode::CoroutineCanceled);
}

TEST(StreamRelayTransfer, RawSocketFailureReplyErrorKeepsRegistrationCause)
{
    RunRawRejectionTest(RejectionMode::RegistrationReplyFailure);
}

TEST(StreamRelayTransfer, RawSocketReplyFailureClosesBoth)
{
    RunRawRejectionTest(RejectionMode::Reply);
}

TEST(StreamRelayTransfer, RawSocketReplyThrowDoesNotRetry)
{
    RunRawRejectionTest(RejectionMode::ReplyThrows);
}

TEST(StreamRelayTransfer, RawSocketCommitsBothRetirements)
{
    RunRawTest(false);
}

TEST(StreamRelayTransfer, RawSocketPrecommitFailureFallsBack)
{
    RunRawTest(true);
}

TEST(StreamRelayTransfer, PrecommitFailureClosesBothWithoutFallback)
{
    auto ProcessStorage = Prism::Executor::CloseStore::ProcessStorage();
    const auto InitialProcessPending = ProcessStorage->Pending();
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    auto Context = Prism::Executor::IoCtxOwner::Create(Storage);
    auto Strand = Net::make_strand(Net::any_io_executor(Context->Io.get_executor()));
    auto State = std::make_shared<Fixture>(Strand);

    std::exception_ptr Error;
    Net::co_spawn(Strand, RunScenario(State),
                  [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
    Context->Io.run();
    if (Error)
        std::rethrow_exception(Error);

    Storage->Retry();
    Context->Io.restart();
    Context->Io.run();
    EXPECT_EQ(Storage->Pending(), 0U);
    EXPECT_EQ(ProcessStorage->Pending(), InitialProcessPending);
}
