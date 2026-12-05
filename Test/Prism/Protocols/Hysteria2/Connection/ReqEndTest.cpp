/**
 * @file ReqEndTest.cpp
 * @brief Hysteria2 TCPRequest 读取终态与 stream relay 半关闭测试。
 */

#include <gtest/gtest.h>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Account/Account.hpp>
#include <Prism/Account/AuthPort.hpp>
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Net/Host.hpp>
#include <Prism/Net/Relay/Relay.hpp>
#include <Prism/Net/Target.hpp>
#include <Prism/Protocols/Hysteria2/Http3Auth.hpp>
#include <Prism/Protocols/Hysteria2/StreamSess.hpp>
#include <Prism/Protocols/Quic/StreamLink.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <TestSupport/Prism/ProvAcct.hpp>
#include <TestSupport/Prism/Quic/StreamAct.hpp>

namespace
{
    namespace Net = boost::asio;

    constexpr std::size_t RelayBufferSize{4096U};

    /** @brief 提供预设 QUIC 流输入的测试提供者。 */
    class ScriptedStreamProvider final : public Prism::Quic::StreamProvider
    {
    public:
        ScriptedStreamProvider(Net::any_io_executor Executor, std::vector<std::byte> Wire)
            : Executor_(std::move(Executor)), Wire_(std::move(Wire)),
              Activity_(std::make_shared<Prism::Testing::Quic::StreamAct>(Executor_))
        {
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct> override
        {
            return Activity_;
        }

        [[nodiscard]] auto Read(
            std::span<std::byte> Buffer,
            std::error_code &Error)
            -> Net::awaitable<std::size_t> override
        {
            ++Reads;
            Error.clear();
            if (Closed_)
            {
                Error = std::make_error_code(std::errc::operation_canceled);
                co_return 0;
            }
            const auto Operation = Activity_->BeginOperation();
            if (!Operation)
            {
                Error = std::make_error_code(std::errc::operation_canceled);
                co_return 0;
            }
            if (Exhausted_)
            {
                Error = EmptyReadFailure;
                co_return 0;
            }
            const auto Count = (std::min)(Buffer.size(), Wire_.size() - Offset_);
            std::copy_n(Wire_.begin() + static_cast<std::ptrdiff_t>(Offset_), Count, Buffer.begin());
            Offset_ += Count;
            Exhausted_ = Offset_ == Wire_.size();
            if (Exhausted_ && FinalReadFailure)
            {
                Error = FinalReadFailure;
                FinalReadFailure.clear();
            }
            co_return Count;
        }

        [[nodiscard]] auto Write(
            std::span<const std::byte> Buffer,
            std::error_code &Error)
            -> Net::awaitable<std::size_t> override
        {
            Error.clear();
            const auto Operation = Activity_->BeginOperation();
            if (!Operation)
            {
                Error = std::make_error_code(std::errc::operation_canceled);
                co_return 0;
            }
            Writes.emplace_back(Buffer.begin(), Buffer.end());
            co_return Buffer.size();
        }

        [[nodiscard]] auto Close()
            -> ControlResult override
        {
            if (!Closed_)
            {
                Closed_ = true;
                Activity_->CompleteClose();
            }
            return {};
        }

        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ShutdownResult> override
        {
            const auto Operation = Activity_->BeginOperation();
            if (!Operation)
            {
                co_return std::unexpected(
                    Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            }
            WriteShutdown = true;
            co_return ShutdownResult{};
        }

        [[nodiscard]] auto WaitForWriteAcknowledgement()
            -> Net::awaitable<ShutdownResult> override
        {
            if (!WriteShutdown)
            {
                co_return std::unexpected(
                    Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            co_return ShutdownResult{};
        }

        [[nodiscard]] auto StreamId() const noexcept
            -> std::int64_t override
        {
            return 1;
        }

        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override
        {
            return Closed_;
        }

        std::error_code FinalReadFailure;
        std::error_code EmptyReadFailure;
        std::size_t Reads{0};
        std::vector<std::vector<std::byte>> Writes;
        bool WriteShutdown{false};

    private:
        Net::any_io_executor Executor_;
        std::vector<std::byte> Wire_;
        std::size_t Offset_{0};
        bool Exhausted_{false};
        std::shared_ptr<Prism::Testing::Quic::StreamAct> Activity_;
        bool Closed_{false};
    };

    /** @brief 保存测试使用的账户目录和认证会话。 */
    struct AuthFixture final
    {
        std::shared_ptr<Prism::Testing::ProvAcct> Directory;
        std::shared_ptr<Prism::Hysteria2::Http3Auth> Session;
    };

    /** @brief 保存请求中继测试的载体、负载和结果。 */
    struct RelayState final
    {
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        Prism::SharedIoCarrier Outbound;
        Prism::SharedIoCarrier Upstream;
        /** @brief 真实流会话交给拨号服务的目标。 */
        std::optional<Prism::Network::Target> Target;
        std::vector<std::byte> Uploaded;
        std::vector<std::byte> Response;
        std::size_t DialCalls{0};
        std::size_t RelayCalls{0};
        bool InitialFin{true};
    };

    [[nodiscard]] auto MakeAuthRequest()
        -> Prism::Http3::RequestEvent
    {
        auto Owner = std::make_shared<Prism::Memory::SessionResource<>>();
        Prism::Http3::HeaderBlock Headers(Owner);
        Headers.Fields.push_back({":method", "POST"});
        Headers.Fields.push_back({":scheme", "https"});
        Headers.Fields.push_back({":authority", "hysteria"});
        Headers.Fields.push_back({":path", "/auth"});
        Headers.Fields.push_back({"hysteria-auth", "secret"});
        Headers.Fields.push_back({"hysteria-cc-rx", "0"});
        return Prism::Http3::RequestEvent{
            0, Prism::Http3::RequestHead{std::move(Headers), true}};
    }

    /**
     * @brief 将测试用的 QUIC 变长整数追加到输出。
     * @param Output 接收编码字节的缓冲区。
     * @param Value 待编码的值，须不超过 16383。
     */
    auto AppendVarint(std::vector<std::byte> &Output, const std::uint64_t Value)
        -> void
    {
        if (Value <= 63U)
        {
            Output.push_back(static_cast<std::byte>(Value));
            return;
        }
        Output.push_back(static_cast<std::byte>((Value >> 8U) | 0x40U));
        Output.push_back(static_cast<std::byte>(Value));
    }

    [[nodiscard]] auto MakeRawRequest(std::string_view Target, std::span<const std::byte> Tail)
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Wire;
        AppendVarint(Wire, 0x401U);
        AppendVarint(Wire, Target.size());
        for (const auto Character : Target)
        {
            Wire.push_back(static_cast<std::byte>(static_cast<unsigned char>(Character)));
        }
        AppendVarint(Wire, 0U);
        Wire.insert(Wire.end(), Tail.begin(), Tail.end());
        return Wire;
    }

    [[nodiscard]] auto MakeAuthFixture(Net::any_io_executor Executor)
        -> AuthFixture
    {
        auto Directory = Prism::Testing::ProviderAccount(
            Prism::Account::Credential::Token("secret"), Prism::AccountId{42},
            {.MaxConnections = 1, .MaxStreams = 1});
        auto Session = std::make_shared<Prism::Hysteria2::Http3Auth>(
            Prism::Hysteria2::Http3AuthSessionOptions{std::move(Executor), Directory->Authenticator});
        return {std::move(Directory), std::move(Session)};
    }

    /**
     * @brief 写入测试负载并检查写入长度。
     * @param Transport 借用的载体指针，须在协程完成前保持有效。
     * @param Payload 借用的负载，须在协程完成前保持有效。
     * @return 写入失败时返回原错误，成功但未写满时返回 WouldBlock，否则返回成功。
     */
    [[nodiscard]] auto WriteAll(
        const Prism::SharedIoCarrier &Transport,
        std::span<const std::byte> Payload)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        const auto Result = co_await Transport->WriteExact(Payload);
        if (Result.Failure.Failed()) co_return Result.Failure;
        if (Result.Bytes != Payload.size())
            co_return Prism::Fault::Failure{Prism::Fault::Code::WouldBlock};
        co_return Prism::Fault::Failure{};
    }

    /**
     * @brief 读取并累积字节，直到收到 EOF。
     * @param Transport 借用的载体指针，须在协程完成前保持有效。
     * @return 包含 EOF 同次读取字节的完整结果；其他错误或零字节成功读取时抛出异常。
     */
    [[nodiscard]] auto ReadUntilEof(const Prism::SharedIoCarrier &Transport)
        -> Net::awaitable<std::vector<std::byte>>
    {
        std::vector<std::byte> Result;
        std::array<std::byte, RelayBufferSize> Buffer{};
        while (true)
        {
            const auto Part = co_await Transport->ReadSome(std::span<std::byte>(Buffer));
            if (Part.Bytes > Buffer.size())
                throw std::runtime_error("relay read reported an oversized byte count");
            Result.insert(Result.end(), Buffer.begin(),
                Buffer.begin() + static_cast<std::ptrdiff_t>(Part.Bytes));
            if (Part.Failure.Code == Prism::Fault::Code::Eof) co_return Result;
            if (Part.Failure.Failed() || Part.Bytes == 0U)
                throw std::runtime_error("relay read ended without an EOF terminal");
        }
    }

    [[nodiscard]] auto DialForTest(
        const std::shared_ptr<RelayState> &State,
        Prism::Hysteria2::DialRequest Request)
        -> Net::awaitable<std::expected<Prism::SharedIoCarrier,
            Prism::Fault::Failure>>
    {
        ++State->DialCalls;
        State->Target = std::move(Request.Target);
        co_return State->Outbound;
    }

    [[nodiscard]] auto RelayForTest(
        const std::shared_ptr<RelayState> &State,
        Prism::Hysteria2::StreamRelayRequest Request)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        ++State->RelayCalls;
        State->InitialFin = Request.InitialFin;
        State->Uploaded = Request.InitialPayload;
        const auto InitialWrite = co_await WriteAll(
            Request.Outbound, std::span<const std::byte>(Request.InitialPayload));
        if (InitialWrite.Failed()) co_return std::unexpected(InitialWrite);

        auto Inbound = std::make_shared<Prism::Quic::StreamLink>(
            Request.Inbound->Executor(), Request.Inbound,
            std::move(Request.InitialReadTerminal));
        const auto Relayed = co_await Prism::Network::Relay::Run(
            Prism::Network::Relay::Request{
                .Inbound = std::move(Inbound),
                .Outbound = std::move(Request.Outbound),
                .BufferSize = RelayBufferSize,
                .Bytes = State->Bytes});
        if (Relayed.Failure.Failed())
            co_return std::unexpected(Relayed.Failure);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    [[nodiscard]] auto MakeServices(const std::shared_ptr<RelayState> &State)
        -> Prism::Hysteria2::AdmissionServices
    {
        Prism::Hysteria2::AdmissionServices Result;
        Result.Dial = [State](Prism::Hysteria2::DialRequest Request)
        {
            return DialForTest(State, std::move(Request));
        };
        Result.RelayStream = [State](Prism::Hysteria2::StreamRelayRequest Request)
        {
            return RelayForTest(State, std::move(Request));
        };
        return Result;
    }

    /**
     * @brief 驱动上游读取到 EOF、返回响应并请求写半关闭。
     * @param State 借用的测试状态指针，须在协程完成前保持有效。
     * @return 读取、写入和半关闭检查执行完毕后完成；异常向调用方传播。
     */
    auto CompleteHalfCloseExchange(const std::shared_ptr<RelayState> &State)
        -> Net::awaitable<void>
    {
        State->Uploaded = co_await ReadUntilEof(State->Upstream);
        const auto Sent = co_await WriteAll(
            State->Upstream, std::span<const std::byte>(State->Response));
        EXPECT_TRUE(Sent.Succeeded());
        const auto Shutdown = co_await State->Upstream->WriteShutdown();
        EXPECT_TRUE(Shutdown.has_value());
    }

    template <typename Operation>
    auto RunIo(Net::io_context &Io, Operation OperationValue)
        -> void
    {
        std::exception_ptr Failure;
        Io.restart();
        Net::co_spawn(Io, std::move(OperationValue),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        if (Failure) std::rethrow_exception(Failure);
    }

    /** @brief 等待测试 stream provider 的操作预约退栈并核对物理退休。 */
    auto DrainStreamProvider(
        std::shared_ptr<ScriptedStreamProvider> Provider)
        -> Net::awaitable<void>
    {
        const auto Activity = Provider->Activity();
        if (!Activity)
        {
            ADD_FAILURE() << "stream provider must expose its activity owner";
            co_return;
        }
        const auto Drained = co_await Activity->Drain();
        EXPECT_TRUE(Drained);
        EXPECT_TRUE(Activity->IsRetired());
    }

    /** @brief 准备已认证会话的请求测试夹具。 */
    class Hysteria2StreamRequestTest : public ::testing::Test
    {
    protected:
        auto SetUp()
            -> void override
        {
            Fixture_ = MakeAuthFixture(Io_.get_executor());
            ASSERT_TRUE(Fixture_.Session->HandleRequest(MakeAuthRequest()).has_value());
            auto Pair = Prism::MakeMemoryPair(Io_.get_executor());
            auto Outbound = std::make_shared<Prism::MemStream>(std::move(Pair.first));
            auto Upstream = std::make_shared<Prism::MemStream>(std::move(Pair.second));
            Relay_ = std::make_shared<RelayState>(RelayState{
                std::make_shared<Prism::Memory::BytePool>(
                    Prism::Memory::BytePoolOptions{RelayBufferSize, 2U}),
                std::move(Outbound), std::move(Upstream)});
        }

        auto TearDown()
            -> void override
        {
            if (Child_)
            {
                Child_->Close();
            }
            else if (Provider_)
            {
                EXPECT_TRUE(Provider_->Close());
            }
            if (Fixture_.Session)
            {
                Fixture_.Session->Close();
            }
            if (Provider_)
            {
                RunIo(Io_, DrainStreamProvider(Provider_));
            }
        }

        [[nodiscard]] auto StartChild(std::vector<std::byte> Wire)
            -> std::shared_ptr<ScriptedStreamProvider>
        {
            Provider_ = std::make_shared<ScriptedStreamProvider>(
                Io_.get_executor(), std::move(Wire));
            auto Lease = Fixture_.Session->AcquireStream();
            if (!Lease) return {};
            Child_ = Prism::Hysteria2::StreamSess::Create(
                Prism::Hysteria2::StreamSess::Options{
                    .Executor = Io_.get_executor(),
                    .Id = 1,
                    .Provider = Provider_,
                    .AccountId = Fixture_.Session->AccountId(),
                    .Identity = std::string(Fixture_.Session->Identity()),
                    .Lease = std::move(*Lease),
                    .Services = MakeServices(Relay_),
                    .Completed = [this](std::uint64_t, Prism::Fault::Code Status)
                    {
                        ++CompletionCalls_;
                        CompletionStatus_ = Status;
                    }});
            return Provider_;
        }

        /**
         * @brief 检查完整请求与非 EOF 终态同次到达时不会拨号。
         * @param Error 注入底层读取的终态。
         * @param Expected 完成回执应保留的错误类型。
         */
        auto ExpectCompleteRequestFailure(std::error_code Error, Prism::Fault::Code Expected)
            -> void
        {
            const std::array<std::byte, 2> Tail{std::byte{0x51}, std::byte{0x52}};
            auto Provider = StartChild(MakeRawRequest("example.com:443", Tail));
            ASSERT_TRUE(Child_);
            ASSERT_TRUE(Provider);
            Provider->FinalReadFailure = Error;
            Child_->Start();
            RunIo(Io_, []() -> Net::awaitable<void> { co_return; }());

            EXPECT_EQ(Relay_->DialCalls, 0U);
            EXPECT_EQ(Relay_->RelayCalls, 0U);
            EXPECT_TRUE(Provider->Writes.empty());
            EXPECT_EQ(CompletionCalls_, 1U);
            EXPECT_EQ(CompletionStatus_, Expected);
            EXPECT_EQ(Provider->Reads, 1U);
        }

        Net::io_context Io_;
        AuthFixture Fixture_;
        std::shared_ptr<RelayState> Relay_;
        std::shared_ptr<ScriptedStreamProvider> Provider_;
        std::shared_ptr<Prism::Hysteria2::StreamSess> Child_;
        std::size_t CompletionCalls_{0};
        Prism::Fault::Code CompletionStatus_{Prism::Fault::Code::Success};
    };

    TEST_F(Hysteria2StreamRequestTest, QueuedRequestThenPeerFinAllowsResponse)
    {
        const std::array<std::byte, 4> Tail{
            std::byte{0x11}, std::byte{0x22}, std::byte{0x33}, std::byte{0x44}};
        const std::array<std::byte, 5> Response{
            std::byte{0xA1}, std::byte{0xA2}, std::byte{0xA3}, std::byte{0xA4}, std::byte{0xA5}};
        Relay_->Response.assign(Response.begin(), Response.end());
        const auto Provider = StartChild(MakeRawRequest("example.com:443", Tail));
        ASSERT_TRUE(Child_);
        ASSERT_TRUE(Provider);
        Provider->EmptyReadFailure = static_cast<std::error_code>(
            boost::system::error_code(boost::asio::error::eof));
        Child_->Start();

        RunIo(Io_, CompleteHalfCloseExchange(Relay_));

        EXPECT_EQ(Relay_->DialCalls, 1U);
        EXPECT_EQ(Relay_->RelayCalls, 1U);
        EXPECT_FALSE(Relay_->InitialFin);
        EXPECT_EQ(Relay_->Uploaded, std::vector<std::byte>(Tail.begin(), Tail.end()));
        EXPECT_EQ(CompletionCalls_, 1U);
        EXPECT_EQ(CompletionStatus_, Prism::Fault::Code::Success);
        EXPECT_EQ(Provider->Reads, 2U);
        EXPECT_TRUE(Provider->WriteShutdown);
        ASSERT_FALSE(Provider->Writes.empty());
        ASSERT_EQ(Provider->Writes.front().size(), 3U);
        EXPECT_EQ(Provider->Writes.front()[0], std::byte{0});
        EXPECT_EQ(Provider->Writes.front()[1], std::byte{0});
        EXPECT_EQ(Provider->Writes.front()[2], std::byte{0});
        std::vector<std::byte> ForwardedResponse;
        for (std::size_t Index = 1; Index < Provider->Writes.size(); ++Index)
        {
            ForwardedResponse.insert(
                ForwardedResponse.end(), Provider->Writes[Index].begin(),
                Provider->Writes[Index].end());
        }
        EXPECT_EQ(ForwardedResponse, std::vector<std::byte>(Response.begin(), Response.end()));
    }

    TEST_F(Hysteria2StreamRequestTest, Ipv6TargetRelaysBothDirectionsAfterPeerFin)
    {
        const auto ExpectedHost = Prism::Network::ParseHost("2001:db8::1");
        ASSERT_TRUE(ExpectedHost);
        const std::array<std::byte, 3> Tail{
            std::byte{0x11}, std::byte{0x22}, std::byte{0x33}};
        const std::array<std::byte, 3> Response{
            std::byte{0xA1}, std::byte{0xA2}, std::byte{0xA3}};
        Relay_->Response.assign(Response.begin(), Response.end());
        const auto Provider = StartChild(MakeRawRequest("[2001:db8::1]:8443", Tail));
        ASSERT_TRUE(Child_);
        ASSERT_TRUE(Provider);
        Provider->EmptyReadFailure = static_cast<std::error_code>(
            boost::system::error_code(boost::asio::error::eof));
        Child_->Start();

        RunIo(Io_, CompleteHalfCloseExchange(Relay_));

        ASSERT_EQ(Relay_->DialCalls, 1U);
        ASSERT_TRUE(Relay_->Target);
        EXPECT_EQ(Relay_->Target->Host, *ExpectedHost);
        EXPECT_EQ(Relay_->Target->Port, 8443U);
        EXPECT_EQ(Relay_->Target->Route, Prism::Network::RouteKind::Forward);
        EXPECT_EQ(Relay_->RelayCalls, 1U);
        EXPECT_EQ(Relay_->Uploaded, std::vector<std::byte>(Tail.begin(), Tail.end()));
        EXPECT_EQ(CompletionCalls_, 1U);
        EXPECT_EQ(CompletionStatus_, Prism::Fault::Code::Success);
        EXPECT_TRUE(Provider->WriteShutdown);
        ASSERT_GE(Provider->Writes.size(), 2U);
        std::vector<std::byte> ForwardedResponse;
        for (std::size_t Index = 1; Index < Provider->Writes.size(); ++Index)
        {
            ForwardedResponse.insert(ForwardedResponse.end(), Provider->Writes[Index].begin(),
                                     Provider->Writes[Index].end());
        }
        EXPECT_EQ(ForwardedResponse, std::vector<std::byte>(Response.begin(), Response.end()));
    }

    TEST_F(Hysteria2StreamRequestTest, BulkPayloadIsPreservedInBothDirections)
    {
        constexpr std::size_t PayloadSize = 4U * 1024U * 1024U;
        std::vector<std::byte> Payload(PayloadSize);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
        {
            Payload[Index] = static_cast<std::byte>((Index * 31U + Index / 251U) & 0xFFU);
        }
        Relay_->Response.assign(Payload.rbegin(), Payload.rend());
        const auto Provider = StartChild(MakeRawRequest("example.com:443", Payload));
        ASSERT_TRUE(Child_);
        ASSERT_TRUE(Provider);
        Provider->EmptyReadFailure = static_cast<std::error_code>(
            boost::system::error_code(boost::asio::error::eof));
        Child_->Start();

        RunIo(Io_, CompleteHalfCloseExchange(Relay_));

        EXPECT_EQ(Relay_->DialCalls, 1U);
        EXPECT_EQ(Relay_->RelayCalls, 1U);
        EXPECT_EQ(Relay_->Uploaded, Payload);
        EXPECT_EQ(CompletionCalls_, 1U);
        EXPECT_EQ(CompletionStatus_, Prism::Fault::Code::Success);
        EXPECT_TRUE(Provider->WriteShutdown);
        ASSERT_GE(Provider->Writes.size(), 2U);
        std::vector<std::byte> ForwardedResponse;
        ForwardedResponse.reserve(PayloadSize);
        for (std::size_t Index = 1; Index < Provider->Writes.size(); ++Index)
        {
            ForwardedResponse.insert(ForwardedResponse.end(), Provider->Writes[Index].begin(),
                                     Provider->Writes[Index].end());
        }
        EXPECT_EQ(ForwardedResponse, Relay_->Response);
    }

    TEST_F(Hysteria2StreamRequestTest, InvalidFrameTypeDoesNotDial)
    {
        auto Provider = StartChild({std::byte{0x40}, std::byte{0x02}});
        ASSERT_TRUE(Child_);
        ASSERT_TRUE(Provider);
        Child_->Start();
        RunIo(Io_, []() -> Net::awaitable<void> { co_return; }());

        EXPECT_EQ(Relay_->DialCalls, 0U);
        EXPECT_EQ(Relay_->RelayCalls, 0U);
        EXPECT_TRUE(Provider->Writes.empty());
        EXPECT_EQ(CompletionCalls_, 1U);
        EXPECT_EQ(CompletionStatus_, Prism::Fault::Code::BadMessage);
        EXPECT_EQ(Provider->Reads, 1U);
    }

    TEST_F(Hysteria2StreamRequestTest, TruncatedTargetWithEofDoesNotDial)
    {
        auto Wire = MakeRawRequest("example.com:443", {});
        Wire.resize(7U);
        auto Provider = StartChild(std::move(Wire));
        ASSERT_TRUE(Child_);
        ASSERT_TRUE(Provider);
        Provider->FinalReadFailure = static_cast<std::error_code>(
            boost::system::error_code(boost::asio::error::eof));
        Child_->Start();
        RunIo(Io_, []() -> Net::awaitable<void> { co_return; }());

        EXPECT_EQ(Relay_->DialCalls, 0U);
        EXPECT_EQ(Relay_->RelayCalls, 0U);
        EXPECT_TRUE(Provider->Writes.empty());
        EXPECT_EQ(CompletionCalls_, 1U);
        EXPECT_EQ(CompletionStatus_, Prism::Fault::Code::BadMessage);
        EXPECT_EQ(Provider->Reads, 1U);
    }

    TEST_F(Hysteria2StreamRequestTest, PartialRequestWithEofDoesNotDial)
    {
        auto Provider = StartChild({std::byte{0x44}});
        ASSERT_TRUE(Child_);
        ASSERT_TRUE(Provider);
        Provider->FinalReadFailure = static_cast<std::error_code>(
            boost::system::error_code(boost::asio::error::eof));
        Child_->Start();
        RunIo(Io_, []() -> Net::awaitable<void> { co_return; }());

        EXPECT_EQ(Relay_->DialCalls, 0U);
        EXPECT_EQ(Relay_->RelayCalls, 0U);
        EXPECT_TRUE(Provider->Writes.empty());
        EXPECT_EQ(CompletionCalls_, 1U);
        EXPECT_EQ(CompletionStatus_, Prism::Fault::Code::BadMessage);
        EXPECT_EQ(Provider->Reads, 1U);
    }

    TEST_F(Hysteria2StreamRequestTest, EmptyRequestWithEofKeepsEof)
    {
        auto Provider = StartChild({});
        ASSERT_TRUE(Child_);
        ASSERT_TRUE(Provider);
        Provider->EmptyReadFailure = static_cast<std::error_code>(
            boost::system::error_code(boost::asio::error::eof));
        Child_->Start();
        RunIo(Io_, []() -> Net::awaitable<void> { co_return; }());

        EXPECT_EQ(Relay_->DialCalls, 0U);
        EXPECT_EQ(Relay_->RelayCalls, 0U);
        EXPECT_TRUE(Provider->Writes.empty());
        EXPECT_EQ(CompletionCalls_, 1U);
        EXPECT_EQ(CompletionStatus_, Prism::Fault::Code::Eof);
        EXPECT_EQ(Provider->Reads, 1U);
    }

    TEST_F(Hysteria2StreamRequestTest, CompleteRequestWithSameReadEofAllowsResponse)
    {
        const std::array<std::byte, 4> Tail{
            std::byte{0x31}, std::byte{0x32}, std::byte{0x33}, std::byte{0x34}};
        const std::array<std::byte, 3> Response{
            std::byte{0xB1}, std::byte{0xB2}, std::byte{0xB3}};
        Relay_->Response.assign(Response.begin(), Response.end());
        const auto Provider = StartChild(MakeRawRequest("example.com:443", Tail));
        ASSERT_TRUE(Child_);
        ASSERT_TRUE(Provider);
        Provider->FinalReadFailure = static_cast<std::error_code>(
            boost::system::error_code(boost::asio::error::eof));
        Child_->Start();

        RunIo(Io_, CompleteHalfCloseExchange(Relay_));

        EXPECT_EQ(Relay_->DialCalls, 1U);
        EXPECT_EQ(Relay_->RelayCalls, 1U);
        EXPECT_FALSE(Relay_->InitialFin);
        EXPECT_EQ(Relay_->Uploaded, std::vector<std::byte>(Tail.begin(), Tail.end()));
        EXPECT_EQ(CompletionCalls_, 1U);
        EXPECT_EQ(CompletionStatus_, Prism::Fault::Code::Success);
        EXPECT_EQ(Provider->Reads, 1U);
        EXPECT_TRUE(Provider->WriteShutdown);
        std::vector<std::byte> ForwardedResponse;
        for (std::size_t Index = 1; Index < Provider->Writes.size(); ++Index)
        {
            ForwardedResponse.insert(
                ForwardedResponse.end(), Provider->Writes[Index].begin(),
                Provider->Writes[Index].end());
        }
        EXPECT_EQ(ForwardedResponse, std::vector<std::byte>(Response.begin(), Response.end()));
    }

    TEST_F(Hysteria2StreamRequestTest, SameReadResetAfterCompleteRequestPreservesFailure)
    {
        ExpectCompleteRequestFailure(
            std::make_error_code(std::errc::connection_reset), Prism::Fault::Code::ConnectionReset);
    }

    TEST_F(Hysteria2StreamRequestTest, SameReadCancelAfterCompleteRequestPreservesFailure)
    {
        ExpectCompleteRequestFailure(
            std::make_error_code(std::errc::operation_canceled), Prism::Fault::Code::Canceled);
    }

    TEST_F(Hysteria2StreamRequestTest, SameReadTimeoutAfterCompleteRequestPreservesFailure)
    {
        ExpectCompleteRequestFailure(
            std::make_error_code(std::errc::timed_out), Prism::Fault::Code::Timeout);
    }
} // namespace
