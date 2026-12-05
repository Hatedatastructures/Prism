/**
 * @file H2Trans.cpp
 * @brief TrustTunnel HTTP/2 传输、关闭和握手失败的测试。
 */

#include <expected>
#include <array>
#include <system_error>
#include <string>
#include <vector>
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/TlsStream.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/CarrierAct.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/ClientIo.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/Http2/Client.hpp>
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Contract/Io/CarrClsAck.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <memory>
#include <optional>

#include "DgramHelp.hpp"

namespace
{
    using Transport = Trusttunnel::Detail::H2Carrier;
    using WriteResult = std::expected<void, Prism::Fault::Failure>;

    template <typename Expected>
    [[nodiscard]] auto ExpectedErrorCode(const Expected &Value)
        -> unsigned int
    {
        if (Value)
        {
            return 0U;
        }
        return static_cast<unsigned int>(Value.error().Code);
    }

    auto NoopHttp2Write(std::int32_t, std::span<const std::byte>)
        -> Net::awaitable<WriteResult>
    {
        co_return WriteResult{};
    }

    auto ReadQueuedData(const std::shared_ptr<Transport>& Stream, std::size_t& Blocks, std::size_t& Eof)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 1> Buffer{};
        while (Blocks < 64)
        {
            const auto Part = co_await Stream->ReadSome(Buffer);
            EXPECT_FALSE(Part.Failure.Failed());
            EXPECT_EQ(Part.Bytes, 1u);
            if (Part.Failure.Failed() || Part.Bytes != 1u)
                co_return;
            ++Blocks;
        }
        const auto End = co_await Stream->ReadSome(Buffer);
        Eof = End.Bytes;
        EXPECT_EQ(End.Failure.Code, Prism::Fault::Code::Eof);
    }

    auto ReadManyFrames(const std::shared_ptr<Transport>& Stream)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 1> Buffer{};
        for (std::size_t Index = 0; Index < 80; ++Index)
        {
            const auto Part = co_await Stream->ReadSome(Buffer);
            EXPECT_EQ(Part.Bytes, 1U);
            EXPECT_FALSE(Part.Failure.Failed());
            if (Part.Bytes != 1U || Part.Failure.Failed())
                co_return;
            EXPECT_EQ(Buffer[0], static_cast<std::byte>(Index));
        }
        const auto End = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(End.Bytes, 0U);
        EXPECT_EQ(End.Failure.Code, Prism::Fault::Code::Eof);
        const auto Written = co_await Stream->WriteSome(Buffer);
        EXPECT_EQ(Written.Bytes, 1U);
        EXPECT_FALSE(Written.Failure.Failed());
        EXPECT_TRUE(Stream->Close());
        const auto Drained = co_await Stream->Activity()->Drain();
        EXPECT_TRUE(Drained);
        EXPECT_TRUE(Stream->Activity()->IsRetired());
    }

    /** @brief 将写入内容追加到测试记录的回调。 */
    struct OrderedWrite final
    {
        /** @brief 借用的写入顺序记录，须在回调执行期间有效。 */
        std::string* Order;

        auto operator()(std::int32_t, std::span<const std::byte> Data) const
            -> Net::awaitable<WriteResult>
        {
            Order->append(reinterpret_cast<const char*>(Data.data()), Data.size());
            co_return WriteResult{};
        }
    };
    /** @brief 观察封止和退休状态的载体活动测试替身。 */
    class TrusttunnelActivityProbe final : public Prism::Contract::CarrAct
    {
    public:
        explicit TrusttunnelActivityProbe(Net::any_io_executor Executor) : Executor_(std::move(Executor))
        {
        }

        auto Seal() noexcept
            -> void override
        {
            Sealed_ = true;
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_;
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            if (!Sealed_)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            Retired_ = true;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

    private:
        Net::any_io_executor Executor_;
        bool Sealed_{false};
        bool Retired_{false};
    };
    /** @brief 以关闭确认标记控制排空结果的测试回执。 */
    class TrusttunnelCloseReceiptProbe final : public Prism::Contract::CarrClsAck
    {
    public:
        auto ConfirmExternalClose() noexcept
            -> void override
        {
            Confirmed = true;
        }

        auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            if (!Confirmed)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        bool Confirmed{false};
    };

    /** @brief 记录写入半关闭回调是否执行。 */
    struct OrderedFinish final
    {
        /** @brief 借用的完成标志，须在回调执行期间有效。 */
        bool* Finished;

        auto operator()(std::int32_t) const
            -> Net::awaitable<WriteResult>
        {
            *Finished = true;
            co_return WriteResult{};
        }
    };

    auto WriteThenFinish(const std::shared_ptr<Transport>& Stream)
        -> Net::awaitable<void>
    {
        const std::array<std::byte, 1> Byte{std::byte{'A'}};
        const auto Written = co_await Stream->WriteSome(Byte);
        EXPECT_EQ(Written.Bytes, 1u);
        EXPECT_FALSE(Written.Failure.Failed());
        const auto FinishResult = co_await Stream->WriteShutdown();
        EXPECT_TRUE(FinishResult);
    }

    auto ReadLargePayload(const std::shared_ptr<Transport>& Stream, std::vector<std::byte>& Received)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 4096> Buffer{};
        while (true)
        {
            const auto Part = co_await Stream->ReadSome(Buffer);
            if (Part.Bytes == 0)
            {
                EXPECT_EQ(Part.Failure.Code, Prism::Fault::Code::Eof);
                co_return;
            }
            EXPECT_FALSE(Part.Failure.Failed());
            if (Part.Bytes > Buffer.size())
                co_return;
            const auto End = Buffer.begin() + static_cast<std::ptrdiff_t>(Part.Bytes);
            Received.insert(Received.end(), Buffer.begin(), End);
            if (Part.Failure.Failed())
                co_return;
        }
    }

    /** @brief 保存分段读取的数据、字节数和终态。 */
    struct ReadTerminalObservation final
    {
        /** @brief 所有读取拼接后的数据。 */
        std::vector<std::byte> Data;
        /** @brief 每次读取交付的字节数。 */
        std::array<std::size_t, 6> Counts{};
        /** @brief 最后两次读取交付的终态。 */
        std::array<Prism::Fault::Failure, 2> Terminal{};
    };

    /**
     * @brief 读取排队数据并重复读取终态。
     * @param Stream 接收数据的 HTTP/2 传输。
     * @param[out] Observation 保存各次读取结果。
     * @return 等待读取和断言结束。
     */
    auto ReadQueuedDataAndRepeatTerminal(const std::shared_ptr<Transport>& Stream,
                                         const std::shared_ptr<ReadTerminalObservation>& Observation)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 2> Buffer{};
        for (std::size_t Index = 0; Index < Observation->Counts.size(); ++Index)
        {
            const auto Part = co_await Stream->ReadSome(Buffer);
            EXPECT_LE(Part.Bytes, Buffer.size());
            if (Part.Bytes > Buffer.size())
                co_return;
            Observation->Counts[Index] = Part.Bytes;
            Observation->Data.insert(Observation->Data.end(), Buffer.begin(),
                                     Buffer.begin() + static_cast<std::ptrdiff_t>(Part.Bytes));
            if (Index >= 4)
                Observation->Terminal[Index - 4] = Part.Failure;
            if (Index < 4)
                EXPECT_FALSE(Part.Failure.Failed());
        }
    }
}

TEST(TrusttunnelHttp2Transport, ManySmallFramesPreserveDataAndReadHalfClose)
{
    Net::io_context IoContext;
    const auto Stream = std::make_shared<Transport>(
        Transport::Options{IoContext.get_executor(), Transport::WriteCb{NoopHttp2Write},
                           Transport::FinishCb{}, Transport::CloseCb{}});
    Stream->BindStream(1);
    for (std::size_t Index = 0; Index < 80; ++Index)
    {
        const std::array<std::byte, 1> Data{static_cast<std::byte>(Index)};
        Stream->Push(Data);
    }
    Stream->NotifyEof();
    RunCoro(IoContext, ReadManyFrames(Stream));
}

TEST(TrusttunnelHttp2Transport, EofSurvivesFullReceiveQueue)
{
    Net::io_context IoContext;
    auto Stream = std::make_shared<Transport>(
        Transport::Options{IoContext.get_executor(), Transport::WriteCb{NoopHttp2Write},
                           Transport::FinishCb{}, Transport::CloseCb{}});
    const std::array<std::byte, 1> Byte{std::byte{'x'}};
    for (std::size_t Index = 0; Index < 64; ++Index)
    {
        Stream->Push(Byte);
    }
    Stream->NotifyEof();

    std::size_t Blocks = 0;
    std::size_t Eof = 1;
    RunCoro(IoContext, ReadQueuedData(Stream, Blocks, Eof));
    EXPECT_EQ(Blocks, 64u);
    EXPECT_EQ(Eof, 0u);
}

TEST(TrusttunnelHttp2Transport, FinishIsQueuedAfterData)
{
    Net::io_context IoContext;
    std::string Order;
    bool Finished = false;
    auto Stream = std::make_shared<Transport>(
        Transport::Options{IoContext.get_executor(), Transport::WriteCb{OrderedWrite{&Order}},
                           Transport::FinishCb{OrderedFinish{&Finished}}, Transport::CloseCb{}});
    Stream->BindStream(1);
    RunCoro(IoContext, WriteThenFinish(Stream));
    EXPECT_EQ(Order, "A");
    EXPECT_TRUE(Finished);
}

TEST(TrusttunnelHttp2Transport, LargeInboundDataSurvivesWindowRefresh)
{
    Net::io_context IoContext;
    auto Stream = std::make_shared<Transport>(
        Transport::Options{IoContext.get_executor(), Transport::WriteCb{NoopHttp2Write},
                           Transport::FinishCb{}, Transport::CloseCb{}});
    const std::vector<std::byte> Payload(128 * 1024, std::byte{0x4C});
    Stream->Push(Payload);
    Stream->NotifyEof();

    std::vector<std::byte> Received;
    RunCoro(IoContext, ReadLargePayload(Stream, Received));
    EXPECT_EQ(Received, Payload);
}

TEST(TrusttunnelHttp2Transport, DeliversQueuedDataBeforeStickyNativeReadFailure)
{
    Net::io_context IoContext;
    auto Stream = std::make_shared<Transport>(
        Transport::Options{IoContext.get_executor(), Transport::WriteCb{NoopHttp2Write},
                           Transport::FinishCb{}, Transport::CloseCb{}});
    const std::array<std::byte, 3> First{std::byte{'a'}, std::byte{'b'}, std::byte{'c'}};
    const std::array<std::byte, 4> Second{std::byte{'d'}, std::byte{'e'}, std::byte{'f'}, std::byte{'g'}};
    const auto Native = std::make_error_code(std::errc::connection_reset);
    const auto Failure = Prism::Fault::FromNative(Native);
    Stream->Push(First);
    Stream->Push(Second);
    Stream->NotifyReadTerminal(Failure);
    const auto Observation = std::make_shared<ReadTerminalObservation>();

    RunCoro(IoContext, ReadQueuedDataAndRepeatTerminal(Stream, Observation));

    const std::array<std::byte, 7> Expected{std::byte{'a'}, std::byte{'b'}, std::byte{'c'}, std::byte{'d'},
                                            std::byte{'e'}, std::byte{'f'}, std::byte{'g'}};
    EXPECT_EQ(Observation->Data, std::vector<std::byte>(Expected.begin(), Expected.end()));
    EXPECT_EQ(Observation->Counts, (std::array<std::size_t, 6>{2U, 1U, 2U, 2U, 0U, 0U}));
    EXPECT_EQ(Observation->Terminal[0].Code, Failure.Code);
    EXPECT_EQ(Observation->Terminal[0].Native, Native);
    EXPECT_EQ(Observation->Terminal[1].Code, Failure.Code);
    EXPECT_EQ(Observation->Terminal[1].Native, Native);
    IoContext.restart();
    const auto Retired = Stream->Close();
    ASSERT_TRUE(Retired) << ExpectedErrorCode(Retired);
    IoContext.restart();
    std::expected<void, Prism::Fault::Failure> Drain;
    RunCoro(IoContext, [&]() -> Net::awaitable<void> { Drain = co_await Stream->Activity()->Drain(); }());
    ASSERT_TRUE(Drain) << ExpectedErrorCode(Drain);
}

TEST(TrusttunnelHttp2Transport, DeliversQueuedDataBeforeStickyCanceledRead)
{
    Net::io_context IoContext;
    auto Stream = std::make_shared<Transport>(
        Transport::Options{IoContext.get_executor(), Transport::WriteCb{NoopHttp2Write},
                           Transport::FinishCb{}, Transport::CloseCb{}});
    const std::array<std::byte, 3> First{std::byte{'x'}, std::byte{'y'}, std::byte{'z'}};
    const std::array<std::byte, 4> Second{std::byte{'1'}, std::byte{'2'}, std::byte{'3'}, std::byte{'4'}};
    const auto Native = std::make_error_code(std::errc::operation_canceled);
    const auto Failure = Prism::Fault::FromNative(Native);
    Stream->Push(First);
    Stream->Push(Second);
    Stream->NotifyReadTerminal(Failure);
    const auto Observation = std::make_shared<ReadTerminalObservation>();

    RunCoro(IoContext, ReadQueuedDataAndRepeatTerminal(Stream, Observation));

    const std::array<std::byte, 7> Expected{std::byte{'x'}, std::byte{'y'}, std::byte{'z'}, std::byte{'1'},
                                            std::byte{'2'}, std::byte{'3'}, std::byte{'4'}};
    EXPECT_EQ(Observation->Data, std::vector<std::byte>(Expected.begin(), Expected.end()));
    EXPECT_EQ(Observation->Counts, (std::array<std::size_t, 6>{2U, 1U, 2U, 2U, 0U, 0U}));
    EXPECT_EQ(Observation->Terminal[0].Code, Prism::Fault::Code::Canceled);
    EXPECT_EQ(Observation->Terminal[0].Native, Native);
    EXPECT_EQ(Observation->Terminal[1].Code, Prism::Fault::Code::Canceled);
    EXPECT_EQ(Observation->Terminal[1].Native, Native);
    IoContext.restart();
    const auto Closed = Stream->Close();
    ASSERT_TRUE(Closed) << ExpectedErrorCode(Closed);
    IoContext.restart();
    std::expected<void, Prism::Fault::Failure> Drain;
    RunCoro(IoContext, [&]() -> Net::awaitable<void> { Drain = co_await Stream->Activity()->Drain(); }());
    ASSERT_TRUE(Drain) << ExpectedErrorCode(Drain);
}

TEST(TrusttunnelHttp2Transport, DeliversQueuedDataBeforeStickyReadEof)
{
    Net::io_context IoContext;
    auto Stream = std::make_shared<Transport>(
        Transport::Options{IoContext.get_executor(), Transport::WriteCb{NoopHttp2Write},
                           Transport::FinishCb{}, Transport::CloseCb{}});
    const std::array<std::byte, 3> First{std::byte{'a'}, std::byte{'b'}, std::byte{'c'}};
    const std::array<std::byte, 4> Second{std::byte{'d'}, std::byte{'e'}, std::byte{'f'}, std::byte{'g'}};
    const Prism::Fault::Failure Failure{Prism::Fault::Code::Eof};
    Stream->Push(First);
    Stream->Push(Second);
    Stream->NotifyReadTerminal(Failure);
    const auto Observation = std::make_shared<ReadTerminalObservation>();

    RunCoro(IoContext, ReadQueuedDataAndRepeatTerminal(Stream, Observation));

    EXPECT_EQ(Observation->Counts, (std::array<std::size_t, 6>{2U, 1U, 2U, 2U, 0U, 0U}));
    EXPECT_EQ(Observation->Terminal[0].Code, Prism::Fault::Code::Eof);
    EXPECT_EQ(Observation->Terminal[1].Code, Prism::Fault::Code::Eof);
    const std::array<std::byte, 7> Expected{std::byte{'a'}, std::byte{'b'}, std::byte{'c'}, std::byte{'d'},
                                            std::byte{'e'}, std::byte{'f'}, std::byte{'g'}};
    EXPECT_EQ(Observation->Data, std::vector<std::byte>(Expected.begin(), Expected.end()));
    IoContext.restart();
    const auto Closed = Stream->Close();
    ASSERT_TRUE(Closed) << ExpectedErrorCode(Closed);
    IoContext.restart();
    std::expected<void, Prism::Fault::Failure> Drain;
    RunCoro(IoContext, [&]() -> Net::awaitable<void> { Drain = co_await Stream->Activity()->Drain(); }());
    ASSERT_TRUE(Drain) << ExpectedErrorCode(Drain);
}

namespace
{
    using TlsStreamResult = std::expected<Prism::Transport::Encrypted::SharedStream, Prism::Fault::Failure>;
    /** @brief 携带 TLS 装配失败场景的载体，借用上下文和结果至协程结束。 */
    struct TlsSetupFailureRequest final
    {
        Prism::SharedIoCarrier Raw;
        Ssl::context* Context;
        std::optional<TlsStreamResult>* Result;
        std::optional<Prism::Fault::Failure>* AdmissionFailure;
    };

    auto RunTlsSetupFailure(TlsSetupFailureRequest Request)
        -> Net::awaitable<void>
    {
        auto Prepared = co_await Prism::Contract::InboundAdm::Prepare(Request.Raw);
        if (!Prepared)
        {
            Request.AdmissionFailure->emplace(Prepared.error());
            co_return;
        }
        auto Admission = std::move(*Prepared);
        *Request.Result = co_await Trusttunnel::Detail::ConnectHttp2Tls(
            Trusttunnel::Detail::Http2TlsClientRequest{.Raw = std::move(Request.Raw),
                                                       .SslContext = *Request.Context,
                                                       .ServerName = std::string(256, 'x')},
            Admission);
    }
}

TEST(TrusttunnelHttp2Transport, AcceptedOwnerPreservesFailureAndReportsPhysicalRetirement)
{
    Net::io_context IoContext;
    const auto Native = std::make_error_code(std::errc::broken_pipe);
    auto Lifecycle = std::make_shared<Trusttunnel::Detail::CarrierLifecycle>(IoContext.get_executor());
    Lifecycle->RecordFailure(Prism::Fault::FromNative(Native));
    auto Binding = Trusttunnel::MakeWireAuthBinding(Trusttunnel::ServerConfig{"user", "password"}, {});
    std::weak_ptr<const Trusttunnel::WireAuth> BindingReceipt = Binding;
    auto CarrierTransport = std::make_shared<Transport>(
        Transport::Options{IoContext.get_executor(), Transport::WriteCb{NoopHttp2Write},
                           Transport::FinishCb{}, Transport::CloseCb{}});
    auto Owner = std::make_shared<Trusttunnel::Detail::CarrOwner>(
        Trusttunnel::Detail::CarrierOwnerLayers{CarrierTransport, {}, {}, Lifecycle, Binding});
    Binding.reset();
    ASSERT_FALSE(BindingReceipt.expired());
    auto Front = std::make_shared<TrusttunnelActivityProbe>(IoContext.get_executor());
    auto Receipt = std::make_shared<TrusttunnelCloseReceiptProbe>();
    auto Activity =
        std::make_shared<Trusttunnel::Detail::CarrierAct<Trusttunnel::Detail::CarrOwner>>(
            Front, Owner, Receipt);

    std::expected<void, Prism::Fault::Failure> DrainResult;
    RunCoro(IoContext, [&]() -> Net::awaitable<void> { DrainResult = co_await Activity->Drain(); }());

    ASSERT_FALSE(DrainResult);
    EXPECT_EQ(DrainResult.error().Native, Native);
    EXPECT_TRUE(Owner->IsRetired());
    EXPECT_TRUE(Activity->IsRetired());
    EXPECT_TRUE(BindingReceipt.expired());
    EXPECT_TRUE(Receipt->Confirmed);
}

TEST(TrusttunnelHttp2Transport, ClientAcceptedOwnerRetainsNativeCauseAfterRetirement)
{
    Net::io_context IoContext;
    const auto Native = std::make_error_code(std::errc::connection_reset);
    auto State = std::make_shared<Trusttunnel::Detail::Http2ClientState>(IoContext.get_executor());
    State->Transport = std::make_shared<Transport>(
        Transport::Options{IoContext.get_executor(), Transport::WriteCb{NoopHttp2Write},
                           Transport::FinishCb{}, Transport::CloseCb{}});
    State->Lifecycle->RecordFailure(Prism::Fault::FromNative(Native));
    State->Carrier = std::make_shared<Trusttunnel::Detail::CarrOwner>(
        Trusttunnel::Detail::CarrierOwnerLayers{State->Transport, {}, {}, State->Lifecycle, {}});
    auto Accepted =
        std::make_shared<Trusttunnel::Detail::ClientIo<Trusttunnel::Detail::Http2ClientState>>(
            State);
    std::expected<void, Prism::Fault::Failure> DrainResult;

    RunCoro(IoContext,
            [&]() -> Net::awaitable<void>
            {
                const auto Closed = Accepted->Close();
                EXPECT_TRUE(Closed);
                DrainResult = co_await Accepted->Activity()->Drain();
            }());

    ASSERT_FALSE(DrainResult);
    EXPECT_EQ(DrainResult.error().Native, Native);
    EXPECT_TRUE(Accepted->Activity()->IsRetired());
    EXPECT_TRUE(State->IsRetired());
}

TEST(TrusttunnelHttp2Transport, Http2TlsSetupFailureRetiresAdmissionTicket)
{
    Net::io_context IoContext;
    Tcp::socket Socket(IoContext.get_executor());
    auto Raw = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
    Ssl::context Tls(Ssl::context::tlsv13_client);
    std::optional<TlsStreamResult> Result;
    std::optional<Prism::Fault::Failure> AdmissionFailure;

    RunCoro(IoContext, RunTlsSetupFailure(TlsSetupFailureRequest{Raw, &Tls, &Result, &AdmissionFailure}));

    ASSERT_FALSE(AdmissionFailure.has_value());
    ASSERT_TRUE(Result.has_value());
    ASSERT_FALSE(Result->has_value());
    EXPECT_EQ(Result->error().Code, Prism::Fault::Code::TlsHsfail);
    EXPECT_FALSE(Result->error().Native);
    EXPECT_FALSE(Raw->IsOpen());
}

namespace
{
    /** @brief 持有探针用的 TCP 客户端和可靠服务端。 */
    struct ProbeConnection final
    {
        std::shared_ptr<Prism::Transport::Reliable> Server;
        std::shared_ptr<Tcp::socket> Client;
    };
    /** @brief 携带握手容量耗尽后的退休场景资源；借用状态须活到协程结束。 */
    struct HandshakeCapacityRetirementRequest final
    {
        Prism::SharedIoCarrier Inbound;
        std::shared_ptr<Tcp::socket> Peer;
        std::array<Prism::SharedIoCarrier, 8> CapacityOwners;
        Ssl::context* Context;
        std::optional<Prism::Fault::Failure>* Result;
        std::weak_ptr<Prism::Transport::TlsStream>* TlsReceipt;
        bool* HandshakeCompleted;
        Prism::Fault::Failure Cause;
    };

    [[nodiscard]] auto MakeProbeConnection(Tcp::acceptor& Listener)
        -> ProbeConnection
    {
        auto Client = std::make_shared<Tcp::socket>(Listener.get_executor());
        Client->connect(Listener.local_endpoint());
        Tcp::socket Server(Listener.get_executor());
        Listener.accept(Server);
        return {std::make_shared<Prism::Transport::Reliable>(std::move(Server)), std::move(Client)};
    }

    auto RunHandshakeCapacityRetirement(HandshakeCapacityRetirementRequest Request)
        -> Net::awaitable<void>
    {
        auto Prepared = co_await Prism::Contract::InboundAdm::Prepare(Request.Inbound);
        if (!Prepared)
        {
            Request.Result->emplace(Prepared.error());
            co_return;
        }
        auto Admission = std::move(*Prepared);
        if (!Request.Peer || !Request.Peer->is_open())
        {
            Request.Result->emplace(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            co_return;
        }
        for (const auto& Owner : Request.CapacityOwners)
        {
            const auto Tracked = Admission.Track(Owner);
            if (!Tracked)
            {
                Request.Result->emplace(Tracked.error());
                co_return;
            }
        }
        auto Stream = std::make_shared<Prism::Transport::TlsStream>(
            Prism::Transport::Connector(Request.Inbound), *Request.Context);
        *Request.TlsReceipt = Stream;
        Stream->async_handshake(Net::ssl::stream_base::server,
                                [Completed = Request.HandshakeCompleted](boost::system::error_code) -> void
                                { *Completed = true; });
        const auto Failure = co_await Trusttunnel::Detail::RetireHttp2HandshakeFailure(
            Admission,
            Prism::Transport::Encrypted::HandshakeResult{Request.Cause,
                                                         std::move(Stream),
                                                         {},
                                                         {}});
        Request.Result->emplace(Failure);
    }
}

TEST(TrusttunnelHttp2Transport, TlsHandshakeCapacityRejectionRetiresEncryptedOwner)
{
    Net::io_context IoContext;
    Tcp::acceptor Listener(IoContext, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
    auto InboundPair = MakeProbeConnection(Listener);
    std::array<Prism::SharedIoCarrier, 8> CapacityOwners{};
    for (auto& Owner : CapacityOwners)
    {
        auto Pair = MakeProbeConnection(Listener);
        Owner = std::move(Pair.Server);
    }
    Ssl::context Context(Ssl::context::tlsv13_server);
    std::optional<Prism::Fault::Failure> Result;
    std::weak_ptr<Prism::Transport::TlsStream> TlsReceipt;
    bool HandshakeCompleted = false;
    const auto Native = std::make_error_code(std::errc::broken_pipe);
    const Prism::Fault::Failure Cause{Prism::Fault::Code::TlsHsfail, Native};

    RunCoro(IoContext,
            RunHandshakeCapacityRetirement(HandshakeCapacityRetirementRequest{
                InboundPair.Server, InboundPair.Client, CapacityOwners, &Context, &Result, &TlsReceipt,
                &HandshakeCompleted, Cause}));

    ASSERT_TRUE(Result.has_value());
    EXPECT_EQ(Result->Code, Cause.Code);
    EXPECT_EQ(Result->Native, Native);
    EXPECT_TRUE(HandshakeCompleted);
    EXPECT_TRUE(TlsReceipt.expired());
    EXPECT_FALSE(InboundPair.Server->IsOpen());
    for (const auto& Owner : CapacityOwners)
    {
        EXPECT_FALSE(Owner->IsOpen());
    }
}
