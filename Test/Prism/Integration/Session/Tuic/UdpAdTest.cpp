/**
 * @file UdpAdTest.cpp
 * @brief TUIC 类型化 UDP 出口绑定与连接、流租约契约。
 */
#include <Prism/Network/Packet/AssociationFactory.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>
#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <TestSupport/Prism/Provider/TuicFix.hpp>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;

    using Prism::Testing::TuicFactory::MakeConnectWire;
    using Prism::Testing::TuicFactory::MakePacketWire;
    using Prism::Testing::TuicFactory::RecordingDatagramProvider;
    using Prism::Testing::TuicFactory::ScriptedStreamProvider;
    using Prism::Testing::TuicFactory::TestExporter;
    using Prism::Testing::TuicFactory::TuicTestHarness;

    /** @brief 持有 TUIC 测试的 UDP 回显套接字和停止标志。 */
    struct UdpEchoState final
    {
        explicit UdpEchoState(Net::any_io_executor Executor)
            : Socket(std::make_shared<Udp::socket>(std::move(Executor),
                  Udp::endpoint(Net::ip::address_v4::loopback(), 0)))
        {
        }

        std::shared_ptr<Udp::socket> Socket;
        std::atomic<bool> Stopping{false};
    };

    auto StopEchoServer(const std::shared_ptr<UdpEchoState>& Echo)
        -> void
    {
        Echo->Stopping.store(true, std::memory_order_release);
        boost::system::error_code Error;
        Echo->Socket->cancel(Error);
        Echo->Socket->close(Error);
    }

    [[nodiscard]] auto EchoOnce(std::shared_ptr<UdpEchoState> Echo)
        -> Net::awaitable<bool>
    {
        std::array<std::byte, 256> Buffer{};
        Udp::endpoint Peer;
        boost::system::error_code Error;
        const auto Count = co_await Echo->Socket->async_receive_from(Net::buffer(Buffer), Peer,
            Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            if (Echo->Stopping.load(std::memory_order_acquire) || Error == Net::error::operation_aborted)
            {
                co_return false;
            }
            throw boost::system::system_error(Error);
        }
        (void)co_await Echo->Socket->async_send_to(Net::buffer(Buffer.data(), Count), Peer,
            Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            if (Echo->Stopping.load(std::memory_order_acquire) || Error == Net::error::operation_aborted)
            {
                co_return false;
            }
            throw boost::system::system_error(Error);
        }
        co_return true;
    }

    /** @brief 装饰真实 association，同时观察原测试的发送次数和载荷。 */
    class ObservedAssociation final : public Prism::Contract::DatagramAssoc
    {
    public:
        ObservedAssociation(std::unique_ptr<Prism::Contract::DatagramAssoc> Value, std::size_t& Calls,
            std::string& Payload)
            : Inner_(std::move(Value)), Calls_(Calls), Payload_(Payload)
        {
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

        [[nodiscard]] auto Send(Udp::endpoint Target, std::span<const std::uint8_t> Payload)
            -> Net::awaitable<Prism::Contract::DatagramSendResult> override
        {
            ++Calls_;
            co_return co_await Inner_->Send(std::move(Target), Payload);
        }

        [[nodiscard]] auto Receive(Prism::Contract::DatagramAddressFamily Family,
            std::span<std::uint8_t> Buffer)
            -> Net::awaitable<Prism::Contract::DatagramReceiveResult> override
        {
            auto Result = co_await Inner_->Receive(Family, Buffer);
            if (Result.Failure.Succeeded() && Result.Bytes <= Buffer.size())
                Payload_.assign(Buffer.begin(), Buffer.begin() + Result.Bytes);
            co_return Result;
        }

        [[nodiscard]] auto ReceivePacket(Prism::Contract::DatagramAddressFamily Family,
            std::span<std::uint8_t> Scratch)
            -> Net::awaitable<Prism::Contract::DatagramPacketResult> override
        {
            co_return co_await Inner_->ReceivePacket(Family, Scratch);
        }

        [[nodiscard]] auto Close() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            return Inner_->Close();
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return co_await Inner_->Drain();
        }

    private:
        std::unique_ptr<Prism::Contract::DatagramAssoc> Inner_;
        std::size_t& Calls_;
        std::string& Payload_;
    };

    /** @brief 创建受观察的关联；借用的计数和载荷须保持至关联销毁。 */
    class ObservedFactory final : public Prism::Contract::DatagramAssociationFactory
    {
    public:
        ObservedFactory(Udp::endpoint Target, std::size_t& Calls, std::string& Payload)
            : Target_(std::move(Target)), Calls_(Calls), Payload_(Payload), Inner_(nullptr)
        {
        }

        [[nodiscard]] auto Open(Net::any_io_executor Executor,
            Prism::Contract::DatagramAssociationLimits Limits)
            -> std::expected<std::unique_ptr<Prism::Contract::DatagramAssoc>, Prism::Fault::Failure> override
        {
            auto Value = Inner_.Open(std::move(Executor), Limits);
            if (!Value)
                return std::unexpected(Value.error());
            return std::unique_ptr<Prism::Contract::DatagramAssoc>(
                std::make_unique<ObservedAssociation>(std::move(*Value), Calls_, Payload_));
        }

        [[nodiscard]] auto Resolve(Prism::Network::Target)
            -> Net::awaitable<std::expected<Udp::endpoint, Prism::Fault::Failure>> override
        {
            co_return Target_;
        }

    private:
        Udp::endpoint Target_;
        std::size_t& Calls_;
        std::string& Payload_;
        Prism::Network::AssocFactory Inner_;
    };

    /** @brief 记录 datagram 会话报告并在正式终结报告后关闭回显 socket。 */
    struct UdpReportTask final
    {
        /** @brief 在终结报告后关闭的回显服务。 */
        std::shared_ptr<UdpEchoState> EchoServer;
        /** @brief 接收终结报告次数的外部计数器。 */
        std::size_t& ReportCalls;
        /** @brief 接收上行字节报告的外部计数器。 */
        std::uint64_t& ByteUploaded;
        /** @brief 接收下行字节报告的外部计数器。 */
        std::uint64_t& ByteDownloaded;
        /** @brief 接收终结报告的外部对象。 */
        Prism::Tuic::DatagramSessionReport& SessionReport;

        /**
         * @brief 汇总字节事件或在终结报告后关闭回显 socket。
         * @param Report 按值接收的会话报告。
         */
        auto Run(Prism::Tuic::DatagramSessionReport Report) const
            -> void
        {
            EXPECT_EQ(Report.AccountId, Prism::AccountId{8101});
            if (Report.Kind == Prism::Foundation::TrafficEventKind::Bytes)
            {
                ByteUploaded += Report.UploadedBytes;
                ByteDownloaded += Report.DownloadedBytes;
                return;
            }
            ++ReportCalls;
            SessionReport = Report;
            StopEchoServer(EchoServer);
        }

        /**
         * @brief 将报告转交给统计任务。
         * @param Report 按值接收的会话报告。
         */
        auto operator()(Prism::Tuic::DatagramSessionReport Report) const
            -> void
        {
            Run(std::move(Report));
        }
    };

    /**
     * @brief 记录会话报告后抛出测试用异常。
     * @details 引用须在回调移除前保持有效。
     */
    struct FailingUdpReport final
    {
        /** @brief 接收字节报告次数的外部计数器。 */
        std::size_t& ByteReports;
        /** @brief 接收非字节报告次数的外部计数器。 */
        std::size_t& CompletedReports;
        /** @brief 接收最近一次非字节报告的外部对象。 */
        std::optional<Prism::Tuic::DatagramSessionReport>& CompletedReport;

        /**
         * @brief 按报告类型记录结果并抛出相应异常。
         * @param Report 按值接收的会话报告。
         */
        auto operator()(Prism::Tuic::DatagramSessionReport Report) const
            -> void
        {
            if (Report.Kind == Prism::Foundation::TrafficEventKind::Bytes)
            {
                ++ByteReports;
                throw std::runtime_error("observer unavailable");
            }
            ++CompletedReports;
            CompletedReport = std::move(Report);
            throw std::system_error(std::make_error_code(std::errc::permission_denied));
        }
    };
} // namespace

TEST(TuicUdpAdmission, PreAuthProviderUsesTypedUdpEgressService)
{
    TuicTestHarness Harness;
    ASSERT_TRUE(Harness.Installed());
    auto EchoServer = std::make_shared<UdpEchoState>(Harness.Io.get_executor());
    const auto EchoEndpoint = EchoServer->Socket->local_endpoint();
    std::string EchoedPayload;
    std::size_t ExchangeCalls = 0;
    std::size_t ReportCalls = 0;
    std::uint64_t ByteUploaded = 0;
    std::uint64_t ByteDownloaded = 0;
    Prism::Tuic::DatagramSessionReport SessionReport{};

    Harness.Binding().Services.Associations =
        std::make_shared<ObservedFactory>(EchoEndpoint, ExchangeCalls, EchoedPayload);
    Harness.Binding().Services.ReportDatagramSession =
        UdpReportTask{EchoServer, ReportCalls, ByteUploaded, ByteDownloaded, SessionReport};

    auto Options = Harness.Configure();
    auto DatagramProvider = std::make_shared<RecordingDatagramProvider>(Harness.Io.get_executor());
    DatagramProvider->Inject(MakePacketWire());
    Options.OnDatagram(DatagramProvider);
    Harness.Io.run();

    EXPECT_FALSE(DatagramProvider->IsClosed());
    EXPECT_EQ(DatagramProvider->ReceiveCalls(), 0U);
    EXPECT_EQ(ExchangeCalls, 0U);

    Harness.Io.restart();
    bool EchoSucceeded = false;
    std::exception_ptr EchoError;
    Net::co_spawn(Harness.Io, EchoOnce(EchoServer),
        [&EchoSucceeded, &EchoError](std::exception_ptr Error, bool Result)
        {
            EchoError = std::move(Error);
            EchoSucceeded = Result;
        });
    auto AuthProvider =
        std::make_shared<ScriptedStreamProvider>(Harness.Io.get_executor(), Harness.ValidAuthWire());
    Options.OnUnidirectional(AuthProvider);
    Options.OnExporter(TestExporter);
    Harness.Io.run();

    EXPECT_EQ(Harness.Authenticator()->Calls(), 1U);
    EXPECT_EQ(ExchangeCalls, 1U);
    EXPECT_FALSE(EchoError);
    EXPECT_TRUE(EchoSucceeded);
    EXPECT_EQ(EchoedPayload, "udp-payload");
    EXPECT_EQ(DatagramProvider->ReceiveCalls(), 2U);
    EXPECT_EQ(DatagramProvider->SendCalls(), 1U);
    EXPECT_EQ(ReportCalls, 1U);
    EXPECT_EQ(ByteUploaded, std::string_view{"udp-payload"}.size());
    EXPECT_EQ(ByteDownloaded, EchoedPayload.size());
    EXPECT_EQ(SessionReport.Kind, Prism::Foundation::TrafficEventKind::Completed);
    EXPECT_EQ(SessionReport.AccountId, Prism::AccountId{8101});
    EXPECT_EQ(SessionReport.DatagramCount, 1U);
    EXPECT_EQ(SessionReport.UploadedBytes, std::string_view{"udp-payload"}.size());
    EXPECT_EQ(SessionReport.DownloadedBytes, EchoedPayload.size());
    EXPECT_EQ(Harness.AccountActiveConnections(), 1U);
    Harness.Io.restart();
    Options.OnClosed();
    Harness.Io.run();
    EXPECT_EQ(Harness.AccountActiveConnections(), 0U);
    Harness.CloseAndDrain(Options);
    StopEchoServer(EchoServer);
}

TEST(TuicUdpAdmission, ReportCallbackExceptionsDoNotOverwriteBusinessFailure)
{
    TuicTestHarness Harness;
    ASSERT_TRUE(Harness.Installed());
    auto EchoServer = std::make_shared<UdpEchoState>(Harness.Io.get_executor());
    const auto EchoEndpoint = EchoServer->Socket->local_endpoint();
    std::string EchoedPayload;
    std::size_t ExchangeCalls = 0;
    std::size_t ByteReports = 0;
    std::size_t CompletedReports = 0;
    std::optional<Prism::Tuic::DatagramSessionReport> CompletedReport;

    Harness.Binding().Services.Associations =
        std::make_shared<ObservedFactory>(EchoEndpoint, ExchangeCalls, EchoedPayload);
    Harness.Binding().Services.ReportDatagramSession =
        FailingUdpReport{ByteReports, CompletedReports, CompletedReport};

    auto Options = Harness.Configure();
    auto DatagramProvider = std::make_shared<RecordingDatagramProvider>(Harness.Io.get_executor());
    DatagramProvider->Inject(MakePacketWire());
    Options.OnDatagram(DatagramProvider);
    Harness.Io.run();

    Harness.Io.restart();
    bool EchoSucceeded = false;
    std::exception_ptr EchoError;
    Net::co_spawn(Harness.Io, EchoOnce(EchoServer),
        [&EchoSucceeded, &EchoError](std::exception_ptr Error, bool Result)
        {
            EchoError = std::move(Error);
            EchoSucceeded = Result;
        });
    Options.OnUnidirectional(
        std::make_shared<ScriptedStreamProvider>(Harness.Io.get_executor(), Harness.ValidAuthWire()));
    Options.OnExporter(TestExporter);
    Harness.Io.run();

    EXPECT_FALSE(EchoError);
    EXPECT_TRUE(EchoSucceeded);
    EXPECT_EQ(ExchangeCalls, 1U);
    EXPECT_EQ(ByteReports, 1U);
    EXPECT_EQ(CompletedReports, 1U);
    ASSERT_TRUE(CompletedReport);
    EXPECT_EQ(CompletedReport->Failure.Code, Prism::Fault::Code::IoError);
    EXPECT_EQ(CompletedReport->Failure.Native, std::make_error_code(std::errc::io_error));
    EXPECT_TRUE(DatagramProvider->IsClosed());

    Harness.Io.restart();
    Options.OnClosed();
    Harness.Io.run();
    Harness.CloseAndDrain(Options);
    StopEchoServer(EchoServer);
}

TEST(TuicUdpAdmission, DialFailureReleasesStreamLeaseButRetainsConnectionLease)
{
    TuicTestHarness Harness;
    ASSERT_TRUE(Harness.Installed());
    std::size_t DialCalls = 0;
    std::size_t CloseOwnerCalls = 0;
    Harness.Binding().Admission.CloseOwner =
        [&CloseOwnerCalls]() -> std::expected<void, Prism::Fault::Failure>
    {
        ++CloseOwnerCalls;
        return {};
    };
    Harness.Binding().Services.Dial = [&DialCalls](Prism::Tuic::DialRequest)
        -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>
    {
        ++DialCalls;
        co_return std::unexpected(Prism::Fault::FromNative(Prism::make_error_code(Prism::Error::IoError)));
    };

    auto Options = Harness.Configure();
    Options.OnUnidirectional(
        std::make_shared<ScriptedStreamProvider>(Harness.Io.get_executor(), Harness.ValidAuthWire()));
    Options.OnExporter(TestExporter);
    Harness.Io.run();
    EXPECT_EQ(Harness.AccountActiveConnections(), 1U);

    Harness.Io.restart();
    auto Bidi = std::make_shared<ScriptedStreamProvider>(Harness.Io.get_executor(), MakeConnectWire());
    Options.OnStream(Bidi);
    Harness.Io.run();

    EXPECT_EQ(DialCalls, 1U);
    EXPECT_TRUE(Bidi->IsClosed());
    EXPECT_EQ(Harness.AccountActiveStreams(), 0U);
    EXPECT_EQ(Harness.AccountActiveConnections(), 1U);
    Harness.Io.restart();
    Options.OnClosed();
    Harness.Io.run();
    EXPECT_EQ(CloseOwnerCalls, 1U);
    EXPECT_EQ(Harness.AccountActiveConnections(), 0U);
    Harness.CloseAndDrain(Options);
}

TEST(TuicUdpAdmission, StoppedExecutorRetainsConnectionLeaseUntilCloseReceiptIsRetried)
{
    TuicTestHarness Harness;
    ASSERT_TRUE(Harness.Installed());
    std::size_t CloseOwnerCalls = 0;
    Harness.Binding().Admission.CloseOwner =
        [&CloseOwnerCalls]() -> std::expected<void, Prism::Fault::Failure>
    {
        ++CloseOwnerCalls;
        return {};
    };
    auto Options = Harness.Configure();
    Options.OnUnidirectional(
        std::make_shared<ScriptedStreamProvider>(Harness.Io.get_executor(), Harness.ValidAuthWire()));
    Options.OnExporter(TestExporter);
    Harness.Io.run();
    ASSERT_EQ(Harness.AccountActiveConnections(), 1U);

    Options.OnClosed();
    EXPECT_EQ(Harness.AccountActiveConnections(), 1U);
    EXPECT_EQ(CloseOwnerCalls, 0U);

    Harness.Io.restart();
    Options.OnClosed();
    Harness.Io.run();
    EXPECT_EQ(Harness.AccountActiveConnections(), 0U);
    EXPECT_EQ(CloseOwnerCalls, 1U);
    Harness.CloseAndDrain(Options);
}
