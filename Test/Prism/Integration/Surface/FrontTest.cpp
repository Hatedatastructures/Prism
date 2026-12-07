/**
 * @file FrontTest.cpp
 * @brief QUIC 入口、协议注册和适配器集成测试。
 */

#include <Prism/Application/Composition/Builtin/Protocols.hpp>
#include <Prism/Application/Composition/ProtocolCatalog.hpp>
#include <Prism/Network/Boundary/QuicGateway.hpp>
#include <Prism/Network/Boundary/QuicRegistry.hpp>
#include <Prism/Protocols/Transport/Quic/PacketLink.hpp>
#include <Prism/Protocols/Transport/Quic/StreamLink.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <memory>
#include <span>
#include <system_error>
#include <TestSupport/Prism/Provider/QuicFact.hpp>
#include <TestSupport/Prism/Provider/QuicStreamAct.hpp>
#include <utility>

namespace
{

    namespace Net = boost::asio;

    [[nodiscard]] auto MakeGatewayOptions(const std::size_t MaxConnections = 4096U)
        -> Prism::Boundary::QuicPacketGatewayOptions
    {
        auto Budget = std::make_shared<Prism::Boundary::QuicBudget>(
            Prism::Boundary::QuicAdmissionBudgetLimits{MaxConnections});
        return Prism::Boundary::QuicPacketGatewayOptions{.AdmissionBudget = std::move(Budget)};
    }

    /** @brief 模拟 QUIC 数据报提供者，可返回超出缓冲区的接收长度。 */
    class FakeDatagramProvider final : public Prism::Quic::DatagramProvider
    {
    public:
        explicit FakeDatagramProvider(Net::any_io_executor Executor) : Executor_(std::move(Executor))
        {
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto Receive(std::span<std::byte>, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            Error.clear();
            if (OverreportReceive_)
            {
                co_return 5;
            }
            co_return 0;
        }

        [[nodiscard]] auto Send(std::span<const std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            Error.clear();
            co_return Buffer.size();
        }

        auto Close()
            -> void override
        {
            Closed_ = true;
        }

        auto Cancel()
            -> void override
        {
            Cancelled_ = true;
        }

        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override
        {
            return Closed_;
        }

        bool Cancelled_{false};
        bool OverreportReceive_{false};

    private:
        Net::any_io_executor Executor_;
        bool Closed_{false};
    };

    /** @brief 模拟 QUIC 流提供者，可超报读写长度并跟踪活动。 */
    class FakeStreamProvider final : public Prism::Quic::StreamProvider
    {
    public:
        explicit FakeStreamProvider(Net::any_io_executor Executor)
            : Executor_(std::move(Executor)),
              Activity_(std::make_shared<Prism::Testing::Quic::StreamAction>(Executor_))
        {
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        [[nodiscard]] auto Read(std::span<std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            const auto Operation = Activity_->BeginOperation();
            Error.clear();
            if (!Operation)
            {
                Error = std::make_error_code(std::errc::operation_canceled);
                co_return 0;
            }
            if (OverreportRead_)
            {
                co_return Buffer.size() + 1;
            }
            co_return 0;
        }

        [[nodiscard]] auto Write(std::span<const std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            const auto Operation = Activity_->BeginOperation();
            Error.clear();
            if (!Operation)
            {
                Error = std::make_error_code(std::errc::operation_canceled);
                co_return 0;
            }
            if (OverreportWrite_)
            {
                co_return Buffer.size() + 1;
            }
            co_return Buffer.size();
        }

        auto Close()
            -> ControlResult override
        {
            Closed_ = true;
            Activity_->CompleteClose();
            return {};
        }

        auto ShutdownWrite()
            -> Net::awaitable<Prism::Quic::StreamProvider::ShutdownResult> override
        {
            const auto Operation = Activity_->BeginOperation();
            if (!Operation)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            }
            WriteShutdown_ = true;
            co_return Prism::Quic::StreamProvider::ShutdownResult{};
        }

        auto WaitForWriteAcknowledgement()
            -> Net::awaitable<Prism::Quic::StreamProvider::ShutdownResult> override
        {
            const auto Operation = Activity_->BeginOperation();
            if (!Operation)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            }
            if (!WriteShutdown_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            co_return Prism::Quic::StreamProvider::ShutdownResult{};
        }

        [[nodiscard]] auto StreamId() const noexcept
            -> std::int64_t override
        {
            return 11;
        }

        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override
        {
            return Closed_;
        }

        bool WriteShutdown_{false};
        bool OverreportRead_{false};
        bool OverreportWrite_{false};

    private:
        Net::any_io_executor Executor_;
        std::shared_ptr<Prism::Testing::Quic::StreamAction> Activity_;
        bool Closed_{false};
    };

    auto RunIo(Net::io_context& Io, Net::awaitable<void> Operation)
        -> void
    {
        Io.restart();
        Net::co_spawn(Io, std::move(Operation), Net::detached);
        Io.run();
    }

    /**
     * @brief 将 I/O 失败转换为原生错误，并返回完成字节数。
     * @param Result 按值接收的 I/O 结果。
     * @param[out] Error 接收转换后的原生错误。
     * @return 本次 I/O 报告的字节数。
     */
    auto ApplyIoResult(Prism::IoResult Result, std::error_code& Error)
        -> std::size_t
    {
        Error = Prism::Fault::ToNative(Result.Failure);
        return Result.Bytes;
    }

    using Udp = Net::ip::udp;
    using Registry = Prism::Boundary::QuicRegistry;

    auto MakeNativeServer(Net::io_context& Io, std::shared_ptr<Udp::socket> Socket)
        -> std::shared_ptr<Prism::Quic::Server>
    {
        Prism::Quic::ServerOptions Options;
        Options.Executor = Io.get_executor();
        Options.Socket = Socket;
        Options.Sender = Prism::Testing::Quic::MakeSender(Socket);
        Options.ExternalReceive = true;
        return std::make_shared<Prism::Quic::Server>(std::move(Options));
    }

    TEST(Task9Front, NativeRegistryRequiresBoundOwnerAndPreservesListenerSocket)
    {
        Net::io_context Io;
        auto Socket = std::make_shared<Udp::socket>(Io, Udp::v4());
        auto Server = MakeNativeServer(Io, Socket);
        auto Lease = Prism::Testing::Quic::MakeLease(Server);
        Registry Owners(Registry::Options{.AdmissionBudget = std::make_shared<Prism::Boundary::QuicBudget>(
                                              Prism::Boundary::QuicAdmissionBudgetLimits{4096U})});
        const Udp::endpoint Peer(Net::ip::address_v4::loopback(), 20002);
        Registry::Cid Cid{std::byte{1}, std::byte{2}};
        Prism::Boundary::BoundaryPacket Packet;
        Packet.Peer = Peer;
        Packet.Classification.ConnectionIdBytes = Cid;
        Packet.Payload = {std::byte{0x01}};
        EXPECT_EQ(Owners.Handle(Packet, Prism::Testing::Quic::MakeIngress()),
            Prism::Boundary::QuicAdmissionDisposition::NotHandled);
        EXPECT_EQ(Owners.Size(), 0U);
        ASSERT_TRUE(Owners.Register({Cid, Lease, Peer}));
        EXPECT_FALSE(Owners.Register({Cid, Lease, Peer}));
        EXPECT_TRUE(Owners.Remove(Cid));
        Io.run();
        EXPECT_TRUE(Server->Health().Closed);
        EXPECT_TRUE(Socket->is_open());
        EXPECT_EQ(Owners.Size(), 0U);
        Socket->close();
    }

    TEST(Task9Front, SocketReadinessDoesNotClaimProtocolAcceptance)
    {
        Prism::Boundary::QuicGateway Gateway(MakeGatewayOptions());
        Gateway.MarkSocketReady();
        Gateway.MarkReceiveLoopReady();
        EXPECT_FALSE(Gateway.Health().Healthy());
        EXPECT_FALSE(Gateway.Health().ProtocolReady);
        Gateway.MarkHandshakeReady();
        EXPECT_FALSE(Gateway.Health().Healthy());
        Gateway.MarkProtocolReady();
        EXPECT_TRUE(Gateway.Health().Healthy());
        Gateway.Drain();
        EXPECT_FALSE(Gateway.Health().Healthy());
        EXPECT_TRUE(Gateway.Health().Draining);
        Gateway.Close();
    }

    TEST(Task9Front, GatewayEnforcesConnectionBudgetAndKeepsDeliveringPackets)
    {
        Prism::Boundary::QuicGateway Gateway(MakeGatewayOptions(1U));
        const std::array<std::byte, 2> Cid{std::byte{3}, std::byte{4}};
        const std::array<std::byte, 2> Other{std::byte{5}, std::byte{6}};
        std::size_t Delivered = 0;
        auto Handler = [&Delivered](const Prism::Boundary::BoundaryPacketView&)
        {
            ++Delivered;
            return true;
        };
        ASSERT_TRUE(Gateway.RegisterConnection(Cid, Handler));
        EXPECT_FALSE(Gateway.RegisterConnection(Cid, Handler));
        EXPECT_FALSE(Gateway.RegisterConnection(Other, Handler));
        Prism::Boundary::BoundaryPacket Packet;
        Packet.Classification.Kind = Prism::Boundary::DatagramKind::Quic;
        (void)Packet.Classification.ConnectionIdBytes.assign(Cid.begin(), Cid.end());
        Packet.Classification.Route = Prism::Boundary::DatagramRoute::RegisteredCid;
        EXPECT_TRUE(Gateway.Handle(Packet));
        EXPECT_TRUE(Gateway.Handle(Packet));
        EXPECT_TRUE(Gateway.Handle(Packet));
        EXPECT_EQ(Delivered, 3U);
        EXPECT_FALSE(Gateway.Health().BoundedFailure);
        EXPECT_EQ(Gateway.Health().Packets, 3U);
        Gateway.Close();
    }

    TEST(Task9Front, DrainRejectsNewNativeConnectionOwners)
    {
        Net::io_context Io;
        const Udp::endpoint Peer(Net::ip::address_v4::loopback(), 20003);
        auto Socket = std::make_shared<Udp::socket>(Io, Udp::v4());
        auto Server = MakeNativeServer(Io, Socket);
        auto Lease = Prism::Testing::Quic::MakeLease(Server);
        Prism::Boundary::QuicGateway Gateway(MakeGatewayOptions());
        Registry Owners(Registry::Options{.AdmissionBudget = Gateway.AdmissionBudget()});
        const Registry::Cid Cid{std::byte{7}, std::byte{8}};
        ASSERT_TRUE(Owners.Register({Cid, Lease, Peer}));
        ASSERT_TRUE(Owners.Drain());
        EXPECT_FALSE(Owners.Register({{std::byte{9}}, Lease, Peer}));
        EXPECT_EQ(Owners.Size(), 0U);
        EXPECT_FALSE(Owners.Remove(Cid));
        ASSERT_TRUE(Owners.Close());
        Io.run();
        EXPECT_TRUE(Server->Health().Closed);
        EXPECT_TRUE(Socket->is_open());
        Socket->close();
    }

    TEST(Task9Front, StaticBuiltinsCoverProtocolMatrixWithClosedCapabilityRequirements)
    {
        namespace Builtin = Prism::Composition::Builtin;
        namespace Protocol = Prism::Composition::Protocol;
        auto Registry = Builtin::MakeStaticBuiltinRegistry();
        const auto Registered = Builtin::RegisterStaticBuiltins(Registry, {});
        ASSERT_TRUE(Registered);
        const auto Frozen = Registry.Freeze({});
        ASSERT_TRUE(Frozen);
        const auto Entries = (*Frozen)->Entries();
        const auto Capabilities = Builtin::ProtocolBuiltinCapabilities();
        ASSERT_EQ(Entries.size(), 17U);

        for (const auto& Entry : Entries)
        {
            const auto& Descriptor = Entry.Descriptor;
            EXPECT_TRUE(Capabilities.Includes(Descriptor.Requires));
            const auto Catalog = Protocol::ProtocolCatalog::Find(Descriptor.Name.Value());
            ASSERT_TRUE(Catalog);
            if (Catalog->Kind == Protocol::DescriptorKind::Protocol)
            {
                EXPECT_EQ(Descriptor.Kind.Value(), "protocol");
            }
            else
            {
                EXPECT_EQ(Descriptor.Kind.Value(), "carrier");
            }
        }
    }

    TEST(Task9Front, QuicAdaptersRejectOverreportedProviderCounts)
    {
        Net::io_context Io;
        std::array<std::byte, 4> Buffer{};
        std::error_code DatagramError;
        std::error_code StreamReadError;
        std::error_code StreamWriteError;
        std::size_t DatagramRead{0};
        std::size_t StreamRead{0};
        std::size_t StreamWritten{0};

        auto DatagramProvider = std::make_shared<FakeDatagramProvider>(Io.get_executor());
        DatagramProvider->OverreportReceive_ = true;
        auto Datagram = std::make_shared<Prism::Quic::DgramLink>(DatagramProvider);

        auto StreamProvider = std::make_shared<FakeStreamProvider>(Io.get_executor());
        StreamProvider->OverreportRead_ = true;
        StreamProvider->OverreportWrite_ = true;
        auto Stream = std::make_shared<Prism::Quic::StreamLink>(Io.get_executor(), StreamProvider);

        RunIo(Io,
            [&]() -> Net::awaitable<void>
            {
                DatagramRead = ApplyIoResult(co_await Datagram->ReadSome(Buffer), DatagramError);
                StreamRead = ApplyIoResult(co_await Stream->ReadSome(Buffer), StreamReadError);
                StreamWritten = ApplyIoResult(co_await Stream->WriteSome(Buffer), StreamWriteError);
                Io.stop();
                co_return;
            }());

        EXPECT_EQ(DatagramRead, 0U);
        EXPECT_EQ(StreamRead, 0U);
        EXPECT_EQ(StreamWritten, 0U);
        EXPECT_EQ(DatagramError, Prism::make_error_code(Prism::Error::BadLength));
        EXPECT_EQ(StreamReadError, Prism::make_error_code(Prism::Error::BadLength));
        EXPECT_EQ(StreamWriteError, Prism::make_error_code(Prism::Error::BadLength));
    }

} // namespace
