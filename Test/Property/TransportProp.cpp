/**
 * @file TransportProp.cpp
 * @brief TLS 解析器、ReplayIo 取消非粘滞、ProbeBuf 终态、Xhttp 写队列上限与前缀接力属性测试。
 */
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Memory/Pool/OwnedBytes.hpp>
#include <Prism/Network/Transport/Activity/ConnLifetime.hpp>
#include <Prism/Network/Transport/Relay/BufferPool.hpp>
#include <Prism/Network/Transport/Relay/Lane.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Network/Transport/Stream/PreviewIo.hpp>
#include <Prism/Network/Transport/Stream/ReplayIo.hpp>
#include <Prism/Network/Transport/Stream/TcpStream.hpp>
#include <Prism/Protocols/Xhttp/StreamIo/WriteQueue.hpp>
#include <Prism/Runtime/Recognition/ProbeBuffer.hpp>
#include <Prism/Runtime/Recognition/Tls.hpp>

#include <TestSupport/Fixtures/Runtime/RunHelp.hpp>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Fixtures/Wire/Transport.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <random>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    auto AppendU16(std::vector<std::uint8_t>& Out, const std::uint16_t Value)
        -> void
    {
        Out.push_back(static_cast<std::uint8_t>((Value >> 8) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>(Value & 0xFFU));
    }

    auto BuildClientHelloRecord(const std::string& Sni, const bool AppendTrailingZeroExt,
        const bool DuplicateSni)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Exts;
        auto AddSniExt = [&]()
        {
            AppendU16(Exts, 0x0000U); // server_name
            const auto ListLen = static_cast<std::uint16_t>(3U + Sni.size());
            AppendU16(Exts, static_cast<std::uint16_t>(2U + ListLen));
            AppendU16(Exts, ListLen);
            Exts.push_back(0x00U);
            AppendU16(Exts, static_cast<std::uint16_t>(Sni.size()));
            Exts.insert(Exts.end(), Sni.begin(), Sni.end());
        };
        AddSniExt();
        if (DuplicateSni)
        {
            AddSniExt();
        }

        std::vector<std::uint8_t> Body;
        AppendU16(Body, 0x0303U);
        Body.insert(Body.end(), 32U, 0x42U);
        Body.push_back(0U); // session_id len
        AppendU16(Body, 2U);
        AppendU16(Body, 0x1301U);
        Body.push_back(1U);
        Body.push_back(0U);
        if (!AppendTrailingZeroExt)
        {
            AppendU16(Body, static_cast<std::uint16_t>(Exts.size()));
            Body.insert(Body.end(), Exts.begin(), Exts.end());
        }
        else
        {
            // 合法扩展表后附加额外孤立零长度扩展表字节（CE-7 反例）
            AppendU16(Body, static_cast<std::uint16_t>(Exts.size()));
            Body.insert(Body.end(), Exts.begin(), Exts.end());
            AppendU16(Body, 0U);
        }

        std::vector<std::uint8_t> Hs;
        Hs.push_back(0x01U);
        Hs.push_back(static_cast<std::uint8_t>((Body.size() >> 16) & 0xFFU));
        Hs.push_back(static_cast<std::uint8_t>((Body.size() >> 8) & 0xFFU));
        Hs.push_back(static_cast<std::uint8_t>(Body.size() & 0xFFU));
        Hs.insert(Hs.end(), Body.begin(), Body.end());

        std::vector<std::uint8_t> Record;
        Record.push_back(0x16U);
        AppendU16(Record, 0x0301U);
        AppendU16(Record, static_cast<std::uint16_t>(Hs.size()));
        Record.insert(Record.end(), Hs.begin(), Hs.end());
        return Record;
    }

    // 模拟单次 Read 同时交付有效字节与 EOF 的传输载体（CE-9 反例）
    class DataAndEofTransport final : public Prism::IoTransport
    {
    public:
        DataAndEofTransport(Net::any_io_executor Exec, std::vector<std::byte> Payload)
            : IoTransport(std::move(Exec)), Payload_(std::move(Payload))
        {
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_;
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (Delivered_)
            {
                Handler(Prism::IoResult{0, {Prism::Fault::Code::Eof}});
                return;
            }
            Delivered_ = true;
            const auto Count = (std::min)(Buffer.size(), Payload_.size());
            std::memcpy(Buffer.data(), Payload_.data(), Count);
            Handler(Prism::IoResult{Count, {Prism::Fault::Code::Eof}});
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            Handler(Prism::IoResult{0, {Prism::Fault::Code::NotSupported}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Handler(Prism::IoResult{0, {}});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        std::vector<std::byte> Payload_;
        bool Delivered_{false};
        bool Closed_{false};
    };

    TEST(TransportPropertyTest, TlsClientHelloExtensionsCe7AndFuzzSafety)
    {
        // 合法 ClientHello 可正确提取 SNI
        const auto Valid = BuildClientHelloRecord("prism.example.com", false, false);
        const auto [ValidErr, ValidFeat] = Prism::Recognition::ParseClientHello(Valid);
        EXPECT_EQ(ValidErr, Prism::Error::None);
        EXPECT_EQ(ValidFeat.ServerName, "prism.example.com");

        // CE-7 回归：扩展尾随多余字节必须拒绝
        const auto Trailing = BuildClientHelloRecord("prism.example.com", true, false);
        const auto [TrailErr, TrailFeat] = Prism::Recognition::ParseClientHello(Trailing);
        EXPECT_NE(TrailErr, Prism::Error::None);

        // 重复扩展类型必须拒绝
        const auto Dup = BuildClientHelloRecord("prism.example.com", false, true);
        const auto [DupErr, DupFeat] = Prism::Recognition::ParseClientHello(Dup);
        EXPECT_NE(DupErr, Prism::Error::None);

        // 所有前缀截断在增量解析器中必须返回 NeedMore 或 BadMessage，永不崩溃
        for (std::size_t Cut = 0; Cut < Valid.size(); ++Cut)
        {
            const auto [Err, _] = Prism::Recognition::ParseClientHelloProgress(
                std::span<const std::uint8_t>(Valid).first(Cut));
            EXPECT_TRUE(Err == Prism::Error::NeedMore || Err == Prism::Error::BadMessage);
        }

        // 随机变异 fuzz：200 次随机输入永不越界或崩溃
        std::mt19937_64 Rng(0x715F0221ULL);
        for (int Round = 0; Round < 200; ++Round)
        {
            const auto Len = static_cast<std::size_t>(Rng() % 512U);
            std::vector<std::uint8_t> Garbage(Len);
            for (auto& Byte : Garbage)
            {
                Byte = static_cast<std::uint8_t>(Rng() & 0xFFU);
            }
            const auto [Err, _] = Prism::Recognition::ParseClientHello(Garbage);
            EXPECT_NE(Err, Prism::Error::None);
        }
    }

    TEST(TransportPropertyTest, ReplayIoCancelDoesNotLatchAfterRewindAndCommit)
    {
        // CE-8 反例回归：候选阶段取消一次读取后 Rewind + Commit，后续读取必须继续交付数据
        Net::io_context Ioc;
        Prism::Testing::RunCoro(Ioc,
            [&]() -> Net::awaitable<void>
            {
                auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(Ioc.get_executor());
                auto Client = std::make_shared<Prism::MemStream>(std::move(ClientRaw));
                auto Server = std::make_shared<Prism::MemStream>(std::move(ServerRaw));
                auto Pool = std::make_shared<Prism::Memory::BytePool>();

                auto ReplayRes = Prism::Transport::ReplayIo::Create(
                    Server, Prism::Transport::ReplayOptions{4096U, Prism::Transport::ReplayMode::Candidate, Pool});
                EXPECT_TRUE(ReplayRes.has_value());
                auto Replay = std::move(*ReplayRes);

                const std::string Prefix = "HELLO-PRISM-";
                const std::string Tail = "WORLD-STREAM";
                const auto Sent1 = co_await Client->WriteSome(std::as_bytes(std::span(Prefix)));
                EXPECT_FALSE(Sent1.Failure.Failed());

                std::vector<std::byte> FirstRead(Prefix.size());
                const auto Got1 = co_await Replay->ReadSome(FirstRead);
                EXPECT_FALSE(Got1.Failure.Failed());
                EXPECT_EQ(Got1.Bytes, Prefix.size());

                // 候选模式触发 Cancel 后重置回放并提交
                EXPECT_TRUE(Replay->Cancel().has_value());
                EXPECT_TRUE(Replay->Rewind().has_value());
                Replay->Commit();

                const auto Sent2 = co_await Client->WriteSome(std::as_bytes(std::span(Tail)));
                EXPECT_FALSE(Sent2.Failure.Failed());
                const auto Shut = co_await Client->WriteShutdown();
                EXPECT_TRUE(Shut.has_value());

                std::string Combined;
                std::array<std::byte, 64> Buf{};
                while (true)
                {
                    const auto Res = co_await Replay->ReadSome(Buf);
                    if (Res.Bytes > 0U)
                    {
                        Combined.append(reinterpret_cast<const char*>(Buf.data()), Res.Bytes);
                    }
                    if (Res.Failure.Failed())
                    {
                        EXPECT_EQ(Res.Failure.Code, Prism::Fault::Code::Eof);
                        break;
                    }
                }
                EXPECT_EQ(Combined, Prefix + Tail);

                const auto R1 = co_await Prism::Testing::CloseFixture(Replay);
                const auto R2 = co_await Prism::Testing::CloseFixture(Client);
                Prism::Testing::ExpectFixtureCloseReceipt(R1);
                Prism::Testing::ExpectFixtureCloseReceipt(R2);
            });
    }

    TEST(TransportPropertyTest, ProbeBufPreservesBytesWhenReadReturnsDataWithEof)
    {
        // CE-9 反例回归：单次读取返回 Bytes > 0 且伴随 EOF 时，不得丢弃字节且保留终态
        Net::io_context Ioc;
        Prism::Testing::RunCoro(Ioc,
            [&]() -> Net::awaitable<void>
            {
                const std::string PayloadText = "SINGLE-SHOT-PAYLOAD";
                std::vector<std::byte> Payload(PayloadText.size());
                std::memcpy(Payload.data(), PayloadText.data(), PayloadText.size());
                auto Transport = std::make_shared<DataAndEofTransport>(Ioc.get_executor(), Payload);
                auto Pool = std::make_shared<Prism::Memory::BytePool>();

                Prism::Recognition::ProbeBuf Probe(1024U, Pool);
                const auto Fill = co_await Probe.Ensure(*Transport, Payload.size() + 8U);
                EXPECT_EQ(Fill.Added, Payload.size());
                EXPECT_EQ(Probe.Size(), Payload.size());
                EXPECT_EQ(Probe.Terminal().Code, Prism::Fault::Code::Eof);
                EXPECT_TRUE(std::equal(Probe.Data().begin(), Probe.Data().end(), Payload.begin(), Payload.end()));

                const auto Receipt = co_await Prism::Testing::CloseFixture(Transport);
                Prism::Testing::ExpectFixtureCloseReceipt(Receipt);
            });
    }

    TEST(TransportPropertyTest, XhttpWriteQueuePreBindCapAndFinishOrdering)
    {
        // CE-10 反例回归：绑定前写缓冲受 256 KiB 上限约束，且绑定前 Finish 按序位于载荷之后
        Net::io_context Ioc;
        Prism::Testing::RunCoro(Ioc,
            [&]() -> Net::awaitable<void>
            {
                std::vector<std::byte> Delivered;
                bool FinishDelivered = false;
                std::size_t BytesAtFinish = 0;

                using QueueType = Prism::Xhttp::Detail::Detail::WriteQueue;
                auto Queue = std::make_shared<QueueType>(
                    Ioc.get_executor(),
                    [&](const std::int32_t, std::span<const std::byte> Data)
                        -> Net::awaitable<Prism::IoResult>
                    {
                        EXPECT_FALSE(FinishDelivered);
                        Delivered.insert(Delivered.end(), Data.begin(), Data.end());
                        co_return Prism::IoResult{Data.size(), {}};
                    },
                    [&](const std::int32_t) -> Net::awaitable<QueueType::WriteResult>
                    {
                        FinishDelivered = true;
                        BytesAtFinish = Delivered.size();
                        co_return QueueType::WriteResult{};
                    });

                std::vector<std::byte> Chunk(64U * 1024U, std::byte{0x5AU});
                for (int I = 0; I < 4; ++I)
                {
                    const auto Res = co_await Queue->Write(Chunk);
                    EXPECT_FALSE(Res.Failure.Failed());
                    EXPECT_EQ(Res.Bytes, Chunk.size());
                }

                // 超过 MaxPreBindPendingBytes (256 KiB) 必须拒绝
                std::array<std::byte, 1> OverflowByte{std::byte{0xFFU}};
                const auto Overflow = co_await Queue->Write(OverflowByte);
                EXPECT_TRUE(Overflow.Failure.Failed());

                // 绑定前调用 Finish，绑定后必须先刷完 256 KiB 载荷再发 END_STREAM
                const auto PreFinish = co_await Queue->Finish();
                EXPECT_TRUE(PreFinish.has_value());

                Queue->BindStream(1, [](Prism::Fault::Failure) {});
                for (int Turn = 0; Turn < 20 && !FinishDelivered; ++Turn)
                {
                    co_await Net::post(Ioc, Net::use_awaitable);
                }
                EXPECT_TRUE(FinishDelivered) << "Delivered=" << Delivered.size()
                                             << " Retired=" << Queue->IsRetired();
                if (!FinishDelivered)
                {
                    co_return;
                }
                const auto Drained = co_await Queue->Drain();
                EXPECT_TRUE(Drained.has_value());
                EXPECT_TRUE(FinishDelivered);
                EXPECT_EQ(BytesAtFinish, QueueType::MaxPreBindPendingBytes);
                EXPECT_EQ(Delivered.size(), QueueType::MaxPreBindPendingBytes);
            });
    }

    TEST(TransportPropertyTest, PrefixRelayByteStreamPreservesPrefixAndLiveTail)
    {
        // 验证统一后的 PreviewIo/ReplayIo PrefixRelayByteStream 跨随机分片无损交付
        Net::io_context Ioc;
        Prism::Testing::RunCoro(Ioc,
            [&]() -> Net::awaitable<void>
            {
                std::mt19937_64 Rng(0x9AEF1005ULL);
                auto Pool = std::make_shared<Prism::Memory::BytePool>();
                for (int Round = 0; Round < 20; ++Round)
                {
                    auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(Ioc.get_executor());
                    auto Client = std::make_shared<Prism::MemStream>(std::move(ClientRaw));
                    auto Server = std::make_shared<Prism::MemStream>(std::move(ServerRaw));

                    const auto PrefixLen = static_cast<std::size_t>(1U + (Rng() % 512U));
                    const auto TailLen = static_cast<std::size_t>(1U + (Rng() % 1024U));
                    std::vector<std::byte> Prefix(PrefixLen);
                    std::vector<std::byte> Tail(TailLen);
                    for (auto& Byte : Prefix)
                    {
                        Byte = static_cast<std::byte>(Rng() & 0xFFU);
                    }
                    for (auto& Byte : Tail)
                    {
                        Byte = static_cast<std::byte>(Rng() & 0xFFU);
                    }

                    auto PreviewRes = Prism::Transport::PreviewIo::Create(
                        Server, Prism::Transport::PrefixInput{Prefix, Pool, {}});
                    EXPECT_TRUE(PreviewRes.has_value());
                    auto Preview = std::move(*PreviewRes);

                    const auto Sent = co_await Client->WriteSome(Tail);
                    EXPECT_FALSE(Sent.Failure.Failed());
                    const auto Shut = co_await Client->WriteShutdown();
                    EXPECT_TRUE(Shut.has_value());

                    std::vector<std::byte> Observed;
                    while (true)
                    {
                        const auto ReadSize = static_cast<std::size_t>(1U + (Rng() % 128U));
                        std::vector<std::byte> Scratch(ReadSize);
                        const auto Res = co_await Preview->ReadSome(Scratch);
                        if (Res.Bytes > 0U)
                        {
                            Observed.insert(Observed.end(), Scratch.begin(),
                                Scratch.begin() + static_cast<std::ptrdiff_t>(Res.Bytes));
                        }
                        if (Res.Failure.Failed())
                        {
                            EXPECT_EQ(Res.Failure.Code, Prism::Fault::Code::Eof);
                            break;
                        }
                    }

                    std::vector<std::byte> Expected = Prefix;
                    Expected.insert(Expected.end(), Tail.begin(), Tail.end());
                    EXPECT_EQ(Observed, Expected);

                    const auto R1 = co_await Prism::Testing::CloseFixture(Preview);
                    const auto R2 = co_await Prism::Testing::CloseFixture(Client);
                    Prism::Testing::ExpectFixtureCloseReceipt(R1);
                    Prism::Testing::ExpectFixtureCloseReceipt(R2);
                }
            });
    }

    /** @brief 控制首个空 EOF 的来源和中继池可用容量。 */
    enum class HalfCloseCase
    {
        /** @brief 两块容量，首个方向已预读到 EOF。 */
        Prefetched,
        /** @brief 一块容量，双向初始申请须回退到分片。 */
        SharedBlock,
        /** @brief 首次申请时占满池，等待中继从 socket 确认 EOF。 */
        Probe
    };

    /**
     * @brief 等待对端半关闭并确认此前没有未读字节。
     * @param Peer 借用至读取结束的回环对端。
     * @return 等待 EOF 断言完成。
     */
    [[nodiscard]] auto ExpectRelayEof(Net::ip::tcp::socket& Peer)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 1> Buffer{};
        boost::system::error_code Error;
        const auto Count = co_await Peer.async_read_some(Net::buffer(Buffer),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Count, 0U);
        EXPECT_EQ(Error, Net::error::eof);
    }

    /**
     * @brief 收到中继半关闭后释放占位块，再发送反向数据和 FIN。
     * @param Peer 借用至半关闭完成的回环对端。
     * @param Held 用于迫使首读走探测路径的可选占位块。
     * @return 等待反向写入和半关闭完成，异常由测试协程接收。
     */
    [[nodiscard]] auto ReplyAfterRelayEof(Net::ip::tcp::socket& Peer, Prism::Memory::OwnedBytes Held)
        -> Net::awaitable<void>
    {
        co_await ExpectRelayEof(Peer);
        Held.Release();
        const std::array Reply{std::byte{0x5A}};
        const auto Sent = co_await Net::async_write(Peer, Net::buffer(Reply), Net::use_awaitable);
        EXPECT_EQ(Sent, Reply.size());
        Peer.shutdown(Net::ip::tcp::socket::shutdown_send);
    }

    /**
     * @brief 验证空 EOF 后的反向首写只持有本方向租约，结束后完整归还。
     * @param Scenario 首读终态和缓冲容量场景。
     * @return 等待双向中继、回环对端和资源回执完成。
     */
    [[nodiscard]] auto CheckHalfCloseLease(const HalfCloseCase Scenario)
        -> Net::awaitable<void>
    {
        using Tcp = Net::ip::tcp;
        using Net::experimental::awaitable_operators::operator&&;
        const auto Executor = co_await Net::this_coro::executor;
        Tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Tcp::socket Client(Executor);
        Tcp::socket Peer(Executor);
        co_await Client.async_connect(Acceptor.local_endpoint(), Net::use_awaitable);
        auto First = co_await Acceptor.async_accept(Net::use_awaitable);
        co_await Peer.async_connect(Acceptor.local_endpoint(), Net::use_awaitable);
        auto Second = co_await Acceptor.async_accept(Net::use_awaitable);
        Acceptor.close();
        Client.shutdown(Tcp::socket::shutdown_send);

        Prism::Memory::BytePoolOptions Options{.BlockCount = 1U};
        if (Scenario == HalfCloseCase::Prefetched)
        {
            Options.BlockCount = 2U;
        }
        auto Bytes = std::make_shared<Prism::Memory::BytePool>(Options);
        Prism::Transport::BufferPool Buffers(Bytes);
        Prism::Memory::OwnedBytes Held;
        Prism::Transport::TcpStreamInput Source{.Socket = std::move(First)};
        if (Scenario == HalfCloseCase::Probe)
        {
            Held = Bytes->TryAcquire(Options.BlockSize).value();
        }
        else
        {
            Source.ReadSegments.push_back({{}, {Prism::Fault::Code::Eof}});
        }

        auto Lifetime = std::make_shared<Prism::Transport::ConnLifetime>(Executor);
        std::array<std::size_t, 2> FirstWrites{};
        std::size_t ActiveAtReply = 0U;
        Prism::Transport::RelayLaneInput Input{
            .First = std::make_unique<Prism::Transport::TcpStream>(std::move(Source)),
            .Second = std::make_unique<Prism::Transport::TcpStream>(
                Prism::Transport::TcpStreamInput{.Socket = std::move(Second)}),
            .Buffers = &Buffers,
            .Lifetime = Lifetime,
            .Directions = Lifetime->AcquireDirections(),
            .FirstTransfer = [&](const std::size_t Direction) noexcept
            {
                ++FirstWrites[Direction];
                ActiveAtReply = Buffers.ActiveLeases();
            }};
        const auto Result = co_await (Prism::Transport::RelayLane::Run(std::move(Input)) &&
            ReplyAfterRelayEof(Peer, std::move(Held)));
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_EQ(Result.Total[0], 0U);
        EXPECT_EQ(Result.Total[1], 1U);
        EXPECT_EQ(FirstWrites[0], 0U);
        EXPECT_EQ(FirstWrites[1], 1U);
        EXPECT_EQ(ActiveAtReply, 1U);
        const auto Drain = Lifetime->BeginDrain();
        EXPECT_FALSE(Drain.value());
        EXPECT_EQ(Buffers.ActiveLeases(), 0U);
        EXPECT_EQ(Bytes->UsedBytes(), 0U);

        std::array<std::byte, 1> Received{};
        const auto Count = co_await Client.async_read_some(Net::buffer(Received), Net::use_awaitable);
        EXPECT_EQ(Count, 1U);
        EXPECT_EQ(Received.front(), std::byte{0x5A});
        co_await ExpectRelayEof(Client);
    }

    TEST(TransportPropertyTest, TcpRelayEmptyEofOnlyLeasesForRemainingDirection)
    {
        constexpr std::array Cases{HalfCloseCase::Prefetched, HalfCloseCase::SharedBlock, HalfCloseCase::Probe};
        for (const auto Scenario : Cases)
        {
            SCOPED_TRACE(static_cast<int>(Scenario));
            Net::io_context Ioc;
            Prism::Testing::RunCoro(Ioc, CheckHalfCloseLease(Scenario));
        }
    }

    TEST(TransportPropertyTest, ByteStreamSyncFastPathAndFallbackEquivalence)
    {
        // CE-28 回归：验证 TcpStream::TryReadSomeSync / TryWriteSomeSync 与异步回退在真实回环双向大流量下
        // 零丢字节、零乱序、无半双工互锁且干净交付 EOF。
        Net::io_context Ioc;
        Prism::Testing::RunCoro(Ioc,
            [&]() -> Net::awaitable<void>
            {
                Net::ip::tcp::acceptor Acceptor(Ioc, Net::ip::tcp::endpoint(Net::ip::address_v4::loopback(), 0));
                const auto Endpoint = Acceptor.local_endpoint();
                Net::ip::tcp::socket ClientSock(Ioc);
                Net::ip::tcp::socket ServerSock(Ioc);
                bool Accepted = false;
                Net::co_spawn(Ioc, [&]() -> Net::awaitable<void> {
                    co_await Acceptor.async_accept(ServerSock, Net::use_awaitable);
                    Accepted = true;
                }, Net::detached);
                co_await ClientSock.async_connect(Endpoint, Net::use_awaitable);
                while (!Accepted)
                    co_await Net::post(Ioc, Net::use_awaitable);
                Acceptor.close();

                auto ClientRet = std::make_shared<Prism::Transport::TcpStreamRetirement>(Ioc.get_executor());
                auto ServerRet = std::make_shared<Prism::Transport::TcpStreamRetirement>(Ioc.get_executor());
                auto Client = std::make_unique<Prism::Transport::TcpStream>(
                    Prism::Transport::TcpStreamInput{std::move(ClientSock), {}, ClientRet});
                auto Server = std::make_unique<Prism::Transport::TcpStream>(
                    Prism::Transport::TcpStreamInput{std::move(ServerSock), {}, ServerRet});

                std::mt19937_64 Rng(0x54435053594E4301ULL);
                constexpr std::size_t TotalBytes = 512U * 1024U;
                std::vector<std::byte> ForwardData(TotalBytes);
                std::vector<std::byte> ReverseData(TotalBytes);
                for (std::size_t I = 0; I < TotalBytes; ++I)
                {
                    ForwardData[I] = static_cast<std::byte>(Rng() & 0xFFU);
                    ReverseData[I] = static_cast<std::byte>(Rng() & 0xFFU);
                }

                std::vector<std::byte> ServerRecv;
                std::vector<std::byte> ClientRecv;
                ServerRecv.reserve(TotalBytes);
                ClientRecv.reserve(TotalBytes);

                auto PumpSend = [](Prism::Transport::TcpStream& Stream,
                                    std::span<const std::byte> Data, bool& Done) -> Net::awaitable<void>
                {
                    std::size_t Off = 0U;
                    while (Off < Data.size())
                    {
                        const auto Slice = Data.subspan(Off, (std::min)(std::size_t{32768U}, Data.size() - Off));
                        Prism::IoResult W;
                        if (const auto Sync = Stream.TryWriteSomeSync(Slice))
                            W = *Sync;
                        else
                            W = co_await Stream.WriteSomeDirect(Slice);
                        EXPECT_FALSE(W.Failure.Failed());
                        EXPECT_GT(W.Bytes, 0U);
                        Off += W.Bytes;
                    }
                    const auto Shut = co_await Stream.ShutdownWriteDirect();
                    EXPECT_TRUE(Shut.has_value());
                    Done = true;
                };

                auto PumpRecv = [](Prism::Transport::TcpStream& Stream,
                                    std::vector<std::byte>& Out, bool& Done) -> Net::awaitable<void>
                {
                    std::vector<std::byte> Buf(65536U);
                    while (true)
                    {
                        Prism::IoResult R;
                        if (const auto Sync = Stream.TryReadSomeSync(Buf))
                            R = *Sync;
                        else
                            R = co_await Stream.ReadSomeDirect(Buf);
                        if (R.Bytes > 0U)
                            Out.insert(Out.end(), Buf.begin(), Buf.begin() + static_cast<std::ptrdiff_t>(R.Bytes));
                        if (R.Failure.Failed())
                        {
                            EXPECT_EQ(R.Failure.Code, Prism::Fault::Code::Eof);
                            break;
                        }
                    }
                    Done = true;
                };

                bool D1 = false, D2 = false, D3 = false, D4 = false;
                Net::co_spawn(Ioc, PumpSend(*Client, ForwardData, D1), Net::detached);
                Net::co_spawn(Ioc, PumpSend(*Server, ReverseData, D2), Net::detached);
                Net::co_spawn(Ioc, PumpRecv(*Server, ServerRecv, D3), Net::detached);
                Net::co_spawn(Ioc, PumpRecv(*Client, ClientRecv, D4), Net::detached);
                while (!D1 || !D2 || !D3 || !D4)
                    co_await Net::post(Ioc, Net::use_awaitable);

                EXPECT_EQ(ServerRecv, ForwardData);
                EXPECT_EQ(ClientRecv, ReverseData);

                Client.reset();
                Server.reset();
                EXPECT_TRUE(ClientRet->Close().has_value());
                EXPECT_TRUE(ServerRet->Close().has_value());
            });
    }
} // namespace
