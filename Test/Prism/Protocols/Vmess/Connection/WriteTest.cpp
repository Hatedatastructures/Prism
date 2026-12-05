/** @file WriteTest.cpp @brief VMess chunk 终态读写回归。 */
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Vmess/Connection/ConnAct.hpp>
#include <Prism/Protocols/Vmess/Connection/ConnChunk.hpp>
#include <Prism/Protocols/Vmess/Connection/ConnIo.hpp>
#include <Prism/Protocols/Vmess/Connection/ConnSess.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/this_coro.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <exception>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Fault = Prism::Fault;
    namespace Vmess = Prism::Vmess;

    /** @brief 按配置交付排空结果和退休状态，并记录排空次数。 */
    class ScriptedCarrierActivity final : public Prism::Contract::CarrAct
    {
    public:
        ScriptedCarrierActivity(Net::any_io_executor Executor, std::expected<void, Fault::Failure> Result,
                                bool Retired)
            : Executor_(std::move(Executor)), Result_(std::move(Result)), Retired_(Retired)
        {
        }

        auto Seal() noexcept
            -> void override
        {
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
            -> Net::awaitable<std::expected<void, Fault::Failure>> override
        {
            ++Drains_;
            co_return Result_;
        }

        [[nodiscard]] auto Drains() const noexcept
            -> std::size_t
        {
            return Drains_;
        }

    private:
        Net::any_io_executor Executor_;
        std::expected<void, Fault::Failure> Result_;
        bool Retired_;
        std::size_t Drains_{0};
    };

    /** @brief 写入时报告一个字节及连接重置错误。 */
    class FailingWriter final : public Prism::IoCarrier
    {
    public:
        explicit FailingWriter(Net::any_io_executor Executor) : Prism::IoCarrier(std::move(Executor))
        {
        }

        std::size_t Writes{0};

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0, {Fault::Code::Eof}});
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            ++Writes;
            PostResult(
                Executor(), std::move(Handler),
                {1, {Fault::Code::ConnectionReset, std::make_error_code(std::errc::connection_reset)}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }
    };

    /** @brief 批量写入时报告跨数据块的部分结果和连接重置。 */
    class BatchFailingWriter final : public Prism::IoCarrier
    {
    public:
        explicit BatchFailingWriter(Net::any_io_executor Executor) : Prism::IoCarrier(std::move(Executor))
        {
        }

        std::size_t Writes{0};
        std::size_t Offered{0};

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0, {Fault::Code::Eof}});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++Writes;
            Offered = Buffer.size();
            constexpr auto FirstWire = Vmess::MaxChunkLen - 16U + Vmess::ChunkEncryptor::Overhead;
            PostResult(Executor(), std::move(Handler),
                       {FirstWire + 1U,
                        {Fault::Code::ConnectionReset, std::make_error_code(std::errc::connection_reset)}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }
    };

    /** @brief 记录全部写入字节及写入次数。 */
    class RecordingWriter final : public Prism::IoCarrier
    {
    public:
        explicit RecordingWriter(Net::any_io_executor Executor) : Prism::IoCarrier(std::move(Executor))
        {
        }

        std::vector<std::byte> Wire;
        std::size_t Writes{0};

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0, {Fault::Code::Eof}});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++Writes;
            Wire.insert(Wire.end(), Buffer.begin(), Buffer.end());
            PostResult(Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }
    };

    /** @brief 交付合并的 wire 数据，并在最后一批字节中附带终态。 */
    class CoalescedReader final : public Prism::IoCarrier
    {
    public:
        CoalescedReader(Net::any_io_executor Executor, std::vector<std::byte> Wire, Fault::Failure Terminal)
            : Prism::IoCarrier(std::move(Executor)), Wire_(std::move(Wire)), Terminal_(std::move(Terminal))
        {
        }

        std::size_t Reads{0};

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++Reads;
            const auto Count = (std::min)(Buffer.size(), Wire_.size() - Offset_);
            if (Count != 0U)
            {
                std::memcpy(Buffer.data(), Wire_.data() + Offset_, Count);
                Offset_ += Count;
            }
            Prism::IoResult Result{Count, {}};
            if (Offset_ == Wire_.size() && !TerminalSent_)
            {
                Result.Failure = Terminal_;
                TerminalSent_ = true;
            }
            else if (Count == 0U)
            {
                Result.Failure = {Fault::Code::WouldBlock};
            }
            PostResult(Executor(), std::move(Handler), std::move(Result));
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0, {Fault::Code::IoError}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        std::vector<std::byte> Wire_;
        std::size_t Offset_{0};
        Fault::Failure Terminal_;
        bool TerminalSent_{false};
    };

    [[nodiscard]] auto TestReadChunkKeys()
        -> Vmess::detail::ChunkKeys
    {
        Vmess::detail::ChunkKeys Keys;
        Keys.EncryptKey = {0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
                           0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F, 0x60};
        Keys.DecryptKey = Keys.EncryptKey;
        Keys.EncryptNonce = {0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
                             0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40};
        Keys.DecryptNonce = Keys.EncryptNonce;
        Keys.Options = static_cast<std::uint8_t>(Vmess::Option::AuthenticatedLength);
        return Keys;
    }

    auto RunReadCoroutine(Net::awaitable<void> Operation)
        -> void
    {
        Net::io_context Io;
        std::exception_ptr Failure;
        Net::co_spawn(Io, std::move(Operation),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        if (Failure)
            std::rethrow_exception(Failure);
    }

    auto RunTwoCoalescedRecords(Fault::Failure Terminal)
        -> Net::awaitable<void>
    {
        using Memory = Prism::Memory::SessionResource<>;
        const auto Executor = co_await Net::this_coro::executor;
        const auto Keys = TestReadChunkKeys();
        const std::array<std::uint8_t, 5> FirstPlain{0x21, 0x22, 0x23, 0x24, 0x25};
        const std::array<std::uint8_t, 4> SecondPlain{0xA1, 0xB2, 0xC3, 0xD4};
        Vmess::ChunkEncryptor Encoder(Keys.EncryptKey, Keys.EncryptNonce, Keys.Options);
        std::vector<std::uint8_t> FirstWire(FirstPlain.size() + Vmess::ChunkEncryptor::Overhead);
        std::vector<std::uint8_t> SecondWire(SecondPlain.size() + Vmess::ChunkEncryptor::Overhead);
        const auto FirstSize =
            Encoder.Seal(std::span<const std::uint8_t>(FirstPlain), std::span<std::uint8_t>(FirstWire));
        const auto SecondSize =
            Encoder.Seal(std::span<const std::uint8_t>(SecondPlain), std::span<std::uint8_t>(SecondWire));
        if (FirstSize == 0U || SecondSize == 0U)
        {
            ADD_FAILURE() << "failed to encode sequential VMess records";
            co_return;
        }
        std::vector<std::byte> Wire;
        const auto FirstBytes = std::as_bytes(std::span(FirstWire).first(FirstSize));
        const auto SecondBytes = std::as_bytes(std::span(SecondWire).first(SecondSize));
        Wire.insert(Wire.end(), FirstBytes.begin(), FirstBytes.end());
        Wire.insert(Wire.end(), SecondBytes.begin(), SecondBytes.end());

        auto Carrier = std::make_shared<CoalescedReader>(Executor, std::move(Wire), Terminal);
        Vmess::detail::ConnSess<Memory> Session({}, {}, {});
        Session.Reset(Carrier, true);
        Session.Handshaken_ = true;
        Vmess::detail::ConnIo<Memory> Io(Session, Executor);
        Vmess::detail::ConnChunk<Memory> Chunk(Session, Io);
        Chunk.Configure(Keys);

        std::array<std::byte, 5> FirstBuffer{};
        const auto FirstRead = co_await Chunk.ReadSome(FirstBuffer);
        EXPECT_EQ(FirstRead.Bytes, FirstBuffer.size());
        EXPECT_FALSE(FirstRead.Failure.Failed());
        EXPECT_TRUE(
            std::equal(FirstBuffer.begin(), FirstBuffer.end(), std::as_bytes(std::span(FirstPlain)).begin()));

        std::array<std::byte, 4> SecondBuffer{};
        const auto SecondRead = co_await Chunk.ReadSome(SecondBuffer);
        EXPECT_EQ(SecondRead.Bytes, SecondBuffer.size());
        EXPECT_FALSE(SecondRead.Failure.Failed());
        EXPECT_TRUE(std::equal(SecondBuffer.begin(), SecondBuffer.end(),
                               std::as_bytes(std::span(SecondPlain)).begin()));
        EXPECT_EQ(Carrier->Reads, 1U);

        std::array<std::byte, 1> Tail{};
        for (int Attempt = 0; Attempt != 3; ++Attempt)
        {
            const auto Read = co_await Chunk.ReadSome(Tail);
            EXPECT_EQ(Read.Bytes, 0U);
            EXPECT_EQ(Read.Failure.Code, Terminal.Code);
            EXPECT_EQ(Read.Failure.Native, Terminal.Native);
            EXPECT_EQ(Carrier->Reads, 1U);
        }
        EXPECT_TRUE(Session.Close());
        EXPECT_TRUE(co_await Carrier->Activity()->Drain());
    }

    auto RunTrailingEndMarker(Fault::Failure Terminal)
        -> Net::awaitable<void>
    {
        using Memory = Prism::Memory::SessionResource<>;
        const auto Executor = co_await Net::this_coro::executor;
        const auto Keys = TestReadChunkKeys();
        Vmess::ChunkEncryptor Encoder(Keys.EncryptKey, Keys.EncryptNonce, Keys.Options);
        std::array<std::uint8_t, 18> Marker{};
        const auto MarkerSize = Encoder.Finish(Marker);
        if (MarkerSize != Marker.size())
        {
            ADD_FAILURE() << "failed to encode VMess end marker";
            co_return;
        }
        const auto MarkerBytes = std::as_bytes(std::span(Marker));
        std::vector<std::byte> Wire(MarkerBytes.begin(), MarkerBytes.end());
        Wire.push_back(std::byte{0xA5});

        auto Carrier = std::make_shared<CoalescedReader>(Executor, std::move(Wire), Terminal);
        Vmess::detail::ConnSess<Memory> Session({}, {}, {});
        Session.Reset(Carrier, true);
        Session.Handshaken_ = true;
        Vmess::detail::ConnIo<Memory> Io(Session, Executor);
        Vmess::detail::ConnChunk<Memory> Chunk(Session, Io);
        Chunk.Configure(Keys);
        std::array<std::byte, 16> Buffer{};
        for (int Attempt = 0; Attempt != 3; ++Attempt)
        {
            const auto Read = co_await Chunk.ReadSome(Buffer);
            EXPECT_EQ(Read.Bytes, 0U);
            EXPECT_EQ(Read.Failure.Code, Terminal.Code);
            EXPECT_EQ(Read.Failure.Native, Terminal.Native);
            EXPECT_EQ(Carrier->Reads, 1U);
        }
        EXPECT_TRUE(Session.Close());
        EXPECT_TRUE(co_await Carrier->Activity()->Drain());
    }

    auto RunPartialWrite()
        -> Net::awaitable<void>
    {
        using Memory = Prism::Memory::SessionResource<>;
        const auto Executor = co_await Net::this_coro::executor;
        auto Carrier = std::make_shared<FailingWriter>(Executor);
        Vmess::detail::ConnSess<Memory> Session({}, {}, {});
        Session.Reset(Carrier, true);
        Session.Handshaken_ = true;
        Vmess::detail::ConnIo<Memory> Io(Session, Executor);
        Vmess::detail::ConnChunk<Memory> Chunk(Session, Io);
        Chunk.Configure({});
        const std::array<std::byte, 4> Plain{};
        for (int Attempt = 0; Attempt != 2; ++Attempt)
        {
            const auto Result = co_await Chunk.WriteSome(Plain);
            EXPECT_EQ(Result.Bytes, 0U);
            EXPECT_EQ(Result.Failure.Code, Fault::Code::ConnectionReset);
            EXPECT_EQ(Result.Failure.Native, std::make_error_code(std::errc::connection_reset));
            EXPECT_EQ(Carrier->Writes, 1U);
        }
        EXPECT_TRUE(Session.Close());
        EXPECT_TRUE(co_await Carrier->Activity()->Drain());
    }

    auto RunPartialBatchWrite()
        -> Net::awaitable<void>
    {
        using Memory = Prism::Memory::SessionResource<>;
        const auto Executor = co_await Net::this_coro::executor;
        auto Carrier = std::make_shared<BatchFailingWriter>(Executor);
        Vmess::detail::ConnSess<Memory> Session({}, {}, {});
        Session.Reset(Carrier, true);
        Session.Handshaken_ = true;
        Vmess::detail::ConnIo<Memory> Io(Session, Executor);
        Vmess::detail::ConnChunk<Memory> Chunk(Session, Io);
        Chunk.Configure({});
        const std::vector<std::byte> Plain(2U * (Vmess::MaxChunkLen - 16U), std::byte{0x42});
        const auto Result = co_await Chunk.WriteSome(Plain);
        EXPECT_EQ(Result.Bytes, Vmess::MaxChunkLen - 16U);
        EXPECT_EQ(Result.Failure.Code, Fault::Code::ConnectionReset);
        EXPECT_EQ(Result.Failure.Native, std::make_error_code(std::errc::connection_reset));
        EXPECT_GT(Carrier->Offered, Vmess::MaxChunkLen + Vmess::ChunkEncryptor::Overhead);
        const auto Retry = co_await Chunk.WriteSome(Plain);
        EXPECT_EQ(Retry.Bytes, 0U);
        EXPECT_EQ(Retry.Failure.Code, Fault::Code::ConnectionReset);
        EXPECT_EQ(Carrier->Writes, 1U);
        EXPECT_TRUE(Session.Close());
        EXPECT_TRUE(co_await Carrier->Activity()->Drain());
    }

    auto RunBatchWire()
        -> Net::awaitable<void>
    {
        using Memory = Prism::Memory::SessionResource<>;
        const auto Executor = co_await Net::this_coro::executor;
        auto Carrier = std::make_shared<RecordingWriter>(Executor);
        Vmess::detail::ConnSess<Memory> Session({}, {}, {});
        Session.Reset(Carrier, true);
        Session.Handshaken_ = true;
        Vmess::detail::ConnIo<Memory> Io(Session, Executor);
        Vmess::detail::ConnChunk<Memory> Chunk(Session, Io);
        Vmess::detail::ChunkKeys Keys;
        Chunk.Configure(Keys);
        constexpr auto ChunkSize = Vmess::MaxChunkLen - 16U;
        const std::vector<std::byte> Plain(4U * ChunkSize, std::byte{0x5a});
        Vmess::ChunkEncryptor Reference(Keys.EncryptKey, Keys.EncryptNonce, Keys.Options);
        std::vector<std::byte> Expected;
        std::vector<std::uint8_t> Encoded(ChunkSize + Vmess::ChunkEncryptor::Overhead);
        for (std::size_t Offset = 0; Offset < Plain.size(); Offset += ChunkSize)
        {
            const auto Count =
                Reference.Seal(Prism::AsU8(std::span(Plain).subspan(Offset, ChunkSize)), Encoded);
            EXPECT_GT(Count, 0U);
            const auto Bytes = std::as_bytes(std::span(Encoded).first(Count));
            Expected.insert(Expected.end(), Bytes.begin(), Bytes.end());
        }
        const auto Result = co_await Chunk.WriteSome(Plain);
        EXPECT_EQ(Result.Bytes, Plain.size());
        EXPECT_FALSE(Result.Failure.Failed());
        EXPECT_EQ(Carrier->Writes, 2U);
        EXPECT_EQ(Carrier->Wire, Expected);
        EXPECT_TRUE(Session.Close());
        EXPECT_TRUE(co_await Carrier->Activity()->Drain());
    }

    auto RunCompositeActivityFailurePrecedence()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        const Fault::Failure IoFailure{Fault::Code::IoError, std::make_error_code(std::errc::io_error)};
        auto Parent = std::make_shared<ScriptedCarrierActivity>(
            Executor, std::unexpected(Fault::Failure{Fault::Code::WouldBlock}), false);
        auto Child = std::make_shared<ScriptedCarrierActivity>(Executor, std::unexpected(IoFailure), true);
        auto Activity = std::make_shared<Vmess::detail::ConnAct>(Parent);
        Activity->RequireChildDrain();
        Activity->AttachChild(Child);

        const auto Drained = co_await Activity->Drain();
        EXPECT_FALSE(Drained);
        EXPECT_EQ(Drained.error().Code, IoFailure.Code);
        EXPECT_EQ(Drained.error().Native, IoFailure.Native);
        EXPECT_EQ(Parent->Drains(), 1U);
        EXPECT_EQ(Child->Drains(), 1U);

        auto DurableParent =
            std::make_shared<ScriptedCarrierActivity>(Executor, std::unexpected(IoFailure), true);
        auto RetryableChild = std::make_shared<ScriptedCarrierActivity>(
            Executor, std::unexpected(Fault::Failure{Fault::Code::WouldBlock}), false);
        auto Second = std::make_shared<Vmess::detail::ConnAct>(DurableParent);
        Second->RequireChildDrain();
        Second->AttachChild(RetryableChild);

        const auto SecondDrained = co_await Second->Drain();
        EXPECT_FALSE(SecondDrained);
        EXPECT_EQ(SecondDrained.error().Code, IoFailure.Code);
        EXPECT_EQ(SecondDrained.error().Native, IoFailure.Native);
    }

    TEST(VmessConnTerminalWrite, PartialCiphertextFailureIsStickyAndPreservesNativeError)
    {
        Net::io_context Io;
        std::exception_ptr Failure;
        Net::co_spawn(Io, RunPartialWrite(),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        ASSERT_FALSE(Failure);
    }

    TEST(VmessConnTerminalWrite, BatchedPartialFailureReportsOnlyCompleteChunks)
    {
        Net::io_context Io;
        std::exception_ptr Failure;
        Net::co_spawn(Io, RunPartialBatchWrite(),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        ASSERT_FALSE(Failure);
    }

    TEST(VmessConnTerminalWrite, BatchedWritePreservesSequentialWire)
    {
        Net::io_context Io;
        std::exception_ptr Failure;
        Net::co_spawn(Io, RunBatchWire(),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        ASSERT_FALSE(Failure);
    }

    TEST(VmessConnTerminalReadBatch, DeliversTwoCoReadRecordsBeforeEofResetAndCancellation)
    {
        const std::array<Fault::Failure, 3> Terminals{
            Fault::Failure{Fault::Code::Eof},
            Fault::Failure{Fault::Code::ConnectionReset, std::make_error_code(std::errc::connection_reset)},
            Fault::Failure{Fault::Code::Canceled, std::make_error_code(std::errc::operation_canceled)}};
        for (const auto& Terminal : Terminals)
        {
            RunReadCoroutine(RunTwoCoalescedRecords(Terminal));
        }
    }

    TEST(VmessConnTerminalReadBatch, PreservesResetAndCancellationAfterCoReadEndMarker)
    {
        const std::array<Fault::Failure, 2> Terminals{
            Fault::Failure{Fault::Code::ConnectionReset, std::make_error_code(std::errc::connection_reset)},
            Fault::Failure{Fault::Code::Canceled, std::make_error_code(std::errc::operation_canceled)}};
        for (const auto& Terminal : Terminals)
        {
            RunReadCoroutine(RunTrailingEndMarker(Terminal));
        }
    }

    TEST(VmessConnActivity, DurableChildFailureOverridesRetryableParentFailure)
    {
        RunReadCoroutine(RunCompositeActivityFailurePrecedence());
    }
} // namespace
