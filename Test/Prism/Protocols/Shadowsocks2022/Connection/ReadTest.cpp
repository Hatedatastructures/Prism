/**
 * @file ReadTest.cpp
 * @brief SS2022 完整 chunk 与同次读取终态的交付顺序回归。
 */
#include <gtest/gtest.h>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/this_coro.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <memory>
#include <memory_resource>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Category.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Shadowsocks2022/ChunkCodec.hpp>
#include <Prism/Protocols/Shadowsocks2022/Connection/ConnRecord.hpp>
#include <Prism/Protocols/Shadowsocks2022/Connection/ConnSess.hpp>
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace
{
    namespace Net = boost::asio;
    namespace SS2022 = Prism::Shadowsocks2022;
    namespace Fault = Prism::Fault;
    using Memory = Prism::Memory::SessionResource<>;
    using Session = SS2022::detail::ConnSess<Memory>;
    using Record = SS2022::detail::ConnRecord<Memory>;
    using Key = std::array<std::uint8_t, 16>;

    /** @brief 统计仍由上游分配器持有的字节数。 */
    class CountingResource final : public std::pmr::memory_resource
    {
    public:
        [[nodiscard]] auto Retained() const noexcept
            -> std::size_t
        {
            return Retained_;
        }

    private:
        auto do_allocate(std::size_t Bytes, std::size_t Alignment)
            -> void* override
        {
            auto* Result = std::pmr::new_delete_resource()->allocate(Bytes, Alignment);
            Retained_ += Bytes;
            return Result;
        }

        auto do_deallocate(void* Pointer, std::size_t Bytes, std::size_t Alignment)
            -> void override
        {
            Retained_ -= Bytes;
            std::pmr::new_delete_resource()->deallocate(Pointer, Bytes, Alignment);
        }

        [[nodiscard]] auto do_is_equal(const std::pmr::memory_resource& Other) const noexcept
            -> bool override
        {
            return this == &Other;
        }

        std::size_t Retained_{0};
    };

    /** @brief 为记录读取测试提供可统计的会话内存。 */
    class CountingMemory final
    {
    public:
        template <typename Type>
        using Buffer = std::pmr::vector<Type>;
        using DynamicString = std::pmr::string;

        [[nodiscard]] auto Arena() noexcept
            -> std::pmr::memory_resource*
        {
            return &Arena_;
        }

        [[nodiscard]] auto Retained() const noexcept
            -> std::size_t
        {
            return Upstream_.Retained();
        }

        template <typename Type>
        [[nodiscard]] auto MakeVector()
            -> Buffer<Type>
        {
            return Buffer<Type>(&Arena_);
        }

        template <typename Type>
        [[nodiscard]] auto MakeBuffer(std::size_t Count)
            -> Buffer<Type>
        {
            Buffer<Type> Result(std::pmr::new_delete_resource());
            Result.resize(Count);
            return Result;
        }

        [[nodiscard]] auto MakeString(std::string_view Value)
            -> DynamicString
        {
            return DynamicString(Value, &Arena_);
        }

    private:
        CountingResource Upstream_;
        std::pmr::monotonic_buffer_resource Arena_{&Upstream_};
    };

    /** @brief 按脚本交付读取结果，并可在指定写入次数后失败。 */
    class ScriptedTransmission final : public Prism::IoCarrier
    {
    public:
        /** @brief 保存一次读取的数据、终态和已消费偏移。 */
        struct ReadStep final
        {
            std::vector<std::byte> Bytes;
            Fault::Failure Failure;
            std::size_t Offset{0};
        };

        explicit ScriptedTransmission(Net::any_io_executor Executor) : Prism::IoCarrier(std::move(Executor))
        {
        }

        auto QueueRead(ReadStep Step)
            -> void
        {
            Steps_.push_back(std::move(Step));
        }

        [[nodiscard]] auto ReadsDone() const noexcept
            -> std::size_t
        {
            return ReadsDone_;
        }

        auto FailWriteAfter(const std::size_t SuccessfulWrites) noexcept
            -> void
        {
            WritesBeforeFailure_ = SuccessfulWrites;
        }

        [[nodiscard]] auto WritesDone() const noexcept
            -> std::size_t
        {
            return WritesDone_;
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++ReadsDone_;
            if (Steps_.empty())
            {
                Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::Eof}});
                return;
            }
            auto Step = std::move(Steps_.front());
            Steps_.erase(Steps_.begin());
            const auto Available = Step.Bytes.size() - Step.Offset;
            const auto Count = (std::min)(Buffer.size(), Available);
            if (Count != 0U)
            {
                std::memcpy(Buffer.data(), Step.Bytes.data() + Step.Offset, Count);
                Step.Offset += Count;
            }
            auto Failure = Step.Failure;
            if (Step.Offset != Step.Bytes.size() && !Failure.Failed())
            {
                Steps_.insert(Steps_.begin(), std::move(Step));
            }
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {Count, std::move(Failure)});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (WritesDone_++ >= WritesBeforeFailure_)
            {
                Prism::IoCarrier::PostResult(Executor(), std::move(Handler),
                                             {0, {Fault::Code::ConnectionReset}});
                return;
            }
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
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
        std::vector<ReadStep> Steps_;
        std::size_t ReadsDone_{0};
        std::size_t WritesDone_{0};
        std::size_t WritesBeforeFailure_{static_cast<std::size_t>(-1)};
    };

    /** @brief 保存测试数据块的加密长度头和载荷。 */
    struct RecordParts final
    {
        std::vector<std::byte> Header;
        std::vector<std::byte> Payload;
    };

    [[nodiscard]] auto Plaintext()
        -> std::array<std::uint8_t, 5>
    {
        return {0x21, 0x22, 0x23, 0x24, 0x25};
    }

    [[nodiscard]] auto EncodeRecord(const Key& KeyValue)
        -> RecordParts
    {
        SS2022::ChunkCodec Encoder{std::span<const std::uint8_t>(KeyValue)};
        const auto Plain = Plaintext();
        const auto Wire = Encoder.Seal(std::span<const std::uint8_t>(Plain));
        const auto Bytes = std::as_bytes(std::span(Wire));
        return {std::vector<std::byte>(Bytes.begin(), Bytes.begin() + SS2022::LenBlockSize),
                std::vector<std::byte>(Bytes.begin() + SS2022::LenBlockSize, Bytes.end())};
    }

    /** @brief 组装测试载体、连接状态和记录读取器。 */
    struct ReadFixture final
    {
        explicit ReadFixture(Net::any_io_executor Executor, const Key& KeyValue)
            : Raw(std::make_shared<ScriptedTransmission>(Executor)),
              SessionValue(SS2022::ConnOpts{.Executor = std::move(Executor), .Psk = KeyValue}),
              RecordValue(SessionValue)
        {
            SessionValue.Handshaken_ = true;
            SessionValue.SetUpstream(Raw);
            RecordValue.ConfigureDecoder(SS2022::ChunkCodec{std::span<const std::uint8_t>(KeyValue)});
        }

        std::shared_ptr<ScriptedTransmission> Raw;
        Session SessionValue;
        Record RecordValue;
    };

    [[nodiscard]] auto ResetFailure()
        -> Fault::Failure
    {
        return {Fault::Code::ConnectionReset, std::make_error_code(std::errc::connection_reset)};
    }

    [[nodiscard]] auto EofFailure()
        -> Fault::Failure
    {
        return {Fault::Code::Eof};
    }

    [[nodiscard]] auto TruncatedFailure()
        -> Fault::Failure
    {
        return {Fault::Code::BadMessage};
    }

    [[nodiscard]] auto TestKey()
        -> Key
    {
        return {0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
                0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50};
    }

    auto VerifyStickyFailure(ReadFixture& Fixture, const Fault::Failure& Expected,
                             const std::size_t ExpectedReads)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 16> Buffer{};
        for (int Attempt = 0; Attempt != 2; ++Attempt)
        {
            const auto Retry = co_await Fixture.RecordValue.ReadSome(Buffer);
            EXPECT_EQ(Retry.Bytes, 0U);
            EXPECT_EQ(Retry.Failure.Code, Expected.Code);
            EXPECT_EQ(Retry.Failure.Native, Expected.Native);
            EXPECT_EQ(Fixture.Raw->ReadsDone(), ExpectedReads);
        }
    }

    auto CloseSessionAndDrain(ReadFixture& Fixture)
        -> Net::awaitable<bool>
    {
        const auto Closed = Fixture.SessionValue.Close();
        const auto Activity = Fixture.Raw->Activity();
        if (!Closed || !Activity)
        {
            co_return false;
        }
        const auto Drained = co_await Activity->Drain();
        co_return Drained.has_value();
    }

    auto RunCompleteChunkTerminal(Fault::Failure Terminal)
        -> Net::awaitable<void>
    {
        auto Fixture = ReadFixture(co_await Net::this_coro::executor, TestKey());
        const auto Parts = EncodeRecord(TestKey());
        Fixture.Raw->QueueRead({Parts.Header, {}});
        Fixture.Raw->QueueRead({Parts.Payload, Terminal});
        std::array<std::byte, 2> Buffer{};
        const auto Read = co_await Fixture.RecordValue.ReadSome(Buffer);
        const auto Plain = Plaintext();
        const auto PlainBytes = std::as_bytes(std::span(Plain));
        EXPECT_EQ(Read.Bytes, Buffer.size());
        EXPECT_FALSE(Read.Failure.Failed());
        EXPECT_TRUE(std::equal(Buffer.begin(), Buffer.end(), PlainBytes.begin()));
        EXPECT_EQ(Fixture.Raw->ReadsDone(), 2U);
        std::array<std::byte, 8> Tail{};
        const auto TailRead = co_await Fixture.RecordValue.ReadSome(Tail);
        EXPECT_EQ(TailRead.Bytes, Plain.size() - Buffer.size());
        EXPECT_FALSE(TailRead.Failure.Failed());
        EXPECT_TRUE(std::equal(Tail.begin(), Tail.begin() + static_cast<std::ptrdiff_t>(TailRead.Bytes),
                               PlainBytes.begin() + static_cast<std::ptrdiff_t>(Buffer.size())));
        EXPECT_EQ(Fixture.Raw->ReadsDone(), 2U);
        co_await VerifyStickyFailure(Fixture, Terminal, 2U);
        EXPECT_TRUE(co_await CloseSessionAndDrain(Fixture));
    }

    auto RunDirectChunk(const bool Corrupt)
        -> Net::awaitable<void>
    {
        auto Fixture = ReadFixture(co_await Net::this_coro::executor, TestKey());
        auto Parts = EncodeRecord(TestKey());
        if (Corrupt)
            Parts.Payload.back() ^= std::byte{1};
        Fixture.Raw->QueueRead({Parts.Header, {}});
        Fault::Failure PayloadFailure;
        if (!Corrupt)
        {
            PayloadFailure = ResetFailure();
        }
        Fixture.Raw->QueueRead({Parts.Payload, PayloadFailure});
        std::array<std::byte, 16> Buffer;
        Buffer.fill(std::byte{0x7f});
        const auto Read = co_await Fixture.RecordValue.ReadSome(Buffer);
        const auto Plain = Plaintext();
        if (Corrupt)
        {
            EXPECT_EQ(Read.Bytes, 0U);
            EXPECT_EQ(Read.Failure.Code, Fault::Code::AuthFailed);
            EXPECT_TRUE(std::all_of(Buffer.begin(), Buffer.begin() + Plain.size(),
                                    [](std::byte Value) { return Value == std::byte{}; }));
            const Fault::Failure AuthFailure{Fault::Code::AuthFailed};
            co_await VerifyStickyFailure(Fixture, AuthFailure, 2U);
        }
        else
        {
            EXPECT_EQ(Read.Bytes, Plain.size());
            EXPECT_FALSE(Read.Failure.Failed());
            EXPECT_TRUE(std::equal(Buffer.begin(), Buffer.begin() + Plain.size(),
                                   std::as_bytes(std::span(Plain)).begin()));
            co_await VerifyStickyFailure(Fixture, ResetFailure(), 2U);
        }
        EXPECT_TRUE(co_await CloseSessionAndDrain(Fixture));
    }

    auto RunHeaderTerminal(Fault::Failure Terminal, const bool CompleteField)
        -> Net::awaitable<void>
    {
        auto Fixture = ReadFixture(co_await Net::this_coro::executor, TestKey());
        const auto Parts = EncodeRecord(TestKey());
        if (CompleteField)
        {
            Fixture.Raw->QueueRead({Parts.Header, Terminal});
        }
        else
        {
            Fixture.Raw->QueueRead({{Parts.Header.front()}, Terminal});
        }
        std::array<std::byte, 16> Buffer{};
        const auto Read = co_await Fixture.RecordValue.ReadSome(Buffer);
        auto Expected = Terminal;
        if (Terminal.Code == Fault::Code::Eof)
        {
            Expected = TruncatedFailure();
        }
        EXPECT_EQ(Read.Bytes, 0U);
        EXPECT_EQ(Read.Failure.Code, Expected.Code);
        EXPECT_EQ(Read.Failure.Native, Expected.Native);
        EXPECT_EQ(Fixture.Raw->ReadsDone(), 1U);
        co_await VerifyStickyFailure(Fixture, Expected, 1U);
        EXPECT_TRUE(co_await CloseSessionAndDrain(Fixture));
    }

    auto RunPayloadTerminal(Fault::Failure Terminal)
        -> Net::awaitable<void>
    {
        auto Fixture = ReadFixture(co_await Net::this_coro::executor, TestKey());
        const auto Parts = EncodeRecord(TestKey());
        Fixture.Raw->QueueRead({Parts.Header, {}});
        Fixture.Raw->QueueRead({{Parts.Payload.front()}, Terminal});
        std::array<std::byte, 16> Buffer{};
        const auto Read = co_await Fixture.RecordValue.ReadSome(Buffer);
        auto Expected = Terminal;
        if (Terminal.Code == Fault::Code::Eof)
        {
            Expected = TruncatedFailure();
        }
        EXPECT_EQ(Read.Bytes, 0U);
        EXPECT_EQ(Read.Failure.Code, Expected.Code);
        EXPECT_EQ(Read.Failure.Native, Expected.Native);
        EXPECT_EQ(Fixture.Raw->ReadsDone(), 2U);
        co_await VerifyStickyFailure(Fixture, Expected, 2U);
        EXPECT_TRUE(co_await CloseSessionAndDrain(Fixture));
    }

    auto RunCleanBoundaryEof()
        -> Net::awaitable<void>
    {
        auto Fixture = ReadFixture(co_await Net::this_coro::executor, TestKey());
        Fixture.Raw->QueueRead({{}, EofFailure()});
        std::array<std::byte, 16> Buffer{};
        const auto Read = co_await Fixture.RecordValue.ReadSome(Buffer);
        EXPECT_EQ(Read.Bytes, 0U);
        EXPECT_EQ(Read.Failure.Code, Fault::Code::Eof);
        co_await VerifyStickyFailure(Fixture, EofFailure(), 1U);
        EXPECT_TRUE(co_await CloseSessionAndDrain(Fixture));
    }

    auto RunMissingPayloadEof()
        -> Net::awaitable<void>
    {
        auto Fixture = ReadFixture(co_await Net::this_coro::executor, TestKey());
        const auto Parts = EncodeRecord(TestKey());
        Fixture.Raw->QueueRead({Parts.Header, {}});
        Fixture.Raw->QueueRead({{}, EofFailure()});
        std::array<std::byte, 16> Buffer{};
        const auto Read = co_await Fixture.RecordValue.ReadSome(Buffer);
        EXPECT_EQ(Read.Bytes, 0U);
        EXPECT_EQ(Read.Failure.Code, Fault::Code::BadMessage);
        co_await VerifyStickyFailure(Fixture, TruncatedFailure(), 2U);
        EXPECT_TRUE(co_await CloseSessionAndDrain(Fixture));
    }

    auto RunPartialWriteFailure()
        -> Net::awaitable<void>
    {
        const auto KeyValue = TestKey();
        auto Fixture = ReadFixture(co_await Net::this_coro::executor, KeyValue);
        Fixture.RecordValue.ConfigureEncoder(SS2022::ChunkCodec{std::span<const std::uint8_t>(KeyValue)});
        Fixture.Raw->FailWriteAfter(1U);
        const std::vector<std::byte> Payload(static_cast<std::size_t>(SS2022::MaxChunkSize) + 5U,
                                             std::byte{0x42});
        const auto Written = co_await Fixture.RecordValue.WriteSome(Payload);
        EXPECT_EQ(Written.Bytes, SS2022::MaxChunkSize);
        EXPECT_EQ(Written.Failure.Code, Fault::Code::ConnectionReset);
        EXPECT_EQ(Fixture.Raw->WritesDone(), 2U);
        const auto Retry = co_await Fixture.RecordValue.WriteSome(Payload);
        EXPECT_EQ(Retry.Bytes, 0U);
        EXPECT_EQ(Retry.Failure.Code, Fault::Code::ConnectionReset);
        EXPECT_EQ(Fixture.Raw->WritesDone(), 2U);
        EXPECT_TRUE(co_await CloseSessionAndDrain(Fixture));
    }

    auto RunGrowingRecordsWithoutArenaRetention()
        -> Net::awaitable<void>
    {
        const auto KeyValue = TestKey();
        const auto Executor = co_await Net::this_coro::executor;
        auto Raw = std::make_shared<ScriptedTransmission>(Executor);
        SS2022::detail::ConnSess<CountingMemory> State(
            SS2022::ConnOpts{.Executor = Executor, .Psk = KeyValue});
        State.Handshaken_ = true;
        State.SetUpstream(Raw);
        SS2022::detail::ConnRecord<CountingMemory> Reader(State);
        Reader.ConfigureDecoder(SS2022::ChunkCodec{KeyValue});
        SS2022::ChunkCodec Encoder{KeyValue};
        for (const std::size_t Length : {1024U, 4096U, 16384U, 32768U})
        {
            const std::vector<std::uint8_t> Plain(Length, static_cast<std::uint8_t>(Length / 1024U));
            const auto Wire = Encoder.Seal(Plain);
            const auto Bytes = std::as_bytes(std::span(Wire));
            Raw->QueueRead({{Bytes.begin(), Bytes.begin() + SS2022::LenBlockSize}, {}});
            Raw->QueueRead({{Bytes.begin() + SS2022::LenBlockSize, Bytes.end()}, {}});
            std::vector<std::byte> Received(Length);
            std::size_t Offset = 0;
            while (Offset < Length)
            {
                const auto Result = co_await Reader.ReadSome(std::span(Received).subspan(Offset));
                EXPECT_FALSE(Result.Failure.Failed());
                EXPECT_GT(Result.Bytes, 0U);
                if (Result.Failure.Failed() || Result.Bytes == 0U)
                    co_return;
                Offset += Result.Bytes;
            }
            EXPECT_TRUE(
                std::equal(Received.begin(), Received.end(), std::as_bytes(std::span(Plain)).begin()));
            EXPECT_EQ(State.Mem_.Retained(), 0U);
        }
        EXPECT_TRUE(State.Close());
        const auto Activity = Raw->Activity();
        EXPECT_TRUE(Activity);
        if (!Activity)
            co_return;
        EXPECT_TRUE(co_await Activity->Drain());
    }

    auto RunReadWindowStructure()
        -> Net::awaitable<void>
    {
        constexpr std::size_t RecordCount = 4U;
        constexpr std::size_t PlainSize = 5U;
        auto Fixture = ReadFixture(co_await Net::this_coro::executor, TestKey());
        SS2022::ChunkCodec Encoder{TestKey()};
        std::vector<std::uint8_t> Wire;
        std::array<std::array<std::uint8_t, PlainSize>, RecordCount> Plain{};
        for (std::size_t Index = 0; Index < RecordCount; ++Index)
        {
            Plain[Index].fill(static_cast<std::uint8_t>(0x30U + Index));
            const auto RecordBytes = Encoder.Seal(Plain[Index]);
            Wire.insert(Wire.end(), RecordBytes.begin(), RecordBytes.end());
        }
        const auto Bytes = std::as_bytes(std::span(Wire));
        Fixture.Raw->QueueRead({std::vector<std::byte>(Bytes.begin(), Bytes.end()), Fault::Failure{}});

        std::size_t PlainBytesRead = 0;
        for (const auto& Expected : Plain)
        {
            std::array<std::byte, PlainSize> Actual{};
            const auto Read = co_await Fixture.RecordValue.ReadSome(Actual);
            EXPECT_FALSE(Read.Failure.Failed());
            EXPECT_EQ(Read.Bytes, Actual.size());
            EXPECT_TRUE(std::equal(Actual.begin(), Actual.end(), std::as_bytes(std::span(Expected)).begin()));
            PlainBytesRead += Read.Bytes;
        }
        std::printf("T157_SS2022_READ_WINDOW records=%zu plaintext_bytes=%zu wire_bytes=%zu "
                    "lower_reads=%zu\n",
                    RecordCount, PlainBytesRead, Wire.size(), Fixture.Raw->ReadsDone());
        EXPECT_EQ(Fixture.Raw->ReadsDone(), 1U);
        EXPECT_TRUE(co_await CloseSessionAndDrain(Fixture));
    }

    auto RunPreloadedTerminal(const Fault::Failure& Terminal)
        -> Net::awaitable<void>
    {
        constexpr std::size_t RecordCount = 4U;
        constexpr std::size_t PlainSize = 5U;
        auto Fixture = ReadFixture(co_await Net::this_coro::executor, TestKey());
        SS2022::ChunkCodec Encoder{TestKey()};
        std::vector<std::uint8_t> Wire;
        std::array<std::array<std::uint8_t, PlainSize>, RecordCount> Plain{};
        for (std::size_t Index = 0; Index < RecordCount; ++Index)
        {
            Plain[Index].fill(static_cast<std::uint8_t>(0x50U + Index));
            const auto RecordBytes = Encoder.Seal(Plain[Index]);
            Wire.insert(Wire.end(), RecordBytes.begin(), RecordBytes.end());
        }
        const auto Bytes = std::as_bytes(std::span(Wire));
        Fixture.Raw->QueueRead({std::vector<std::byte>(Bytes.begin(), Bytes.end()), Terminal});

        for (const auto& Expected : Plain)
        {
            std::array<std::byte, PlainSize> Actual{};
            const auto Read = co_await Fixture.RecordValue.ReadSome(Actual);
            EXPECT_FALSE(Read.Failure.Failed());
            EXPECT_EQ(Read.Bytes, Actual.size());
            EXPECT_TRUE(std::equal(Actual.begin(), Actual.end(), std::as_bytes(std::span(Expected)).begin()));
        }
        EXPECT_EQ(Fixture.Raw->ReadsDone(), 1U);
        co_await VerifyStickyFailure(Fixture, Terminal, 1U);
        EXPECT_TRUE(co_await CloseSessionAndDrain(Fixture));
    }

    auto RunCoalescedHeaderTruncation()
        -> Net::awaitable<void>
    {
        auto Fixture = ReadFixture(co_await Net::this_coro::executor, TestKey());
        SS2022::ChunkCodec Encoder{TestKey()};
        const auto FirstWire = Encoder.Seal(Plaintext());
        const auto SecondWire = Encoder.Seal(Plaintext());
        const auto FirstBytes = std::as_bytes(std::span(FirstWire));
        const auto SecondBytes = std::as_bytes(std::span(SecondWire));
        std::vector<std::byte> Bytes(FirstBytes.begin(), FirstBytes.end());
        Bytes.push_back(SecondBytes.front());
        Fixture.Raw->QueueRead({std::move(Bytes), EofFailure()});

        std::array<std::byte, 5> Actual{};
        const auto First = co_await Fixture.RecordValue.ReadSome(Actual);
        EXPECT_EQ(First.Bytes, Actual.size());
        EXPECT_FALSE(First.Failure.Failed());
        const auto Second = co_await Fixture.RecordValue.ReadSome(Actual);
        EXPECT_EQ(Second.Bytes, 0U);
        EXPECT_EQ(Second.Failure.Code, Fault::Code::BadMessage);
        co_await VerifyStickyFailure(Fixture, TruncatedFailure(), 1U);
        EXPECT_TRUE(co_await CloseSessionAndDrain(Fixture));
    }

    auto RunCoalescedPayloadTruncation()
        -> Net::awaitable<void>
    {
        auto Fixture = ReadFixture(co_await Net::this_coro::executor, TestKey());
        SS2022::ChunkCodec Encoder{TestKey()};
        const auto FirstWire = Encoder.Seal(Plaintext());
        const auto SecondWire = Encoder.Seal(Plaintext());
        const auto FirstBytes = std::as_bytes(std::span(FirstWire));
        const auto SecondBytes = std::as_bytes(std::span(SecondWire));
        std::vector<std::byte> Bytes(FirstBytes.begin(), FirstBytes.end());
        const auto HalfWire = SecondBytes.size() / 2U;
        Bytes.insert(Bytes.end(), SecondBytes.begin(), SecondBytes.begin() + HalfWire);
        Fixture.Raw->QueueRead({std::move(Bytes), EofFailure()});

        std::array<std::byte, 5> Actual{};
        const auto First = co_await Fixture.RecordValue.ReadSome(Actual);
        EXPECT_EQ(First.Bytes, Actual.size());
        EXPECT_FALSE(First.Failure.Failed());
        const auto Second = co_await Fixture.RecordValue.ReadSome(Actual);
        EXPECT_EQ(Second.Bytes, 0U);
        EXPECT_EQ(Second.Failure.Code, Fault::Code::BadMessage);
        co_await VerifyStickyFailure(Fixture, TruncatedFailure(), 1U);
        EXPECT_TRUE(co_await CloseSessionAndDrain(Fixture));
    }

    auto RunCoalescedAuthenticationFailure()
        -> Net::awaitable<void>
    {
        auto Fixture = ReadFixture(co_await Net::this_coro::executor, TestKey());
        SS2022::ChunkCodec Encoder{TestKey()};
        const std::array<std::uint8_t, 5> FirstPlain{0x61, 0x62, 0x63, 0x64, 0x65};
        const std::array<std::uint8_t, 5> SecondPlain{0x71, 0x72, 0x73, 0x74, 0x75};
        auto FirstWire = Encoder.Seal(FirstPlain);
        auto SecondWire = Encoder.Seal(SecondPlain);
        SecondWire.back() ^= std::uint8_t{1};
        const auto ThirdWire = Encoder.Seal(FirstPlain);
        const auto FirstBytes = std::as_bytes(std::span(FirstWire));
        std::vector<std::byte> Bytes(FirstBytes.begin(), FirstBytes.end());
        const auto SecondBytes = std::as_bytes(std::span(SecondWire));
        const auto ThirdBytes = std::as_bytes(std::span(ThirdWire));
        Bytes.insert(Bytes.end(), SecondBytes.begin(), SecondBytes.end());
        Bytes.insert(Bytes.end(), ThirdBytes.begin(), ThirdBytes.end());
        Fixture.Raw->QueueRead({std::move(Bytes), ResetFailure()});

        std::array<std::byte, 5> Actual{};
        const auto First = co_await Fixture.RecordValue.ReadSome(Actual);
        EXPECT_EQ(First.Bytes, Actual.size());
        EXPECT_FALSE(First.Failure.Failed());
        EXPECT_TRUE(std::equal(Actual.begin(), Actual.end(), std::as_bytes(std::span(FirstPlain)).begin()));
        const auto Second = co_await Fixture.RecordValue.ReadSome(Actual);
        EXPECT_EQ(Second.Bytes, 0U);
        EXPECT_EQ(Second.Failure.Code, Fault::Code::AuthFailed);
        const Fault::Failure AuthFailure{Fault::Code::AuthFailed};
        co_await VerifyStickyFailure(Fixture, AuthFailure, 1U);
        EXPECT_TRUE(co_await CloseSessionAndDrain(Fixture));
    }

    auto RunCoroutine(Net::awaitable<void> Operation)
        -> void
    {
        Net::io_context Io;
        std::exception_ptr Failure;
        Net::co_spawn(Io, std::move(Operation),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    TEST(Ss2022ConnTerminalRead, CompleteChunkPrecedesReset)
    {
        RunCoroutine(RunCompleteChunkTerminal(ResetFailure()));
    }

    TEST(Ss2022ConnTerminalRead, CompleteChunkPrecedesEof)
    {
        RunCoroutine(RunCompleteChunkTerminal(EofFailure()));
    }

    TEST(Ss2022ConnTerminalRead, DirectChunkPrecedesReset)
    {
        RunCoroutine(RunDirectChunk(false));
    }

    TEST(Ss2022ConnTerminalRead, DirectChunkAuthenticationFailureClearsOutput)
    {
        RunCoroutine(RunDirectChunk(true));
    }

    TEST(Ss2022ConnTerminalRead, CompleteLengthResetCannotCompleteChunk)
    {
        RunCoroutine(RunHeaderTerminal(ResetFailure(), true));
    }

    TEST(Ss2022ConnTerminalRead, CompleteLengthEofCannotCompleteChunk)
    {
        RunCoroutine(RunHeaderTerminal(EofFailure(), true));
    }

    TEST(Ss2022ConnTerminalRead, PartialLengthResetIsSticky)
    {
        RunCoroutine(RunHeaderTerminal(ResetFailure(), false));
    }

    TEST(Ss2022ConnTerminalRead, PartialLengthEofIsSticky)
    {
        RunCoroutine(RunHeaderTerminal(EofFailure(), false));
    }

    TEST(Ss2022ConnTerminalRead, PartialPayloadResetIsSticky)
    {
        RunCoroutine(RunPayloadTerminal(ResetFailure()));
    }

    TEST(Ss2022ConnTerminalRead, PartialPayloadEofIsSticky)
    {
        RunCoroutine(RunPayloadTerminal(EofFailure()));
    }

    TEST(Ss2022ConnTerminalRead, CleanBoundaryEofIsStable)
    {
        RunCoroutine(RunCleanBoundaryEof());
    }

    TEST(Ss2022ConnTerminalRead, MissingAuthenticatedPayloadIsNotCleanEof)
    {
        RunCoroutine(RunMissingPayloadEof());
    }

    TEST(Ss2022ConnTerminalRead, PartialWritePreservesCompletedChunksAndFailure)
    {
        RunCoroutine(RunPartialWriteFailure());
    }

    TEST(Ss2022ConnTerminalRead, GrowingRecordsDoNotRetainSessionArenaBlocks)
    {
        RunCoroutine(RunGrowingRecordsWithoutArenaRetention());
    }

    TEST(Ss2022ConnTerminalRead, RecordReadWindowPreservesFourRecords)
    {
        RunCoroutine(RunReadWindowStructure());
    }

    TEST(Ss2022ConnTerminalRead, PreloadedRecordsPrecedeEof)
    {
        RunCoroutine(RunPreloadedTerminal(EofFailure()));
    }

    TEST(Ss2022ConnTerminalRead, PreloadedRecordsPrecedeReset)
    {
        RunCoroutine(RunPreloadedTerminal(ResetFailure()));
    }

    TEST(Ss2022ConnTerminalRead, PreloadedRecordsPrecedeCancellation)
    {
        RunCoroutine(RunPreloadedTerminal(Fault::Failure{Fault::Code::Canceled}));
    }

    TEST(Ss2022ConnTerminalRead, CoalescedPartialHeaderIsTruncated)
    {
        RunCoroutine(RunCoalescedHeaderTruncation());
    }

    TEST(Ss2022ConnTerminalRead, CoalescedPartialPayloadIsTruncated)
    {
        RunCoroutine(RunCoalescedPayloadTruncation());
    }

    TEST(Ss2022ConnTerminalRead, CoalescedAuthenticationFailureKeepsEarlierRecords)
    {
        RunCoroutine(RunCoalescedAuthenticationFailure());
    }

} // namespace
