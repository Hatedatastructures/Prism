/**
 * @file WinCapTest.cpp
 * @brief 比较 SS2022 接收窗容纳 1、2、4 个最大 record 时的读取次数与驻留量。
 */
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Category.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Shadowsocks2022/ChunkCodec.hpp>
#include <Prism/Protocols/Shadowsocks2022/Connection/ConnRecord.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/this_coro.hpp>
#include <gtest/gtest.h>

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
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace SS2022 = Prism::Shadowsocks2022;
    namespace Fault = Prism::Fault;
    using Key = std::array<std::uint8_t, 16>;

    /** @brief 统计分配资源当前保留的字节数。 */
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

    /** @brief 为读取窗口测试提供统计缓冲分配的内存资源。 */
    class BufferCountingMemory final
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
            return Buffers_.Retained();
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
            Buffer<Type> Result(&Buffers_);
            Result.resize(Count);
            return Result;
        }

        [[nodiscard]] auto MakeString(std::string_view Value)
            -> DynamicString
        {
            return DynamicString(Value, &Arena_);
        }

    private:
        CountingResource Buffers_;
        std::pmr::monotonic_buffer_resource Arena_{&Buffers_};
    };

    /** @brief 按预设步骤交付数据和终态的测试载体。 */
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
    };

    [[nodiscard]] auto TestKey()
        -> Key
    {
        return {0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
                0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50};
    }

    [[nodiscard]] auto ResetFailure()
        -> Fault::Failure
    {
        return {Fault::Code::ConnectionReset, std::make_error_code(std::errc::connection_reset)};
    }

    template <std::size_t WindowRecordCount>
    auto RunCapacityCase()
        -> Net::awaitable<void>
    {
        constexpr std::size_t RecordCount = 4U;
        constexpr std::size_t PlainSize = SS2022::MaxChunkSize;
        constexpr std::size_t WireRecordSize = PlainSize + SS2022::LenBlockSize + SS2022::AeadTagLen;
        using Memory = BufferCountingMemory;
        using Session = SS2022::detail::ConnSess<Memory>;
        using Record = SS2022::detail::ConnRecord<Memory, WindowRecordCount>;

        const auto KeyValue = TestKey();
        const auto Executor = co_await Net::this_coro::executor;
        auto Raw = std::make_shared<ScriptedTransmission>(Executor);
        Session State(SS2022::ConnOpts{.Executor = Executor, .Psk = KeyValue});
        State.Handshaken_ = true;
        State.SetUpstream(Raw);
        const auto Baseline = State.Mem_.Retained();

        std::vector<std::uint8_t> Wire;
        Wire.reserve(RecordCount * WireRecordSize);
        std::array<std::vector<std::uint8_t>, RecordCount> Plain;
        SS2022::ChunkCodec Encoder{KeyValue};
        for (std::size_t Index = 0; Index < RecordCount; ++Index)
        {
            Plain[Index].assign(PlainSize, static_cast<std::uint8_t>(0x30U + Index));
            const auto Encoded = Encoder.Seal(Plain[Index]);
            Wire.insert(Wire.end(), Encoded.begin(), Encoded.end());
        }
        const auto WireBytes = std::as_bytes(std::span(Wire));
        Raw->QueueRead({std::vector<std::byte>(WireBytes.begin(), WireBytes.end()), Fault::Failure{}});
        Raw->QueueRead({{}, ResetFailure()});

        {
            Record Reader(State);
            Reader.ConfigureDecoder(SS2022::ChunkCodec{KeyValue});
            for (const auto& Expected : Plain)
            {
                std::vector<std::byte> Actual(PlainSize);
                const auto Read = co_await Reader.ReadSome(Actual);
                EXPECT_EQ(Read.Bytes, PlainSize);
                EXPECT_FALSE(Read.Failure.Failed());
                const auto ExpectedBytes = std::as_bytes(std::span(Expected));
                EXPECT_TRUE(std::equal(Actual.begin(), Actual.end(), ExpectedBytes.begin()));
            }
            const auto DataReads = Raw->ReadsDone();
            const auto RetainedAfterDecode = State.Mem_.Retained() - Baseline;
            std::printf("T164_SS2022_WINDOW records_capacity=%zu records=%zu plaintext_bytes=%zu "
                        "wire_bytes=%zu data_lower_reads=%zu retained_bytes=%zu\n",
                        WindowRecordCount, RecordCount, RecordCount * PlainSize, Wire.size(), DataReads,
                        RetainedAfterDecode);
            EXPECT_EQ(DataReads, RecordCount / WindowRecordCount);
            EXPECT_EQ(RetainedAfterDecode, WindowRecordCount * WireRecordSize);

            std::array<std::byte, 1> Tail{};
            const auto Terminal = co_await Reader.ReadSome(Tail);
            EXPECT_EQ(Terminal.Bytes, 0U);
            EXPECT_EQ(Terminal.Failure.Code, ResetFailure().Code);
            EXPECT_EQ(Terminal.Failure.Native, ResetFailure().Native);
            EXPECT_EQ(Raw->ReadsDone(), DataReads + 1U);
            const auto Sticky = co_await Reader.ReadSome(Tail);
            EXPECT_EQ(Sticky.Bytes, 0U);
            EXPECT_EQ(Sticky.Failure.Code, ResetFailure().Code);
            EXPECT_EQ(Sticky.Failure.Native, ResetFailure().Native);
            EXPECT_EQ(Raw->ReadsDone(), DataReads + 1U);
        }

        EXPECT_EQ(State.Mem_.Retained(), Baseline);
        EXPECT_TRUE(State.Close());
        const auto Activity = Raw->Activity();
        EXPECT_TRUE(Activity);
        if (!Activity)
        {
            co_return;
        }
        EXPECT_TRUE(co_await Activity->Drain());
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

    TEST(Ss2022ReceiveWindowCapacity, OneRecordMatchesProduction)
    {
        RunCoroutine(RunCapacityCase<1>());
    }

    TEST(Ss2022ReceiveWindowCapacity, TwoRecordsHalveReadCalls)
    {
        RunCoroutine(RunCapacityCase<2>());
    }

    TEST(Ss2022ReceiveWindowCapacity, FourRecordsCoalesceOneRead)
    {
        RunCoroutine(RunCapacityCase<4>());
    }

} // namespace
