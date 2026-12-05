/** @file MemoryTest.cpp @brief VMess 变长记录缓冲与小写入内存回归。 */
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Vmess/ChunkCodec.hpp>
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
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <memory_resource>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Vmess = Prism::Vmess;

    /** @brief 统计分配资源当前保留字节数。 */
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

        std::size_t Retained_{0U};
    };

    /** @brief 提供计数型测试内存资源及缓冲构造。 */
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
            LastBufferSize = Count;
            Buffer<Type> Result(std::pmr::new_delete_resource());
            Result.resize(Count);
            return Result;
        }

        [[nodiscard]] auto MakeString(std::string_view Value)
            -> DynamicString
        {
            return DynamicString(Value, &Arena_);
        }

        std::size_t LastBufferSize{0U};

    private:
        CountingResource Upstream_;
        std::pmr::monotonic_buffer_resource Arena_{&Upstream_};
    };

    /** @brief 提供可排队读取并记录写入的内存测试载体。 */
    class MemoryTransport final : public Prism::IoCarrier
    {
    public:
        explicit MemoryTransport(Net::any_io_executor Executor) : IoCarrier(std::move(Executor))
        {
        }

        auto Queue(std::span<const std::uint8_t> Wire)
            -> void
        {
            const auto Bytes = std::as_bytes(Wire);
            Input_.insert(Input_.end(), Bytes.begin(), Bytes.end());
        }

        [[nodiscard]] auto Written() const noexcept
            -> const std::vector<std::byte>&
        {
            return Written_;
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            const auto Count = (std::min)(Buffer.size(), Input_.size() - Offset_);
            if (Count != 0U)
                std::memcpy(Buffer.data(), Input_.data() + Offset_, Count);
            Offset_ += Count;
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {Count, {}});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Written_.insert(Written_.end(), Buffer.begin(), Buffer.end());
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
        std::vector<std::byte> Input_;
        std::vector<std::byte> Written_;
        std::size_t Offset_{0U};
    };

    auto RunMemoryScenario()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Raw = std::make_shared<MemoryTransport>(Executor);
        Vmess::detail::ConnSess<CountingMemory> Session({}, {}, {});
        Session.Reset(Raw, true);
        Session.Handshaken_ = true;
        Vmess::detail::ConnIo<CountingMemory> Io(Session, Executor);
        Vmess::detail::ConnChunk<CountingMemory> Chunk(Session, Io);
        std::array<std::uint8_t, 16> Key{};
        std::array<std::uint8_t, 16> Nonce{};
        Key.fill(0x51);
        Nonce.fill(0x31);
        const auto Options = static_cast<std::uint8_t>(Vmess::Option::AuthenticatedLength);
        Chunk.Configure({Key, Nonce, Key, Nonce, Options});
        Vmess::ChunkEncryptor Encoder(Key, Nonce, Options);
        for (const std::size_t Length : {128U, 1024U, 4096U, 12000U})
        {
            const std::vector<std::uint8_t> Plain(Length, static_cast<std::uint8_t>(Length % 251U));
            std::vector<std::uint8_t> Wire(Length + Vmess::ChunkEncryptor::Overhead);
            const auto Encoded = Encoder.Seal(Plain, Wire);
            EXPECT_GT(Encoded, 0U);
            if (Encoded == 0U)
                co_return;
            Wire.resize(Encoded);
            Raw->Queue(Wire);
            std::vector<std::byte> Received(Length);
            const auto Read = co_await Chunk.ReadSome(Received);
            EXPECT_EQ(Read.Bytes, Length);
            EXPECT_FALSE(Read.Failure.Failed());
            EXPECT_TRUE(
                std::equal(Received.begin(), Received.end(), std::as_bytes(std::span(Plain)).begin()));
            EXPECT_EQ(Session.Mem_.Retained(), 0U);
        }
        const std::array Small{std::byte{0x21}, std::byte{0x22}, std::byte{0x23}};
        const auto Written = co_await Chunk.WriteSome(Small);
        EXPECT_EQ(Written.Bytes, Small.size());
        EXPECT_FALSE(Written.Failure.Failed());
        EXPECT_LE(Session.Mem_.LastBufferSize, Small.size() + Vmess::ChunkEncryptor::Overhead);
        Vmess::ChunkDecryptor Decoder(Key, Nonce, Options);
        const auto Wire = std::span(Raw->Written());
        EXPECT_GE(Wire.size(), 18U);
        if (Wire.size() < 18U)
            co_return;
        const auto Header = std::span(reinterpret_cast<const std::uint8_t*>(Wire.data()), 18U);
        const auto Length = Decoder.OpenLen(Header);
        EXPECT_TRUE(Length);
        if (Length)
        {
            EXPECT_EQ(*Length, Small.size());
            std::array<std::uint8_t, Small.size()> Plain{};
            const auto Body =
                std::span(reinterpret_cast<const std::uint8_t*>(Wire.data() + 18U), Wire.size() - 18U);
            EXPECT_EQ(Decoder.OpenPayload(Body, Plain), Prism::Error::None);
            EXPECT_TRUE(std::equal(Small.begin(), Small.end(), std::as_bytes(std::span(Plain)).begin()));
        }
        EXPECT_TRUE(Session.Close());
        const auto Activity = Raw->Activity();
        EXPECT_TRUE(Activity);
        if (Activity)
            EXPECT_TRUE(co_await Activity->Drain());
    }

    auto RunDatagramFrameScenario()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Raw = std::make_shared<MemoryTransport>(Executor);
        Vmess::detail::ConnSess<Prism::Memory::SessionResource<1024>> Session({}, {}, {});
        Session.Reset(Raw, true);
        Session.Handshaken_ = true;
        Vmess::detail::ConnIo<Prism::Memory::SessionResource<1024>> Io(Session, Executor);
        Vmess::detail::ConnChunk<Prism::Memory::SessionResource<1024>> Chunk(Session, Io);
        std::array<std::uint8_t, 16> Key{};
        std::array<std::uint8_t, 16> Nonce{};
        Key.fill(0x51);
        Nonce.fill(0x31);
        const auto Options = static_cast<std::uint8_t>(Vmess::Option::AuthenticatedLength);
        Chunk.Configure({Key, Nonce, Key, Nonce, Options});

        const std::vector<std::uint8_t> Oversized(Vmess::MaxChunkLen + 1U, 0xA5U);
        const auto Rejected = co_await Chunk.AsyncSendDatagram(Oversized);
        EXPECT_EQ(Rejected.Failure.Code,
                  Prism::Fault::ToCode(Prism::make_error_code(Prism::Error::BadLength)));
        EXPECT_EQ(Rejected.PayloadBytes, 0U);
        EXPECT_EQ(Rejected.WireBytes, 0U);
        EXPECT_TRUE(Raw->Written().empty());

        const std::array<std::uint8_t, 3> Payload{0x21, 0x22, 0x23};
        const auto Sent = co_await Chunk.AsyncSendDatagram(Payload);
        EXPECT_FALSE(Sent.Failure.Failed());
        EXPECT_EQ(Sent.PayloadBytes, Payload.size());
        const auto Wire = std::span(Raw->Written());
        EXPECT_EQ(Wire.size(), Payload.size() + Vmess::ChunkEncryptor::Overhead);
        EXPECT_EQ(Sent.WireBytes, Wire.size());
        if (Wire.size() == Payload.size() + Vmess::ChunkEncryptor::Overhead)
        {
            Vmess::ChunkDecryptor Decoder(Key, Nonce, Options);
            const std::span<const std::uint8_t> Header(reinterpret_cast<const std::uint8_t*>(Wire.data()),
                                                       18U);
            const auto Length = Decoder.OpenLen(Header);
            EXPECT_TRUE(Length);
            if (Length)
            {
                std::array<std::uint8_t, 3> Plain{};
                const std::span<const std::uint8_t> Body(
                    reinterpret_cast<const std::uint8_t*>(Wire.data() + 18U), Wire.size() - 18U);
                EXPECT_EQ(Decoder.OpenPayload(Body, Plain), Prism::Error::None);
                EXPECT_EQ(Plain, Payload);
            }
        }

        EXPECT_TRUE(Session.Close());
        const auto Activity = Raw->Activity();
        EXPECT_TRUE(Activity);
        if (Activity)
            EXPECT_TRUE(co_await Activity->Drain());
    }

    TEST(VmessConnMemory, GrowingRecordsAndSmallWritesUseBoundedReclaimableStorage)
    {
        Net::io_context Io;
        std::exception_ptr Failure;
        Net::co_spawn(Io, RunMemoryScenario(),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Failure);
    }

    TEST(VmessConnChunk, OversizeDatagramPreservesEncoderStateAndWireFraming)
    {
        Net::io_context Io;
        std::exception_ptr Failure;
        Net::co_spawn(Io, RunDatagramFrameScenario(),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Failure);
    }
}
