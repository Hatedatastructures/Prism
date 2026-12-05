/** @file NonceTest.cpp @brief VMess 16 位分块计数器回绕回归。 */
#include <Prism/Protocols/Vmess/ChunkCodec.hpp>

#include <gtest/gtest.h>
#include <boost/asio.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace
{
    constexpr std::uint32_t StandardNonceSpace = 1U << 16U;
    constexpr std::uint8_t StandardOptions = static_cast<std::uint8_t>(Prism::Vmess::Option::ChunkStream) |
        static_cast<std::uint8_t>(Prism::Vmess::Option::ChunkMasking);
    constexpr std::array<std::uint8_t, 1> Payload{0x5A};
    constexpr std::size_t StandardWireBytes = Payload.size() + 18U;

    /** @brief 持有分块编解码器、密钥、掩码和读写缓冲。 */
    struct CodecState final
    {
        std::array<std::uint8_t, 16> Key{};
        std::array<std::uint8_t, 16> Nonce{};
        Prism::Vmess::ChunkEncryptor Encoder{std::span<const std::uint8_t, 16>(Key),
                                             std::span<const std::uint8_t, 16>(Nonce), StandardOptions};
        Prism::Vmess::ChunkDecryptor Decoder{std::span<const std::uint8_t, 16>(Key),
                                             std::span<const std::uint8_t, 16>(Nonce), StandardOptions};
        Prism::Vmess::ShakeXof Mask{std::span<const std::uint8_t>(Nonce)};
        std::array<std::uint8_t, Payload.size() + Prism::Vmess::ChunkEncryptor::Overhead> Wire{};
        std::array<std::uint8_t, StandardWireBytes> FirstWire{};
        std::array<std::uint8_t, Payload.size()> Plain{};
    };

    /** @brief 遍历 16 位 nonce 计数器，并可检查末次失败操作是否回滚。 */
    auto ExhaustStandard(CodecState& State, const bool CheckRollback)
        -> void
    {
        for (std::uint32_t Index = 0; Index < StandardNonceSpace; ++Index)
        {
            if (CheckRollback && Index + 1U == StandardNonceSpace)
            {
                std::array<std::uint8_t, 1> TooSmall{0xA5};
                ASSERT_EQ(State.Encoder.Seal(Payload, TooSmall), 0U);
                EXPECT_EQ(TooSmall.front(), 0xA5);
            }
            const auto Written = State.Encoder.Seal(Payload, State.Wire);
            ASSERT_EQ(Written, StandardWireBytes) << Index;
            if (Index == 0U)
            {
                std::copy_n(State.Wire.begin(), State.FirstWire.size(), State.FirstWire.begin());
            }
            std::array<std::uint8_t, 2> Mask{};
            State.Mask.Take(Mask);
            std::size_t Consumed = 0;
            if (CheckRollback && Index + 1U == StandardNonceSpace)
            {
                EXPECT_EQ(
                    State.Decoder.Open(std::span(State.Wire).first(Written - 1U), State.Plain, Consumed),
                    Prism::Error::NeedMore);
                EXPECT_EQ(Consumed, 0U);
            }
            ASSERT_EQ(State.Decoder.Open(std::span(State.Wire).first(Written), State.Plain, Consumed),
                      Prism::Error::None)
                << Index;
            ASSERT_EQ(Consumed, Written);
            ASSERT_EQ(State.Plain, Payload);
        }
    }

    /** @brief 用已保存的首帧构造计数器回绕后的帧。 */
    [[nodiscard]] auto MakeWrappedFrame(CodecState& State)
        -> std::array<std::uint8_t, StandardWireBytes>
    {
        auto Wire = State.FirstWire;
        std::array<std::uint8_t, 2> Mask{};
        State.Mask.Take(Mask);
        const auto Value = static_cast<std::uint16_t>((static_cast<std::uint16_t>(Mask[0]) << 8U) | Mask[1]);
        const auto Length = static_cast<std::uint16_t>(Payload.size() + 16U) ^ Value;
        Wire[0] = static_cast<std::uint8_t>(Length >> 8U);
        Wire[1] = static_cast<std::uint8_t>(Length & 0xFFU);
        return Wire;
    }

    /** @brief 记录解码结果；借用的编解码状态须在读取期间保持有效。 */
    struct SocketReadState final
    {
        CodecState& Codec;
        std::uint32_t Decoded{0};
        Prism::Error LastError{Prism::Error::None};
    };

    auto ReadSocketFrames(boost::asio::ip::tcp::socket& Socket, SocketReadState& State)
        -> boost::asio::awaitable<void>
    {
        std::array<std::uint8_t, StandardWireBytes> Frame{};
        std::array<std::uint8_t, Payload.size()> Plain{};
        while (State.Decoded <= StandardNonceSpace)
        {
            co_await boost::asio::async_read(Socket, boost::asio::buffer(Frame), boost::asio::use_awaitable);
            std::size_t Consumed = 0;
            State.LastError = State.Codec.Decoder.Open(Frame, Plain, Consumed);
            if (State.LastError != Prism::Error::None)
            {
                break;
            }
            EXPECT_EQ(Consumed, Frame.size());
            EXPECT_EQ(Plain, Payload);
            ++State.Decoded;
        }
    }

    auto WriteSocketFrames(boost::asio::ip::tcp::socket& Socket, std::vector<std::uint8_t>& Wire)
        -> boost::asio::awaitable<void>
    {
        co_await boost::asio::async_write(Socket, boost::asio::buffer(Wire), boost::asio::use_awaitable);
    }
} // namespace

TEST(VmessCodecNonceLifetime, StandardWrapsAfterLastDistinctNonce)
{
    CodecState State;
    ASSERT_NO_FATAL_FAILURE(ExhaustStandard(State, false));
    const auto Wrapped = MakeWrappedFrame(State);
    EXPECT_EQ(State.Encoder.Seal(Payload, State.Wire), StandardWireBytes);
    EXPECT_TRUE(std::equal(Wrapped.begin(), Wrapped.end(), State.Wire.begin()));
    State.Plain.fill(0xA5);
    std::size_t Consumed = Wrapped.size();
    EXPECT_EQ(State.Decoder.Open(Wrapped, State.Plain, Consumed), Prism::Error::None);
    EXPECT_EQ(Consumed, Wrapped.size());
    EXPECT_EQ(State.Plain, Payload);
}

TEST(VmessCodecNonceLifetime, ExhaustionAllowsFinishAndLastNonceRollback)
{
    CodecState State;
    ASSERT_NO_FATAL_FAILURE(ExhaustStandard(State, true));
    std::array<std::uint8_t, Prism::Vmess::ChunkEncryptor::Overhead> Finish{};
    const auto Written = State.Encoder.Finish(Finish);
    ASSERT_EQ(Written, 2U);
    std::size_t Consumed = 0;
    EXPECT_EQ(State.Decoder.Open(std::span(Finish).first(Written), State.Plain, Consumed),
              Prism::Error::None);
    EXPECT_EQ(Consumed, Written);
    EXPECT_EQ(State.Encoder.Finish(Finish), 0U);
    EXPECT_EQ(State.Encoder.Seal(Payload, State.Wire), 0U);
    EXPECT_EQ(State.Decoder.OpenPayload({}, State.Plain), Prism::Error::ProtocolError);
}

TEST(VmessCodecNonceLifetime, AuthenticatedLengthHasIndependentNonceLifetime)
{
    std::array<std::uint8_t, 16> Key{};
    std::array<std::uint8_t, 16> Nonce{};
    constexpr auto Options = static_cast<std::uint8_t>(Prism::Vmess::Option::AuthenticatedLength);
    Prism::Vmess::ChunkEncryptor Encoder{Key, Nonce, Options};
    Prism::Vmess::ChunkDecryptor Decoder{Key, Nonce, Options};
    std::array<std::uint8_t, Payload.size() + Prism::Vmess::ChunkEncryptor::Overhead> Wire{};
    std::array<std::uint8_t, Payload.size()> Plain{};
    for (std::uint32_t Index = 0; Index <= StandardNonceSpace; ++Index)
    {
        const auto Written = Encoder.Seal(Payload, Wire);
        ASSERT_EQ(Written, Wire.size()) << Index;
        std::size_t Consumed = 0;
        ASSERT_EQ(Decoder.Open(Wire, Plain, Consumed), Prism::Error::None) << Index;
        ASSERT_EQ(Consumed, Written);
        ASSERT_EQ(Plain, Payload);
    }
    EXPECT_EQ(Encoder.Finish(Wire), 18U);
}

TEST(VmessCodecNonceLifetime, StandardMaskedLargeChunksStayEncodableBeyondConnectionFailureBoundary)
{
    std::array<std::uint8_t, 16> Key{};
    std::array<std::uint8_t, 16> Nonce{};
    Prism::Vmess::ChunkEncryptor Encoder{std::span<const std::uint8_t, 16>(Key),
                                         std::span<const std::uint8_t, 16>(Nonce), StandardOptions};
    std::array<std::uint8_t, Prism::Vmess::MaxChunkLen - 16U> Plain{};
    std::array<std::uint8_t, Plain.size() + Prism::Vmess::ChunkEncryptor::Overhead> Wire{};
    Plain.fill(0x5A);
    for (std::uint32_t Index = 0; Index < 52'500U; ++Index)
    {
        const auto Written = Encoder.Seal(Plain, Wire);
        ASSERT_EQ(Written, Plain.size() + 18U) << Index;
    }
}

TEST(VmessCodecNonceLifetime, SocketAcceptsReferenceCounterWrap)
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;
    CodecState State;
    std::vector<std::uint8_t> AllWire;
    AllWire.reserve((StandardNonceSpace + 1U) * StandardWireBytes);
    for (std::uint32_t Index = 0; Index < StandardNonceSpace; ++Index)
    {
        const auto Written = State.Encoder.Seal(Payload, State.Wire);
        ASSERT_EQ(Written, StandardWireBytes) << Index;
        if (Index == 0U)
        {
            std::copy_n(State.Wire.begin(), State.FirstWire.size(), State.FirstWire.begin());
        }
        std::array<std::uint8_t, 2> Mask{};
        State.Mask.Take(Mask);
        AllWire.insert(AllWire.end(), State.Wire.begin(), State.Wire.begin() + Written);
    }
    const auto Wrapped = MakeWrappedFrame(State);
    AllWire.insert(AllWire.end(), Wrapped.begin(), Wrapped.end());

    Net::io_context Context;
    Tcp::acceptor Acceptor(Context, {Net::ip::address_v4::loopback(), 0});
    Tcp::socket Sender(Context);
    Sender.connect(Acceptor.local_endpoint());
    Tcp::socket Receiver(Context);
    Acceptor.accept(Receiver);
    SocketReadState ReadState{State};
    std::exception_ptr Exception;
    Net::co_spawn(Context, WriteSocketFrames(Sender, AllWire),
                  [&Exception](std::exception_ptr Error)
                  {
                      if (Error)
                          Exception = Error;
                  });
    Net::co_spawn(Context, ReadSocketFrames(Receiver, ReadState),
                  [&Exception](std::exception_ptr Error)
                  {
                      if (Error)
                          Exception = Error;
                  });
    Context.run();
    ASSERT_FALSE(Exception);
    EXPECT_EQ(ReadState.Decoded, StandardNonceSpace + 1U)
        << "error=" << static_cast<int>(ReadState.LastError);
    EXPECT_EQ(ReadState.LastError, Prism::Error::None);
}
