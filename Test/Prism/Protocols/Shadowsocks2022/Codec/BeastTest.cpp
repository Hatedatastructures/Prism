/**
 * @file BeastTest.cpp
 * @brief SS2022 Beast 风格组件测试
 */

#include <ctime>

#include <boost/asio/buffer.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Protocols/Shadowsocks2022/ChunkCodec.hpp>
#include <Prism/Protocols/Shadowsocks2022/KeyDerivation.hpp>
#include <Prism/Protocols/Shadowsocks2022/RequestState.hpp>
#include <Prism/Protocols/Shadowsocks2022/RequestWire.hpp>
#include <Prism/Protocols/Shadowsocks2022/Shadowsocks2022.hpp>
#include <Prism/Protocols/Shadowsocks2022/Types.hpp>
#include <gtest/gtest.h>

namespace
{
    namespace Net = boost::asio;
    namespace Shadowsocks2022 = Prism::Shadowsocks2022;
    using Prism::Error;
    using Prism::make_error_code;

    constexpr std::array<std::uint8_t, 16> Psk{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    constexpr std::size_t SaltSize = 16;
    constexpr std::size_t FixedRequestSize = SaltSize + Shadowsocks2022::FixedHdrSize;
    constexpr std::uint64_t DeterministicTime = 1'700'000'000ULL;

    struct SerializedRequest final
    {
        std::error_code Error;
        std::vector<std::uint8_t> Wire;
    };

    [[nodiscard]] auto SerializeRequest(const Shadowsocks2022::Message &Message) -> SerializedRequest
    {
        Shadowsocks2022::Serializer Serializer(Psk, [](std::uint8_t *Data, const int Size)
            {
                for (int Index = 0; Index < Size; ++Index)
                    Data[Index] = static_cast<std::uint8_t>(0x80 + Index);
                return 1;
            });
        Serializer.Reset(Message, DeterministicTime);
        std::vector<std::uint8_t> Wire(4096);
        std::error_code ErrorCode;
        const auto Count = Serializer.Get(Net::buffer(Wire), ErrorCode);
        Wire.resize(Count);
        return {ErrorCode, std::move(Wire)};
    }

    auto Feed(Shadowsocks2022::Parser &ParserValue, std::span<const std::uint8_t> Bytes,
        std::error_code &ErrorCode) -> void
    {
        (void)ParserValue.Put(Net::const_buffer(Bytes.data(), Bytes.size()), ErrorCode);
    }

    TEST(Shadow2022Beast, HandshakeRoundtrip)
    {
        Shadowsocks2022::Message Message;
        Message.dst.Type = Shadowsocks2022::AddressType::Ipv4;
        Message.dst.Host = "127.0.0.1";
        Message.dst.Port = 8080;
        Message.InitialPayload = "hello ss2022";

        Shadowsocks2022::Serializer Serializer(Psk);
        Serializer.Reset(Message, static_cast<std::uint64_t>(std::time(nullptr)));
        std::error_code ErrorCode;
        std::array<std::uint8_t, 256> Wire{};
        const auto Total = Serializer.Get(Net::mutable_buffer(Wire.data(), Wire.size()), ErrorCode);
        EXPECT_FALSE(ErrorCode);
        EXPECT_TRUE(Serializer.IsDone());

        Shadowsocks2022::Parser Parser(Psk);
        const auto BytesRead = Parser.Put(Net::const_buffer(Wire.data(), Total), ErrorCode);
        EXPECT_FALSE(ErrorCode);
        EXPECT_EQ(BytesRead, Total);
        EXPECT_TRUE(Parser.IsDone());
        EXPECT_EQ(Parser.Get().dst.Host, "127.0.0.1");
        EXPECT_EQ(Parser.Get().dst.Port, 8080);
        EXPECT_EQ(Parser.Get().InitialPayload, "hello ss2022");
    }

    TEST(Shadow2022Beast, WrongPskRejected)
    {
        constexpr std::array<std::uint8_t, 16> WrongPsk{0xFF, 0xFE, 0xFD, 0xFC, 0xFB, 0xFA, 0xF9, 0xF8,
                                                        0xF7, 0xF6, 0xF5, 0xF4, 0xF3, 0xF2, 0xF1, 0xF0};
        Shadowsocks2022::Message Message;
        Message.dst.Type = Shadowsocks2022::AddressType::Ipv4;
        Message.dst.Host = "127.0.0.1";
        Message.dst.Port = 8080;

        Shadowsocks2022::Serializer Serializer(WrongPsk);
        Serializer.Reset(Message, static_cast<std::uint64_t>(std::time(nullptr)));
        std::error_code ErrorCode;
        std::array<std::uint8_t, 256> Wire{};
        const auto Total = Serializer.Get(Net::mutable_buffer(Wire.data(), Wire.size()), ErrorCode);

        Shadowsocks2022::Parser Parser(Psk);
        Parser.Put(Net::const_buffer(Wire.data(), Total), ErrorCode);
        EXPECT_EQ(ErrorCode, Error::BadAuth);
    }

    TEST(Shadow2022Beast, SerializerReportsRandomSourceFailure)
    {
        Shadowsocks2022::Message Message;
        Message.dst.Type = Shadowsocks2022::AddressType::Ipv4;
        Message.dst.Host = "127.0.0.1";
        Message.dst.Port = 8080;
        Shadowsocks2022::Serializer Serializer(Psk, [](std::uint8_t *, int) { return 0; });
        Serializer.Reset(Message, static_cast<std::uint64_t>(std::time(nullptr)));
        std::array<std::uint8_t, 256> Wire{};
        std::error_code ErrorCode;
        EXPECT_EQ(Serializer.Get(Net::mutable_buffer(Wire.data(), Wire.size()), ErrorCode), 0U);
        EXPECT_EQ(ErrorCode, make_error_code(Error::IoError));
        EXPECT_FALSE(Serializer.IsDone());
    }

    TEST(Shadow2022Beast, DomainAddress)
    {
        Shadowsocks2022::Message Message;
        Message.dst.Type = Shadowsocks2022::AddressType::Domain;
        Message.dst.Host = "example.com";
        Message.dst.Port = 443;

        Shadowsocks2022::Serializer Serializer(Psk);
        Serializer.Reset(Message, static_cast<std::uint64_t>(std::time(nullptr)));
        std::error_code ErrorCode;
        std::array<std::uint8_t, 256> Wire{};
        const auto Total = Serializer.Get(Net::mutable_buffer(Wire.data(), Wire.size()), ErrorCode);

        Shadowsocks2022::Parser Parser(Psk);
        Parser.Put(Net::const_buffer(Wire.data(), Total), ErrorCode);
        EXPECT_FALSE(ErrorCode);
        EXPECT_TRUE(Parser.IsDone());
        EXPECT_EQ(Parser.Get().dst.Host, "example.com");
        EXPECT_EQ(Parser.Get().dst.Port, 443);
    }

    TEST(Shadow2022Beast, BoundedStageFragmentationPreservesWireAndNonceOrder)
    {
        Shadowsocks2022::Message Message;
        Message.dst.Type = Shadowsocks2022::AddressType::Domain;
        Message.dst.Host = "stage.example";
        Message.dst.Port = 8443;
        Message.InitialPayload = "fragmented initial payload";

        const auto Serialized = SerializeRequest(Message);
        ASSERT_FALSE(Serialized.Error);
        ASSERT_GT(Serialized.Wire.size(), FixedRequestSize + Shadowsocks2022::AeadTagLen);
        const std::span<const std::uint8_t> Wire(Serialized.Wire);
        const auto VariableCipherSize = Wire.size() - FixedRequestSize;
        ASSERT_GT(VariableCipherSize, 23U);

        Shadowsocks2022::Parser Parser(Psk);
        std::error_code ErrorCode;
        std::size_t Offset = 0;
        EXPECT_EQ(Parser.NextInputSize(), FixedRequestSize);

        for (const auto Count : std::array<std::size_t, 3>{5U, 4U, 7U})
        {
            Feed(Parser, Wire.subspan(Offset, Count), ErrorCode);
            Offset += Count;
            EXPECT_EQ(ErrorCode, make_error_code(Error::NeedMore));
            EXPECT_EQ(Parser.NextInputSize(), FixedRequestSize - Offset);
        }

        for (const auto Count : std::array<std::size_t, 4>{1U, 6U, 11U, 9U})
        {
            Feed(Parser, Wire.subspan(Offset, Count), ErrorCode);
            Offset += Count;
            EXPECT_EQ(ErrorCode, make_error_code(Error::NeedMore));
            const auto ExpectedNext =
                Offset < FixedRequestSize ? FixedRequestSize - Offset : VariableCipherSize;
            EXPECT_EQ(Parser.NextInputSize(), ExpectedNext);
        }

        ASSERT_EQ(Offset, FixedRequestSize);
        constexpr std::array<std::size_t, 3> VariablePrefix{1U, 7U, 15U};
        constexpr std::size_t VariablePrefixSize = 1U + 7U + 15U;
        ASSERT_GT(VariableCipherSize, VariablePrefixSize + Shadowsocks2022::AeadTagLen);
        for (const auto Count : VariablePrefix)
        {
            Feed(Parser, Wire.subspan(Offset, Count), ErrorCode);
            Offset += Count;
            EXPECT_EQ(ErrorCode, make_error_code(Error::NeedMore));
            EXPECT_EQ(Parser.NextInputSize(), Wire.size() - Offset);
        }

        const auto BodyRemainder = VariableCipherSize - VariablePrefixSize - Shadowsocks2022::AeadTagLen;
        Feed(Parser, Wire.subspan(Offset, BodyRemainder), ErrorCode);
        Offset += BodyRemainder;
        EXPECT_EQ(ErrorCode, make_error_code(Error::NeedMore));
        EXPECT_EQ(Parser.NextInputSize(), Shadowsocks2022::AeadTagLen);
        Feed(Parser, Wire.subspan(Offset, Shadowsocks2022::AeadTagLen), ErrorCode);
        Offset += Shadowsocks2022::AeadTagLen;

        ASSERT_EQ(Offset, Wire.size());
        EXPECT_FALSE(ErrorCode);
        EXPECT_TRUE(Parser.IsDone());
        EXPECT_EQ(Parser.NextInputSize(), 0U);
        EXPECT_EQ(Parser.Get().dst.Host, Message.dst.Host);
        EXPECT_EQ(Parser.Get().dst.Port, Message.dst.Port);
        EXPECT_EQ(Parser.Get().InitialPayload, Message.InitialPayload);

        const auto SessionKeyValue = Shadowsocks2022::SessionKey(Psk, Wire.first(SaltSize), 16);
        Shadowsocks2022::ChunkCodec Verifier(SessionKeyValue);
        const auto FixedPlain =
            Verifier.OpenRaw(Wire.subspan(SaltSize, Shadowsocks2022::FixedHdrSize));
        ASSERT_EQ(FixedPlain.size(), Shadowsocks2022::FixedHdrPlain);
        Shadowsocks2022::FixedHeader FixedHeaderValue;
        ASSERT_EQ(Shadowsocks2022::ParseFixedHeader(FixedPlain, FixedHeaderValue), Error::None);
        EXPECT_EQ(FixedHeaderValue.Type, Shadowsocks2022::HeaderTypeClient);
        EXPECT_EQ(FixedHeaderValue.TimeSec, DeterministicTime);
        EXPECT_EQ(FixedHeaderValue.VarLen + Shadowsocks2022::AeadTagLen, VariableCipherSize);

        const auto VariablePlain = Verifier.OpenRaw(Wire.subspan(FixedRequestSize));
        ASSERT_EQ(VariablePlain.size(), FixedHeaderValue.VarLen);
        Shadowsocks2022::Address ParsedAddress;
        std::span<const std::uint8_t> ParsedPayload;
        ASSERT_EQ(Shadowsocks2022::ParseVarHeader(VariablePlain, ParsedAddress, ParsedPayload),
            Error::None);
        EXPECT_EQ(ParsedAddress.Host, Message.dst.Host);
        EXPECT_EQ(ParsedAddress.Port, Message.dst.Port);
        EXPECT_EQ(std::string(reinterpret_cast<const char *>(ParsedPayload.data()), ParsedPayload.size()),
            Message.InitialPayload);

        constexpr std::array<std::uint8_t, 5> FirstRecordPlain{0x10, 0x20, 0x30, 0x40, 0x50};
        Shadowsocks2022::ChunkCodec RecordEncoder(SessionKeyValue, 2);
        const auto FirstRecord = RecordEncoder.Seal(FirstRecordPlain);
        std::size_t Consumed = 0;
        const auto Recovered = Verifier.Open(FirstRecord, Consumed);
        EXPECT_EQ(Consumed, FirstRecord.size());
        EXPECT_EQ(Recovered, std::vector<std::uint8_t>(FirstRecordPlain.begin(), FirstRecordPlain.end()));
    }

    TEST(Shadow2022Beast, ResetClearsAuthenticatedStageAndRejectsTamperedVariableTag)
    {
        Shadowsocks2022::Message Message;
        Message.dst.Type = Shadowsocks2022::AddressType::Domain;
        Message.dst.Host = "reset.example";
        Message.dst.Port = 9443;
        Message.InitialPayload = "reset must clear cached state";

        const auto Serialized = SerializeRequest(Message);
        ASSERT_FALSE(Serialized.Error);
        ASSERT_GT(Serialized.Wire.size(), FixedRequestSize + Shadowsocks2022::AeadTagLen);
        const std::span<const std::uint8_t> Wire(Serialized.Wire);

        Shadowsocks2022::Parser Parser(Psk);
        std::error_code ErrorCode;
        Feed(Parser, Wire.first(FixedRequestSize), ErrorCode);
        EXPECT_EQ(ErrorCode, make_error_code(Error::NeedMore));
        EXPECT_EQ(Parser.NextInputSize(), Wire.size() - FixedRequestSize);

        Parser.Reset();
        ErrorCode.clear();
        EXPECT_FALSE(Parser.IsDone());
        EXPECT_EQ(Parser.NextInputSize(), FixedRequestSize);

        auto Tampered = Serialized.Wire;
        Tampered.back() ^= 0x01;
        Feed(Parser, std::span<const std::uint8_t>(Tampered).first(FixedRequestSize), ErrorCode);
        ASSERT_EQ(ErrorCode, make_error_code(Error::NeedMore));
        Feed(Parser, std::span<const std::uint8_t>(Tampered).subspan(FixedRequestSize), ErrorCode);
        EXPECT_EQ(ErrorCode, make_error_code(Error::BadAuth));
        EXPECT_FALSE(Parser.IsDone());

        Parser.Reset();
        std::array<std::uint8_t, 16> IncompleteSalt{};
        for (std::size_t Index = 0; Index < IncompleteSalt.size(); ++Index)
        {
            IncompleteSalt[Index] = static_cast<std::uint8_t>(0xA0 + Index);
        }
        std::array<std::uint8_t, 3> IncompleteVariable{};
        IncompleteVariable[0] = static_cast<std::uint8_t>(Shadowsocks2022::AddressType::Domain);
        IncompleteVariable[1] = 4;
        IncompleteVariable[2] = 'a';
        Shadowsocks2022::ChunkCodec IncompleteCodec(
            Shadowsocks2022::SessionKey(Psk, IncompleteSalt, 16));
        const auto IncompleteFixed = Shadowsocks2022::ParseFixedHeader(
            Shadowsocks2022::HeaderTypeClient, DeterministicTime,
            static_cast<std::uint16_t>(IncompleteVariable.size()));
        const auto IncompleteFixedWire = IncompleteCodec.SealRaw(IncompleteFixed);
        const auto IncompleteVariableWire = IncompleteCodec.SealRaw(IncompleteVariable);
        std::vector<std::uint8_t> IncompleteWire;
        IncompleteWire.reserve(IncompleteSalt.size() + IncompleteFixedWire.size() +
            IncompleteVariableWire.size());
        IncompleteWire.insert(IncompleteWire.end(), IncompleteSalt.begin(), IncompleteSalt.end());
        IncompleteWire.insert(
            IncompleteWire.end(), IncompleteFixedWire.begin(), IncompleteFixedWire.end());
        IncompleteWire.insert(
            IncompleteWire.end(), IncompleteVariableWire.begin(), IncompleteVariableWire.end());
        Feed(Parser, std::span<const std::uint8_t>(IncompleteWire), ErrorCode);
        EXPECT_EQ(ErrorCode, make_error_code(Error::BadMessage));
        EXPECT_FALSE(Parser.IsDone());
        EXPECT_EQ(Parser.NextInputSize(), 0U);

        Parser.Reset();
        ErrorCode.clear();
        EXPECT_EQ(Parser.NextInputSize(), FixedRequestSize);
        Feed(Parser, Wire.first(SaltSize), ErrorCode);
        EXPECT_EQ(ErrorCode, make_error_code(Error::NeedMore));
        EXPECT_EQ(Parser.NextInputSize(), Shadowsocks2022::FixedHdrSize);
        Feed(Parser, Wire.subspan(SaltSize), ErrorCode);
        EXPECT_FALSE(ErrorCode);
        EXPECT_TRUE(Parser.IsDone());
        EXPECT_EQ(Parser.NextInputSize(), 0U);
        EXPECT_EQ(Parser.Get().dst.Host, Message.dst.Host);
        EXPECT_EQ(Parser.Get().InitialPayload, Message.InitialPayload);
    }

} // namespace
