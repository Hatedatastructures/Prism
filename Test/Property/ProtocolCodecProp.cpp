/**
 * @file ProtocolCodecProp.cpp
 * @brief VMess、Shadowsocks 2022、Trojan、TrustTunnel 与 Restls 编解码与反例属性测试。
 */
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Detail/StreamWire.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Shadowsocks2022.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Parser.hpp>
#include <Prism/Protocols/Proxy/Trojan/Session/Session.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Credential.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Parser.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Request.hpp>
#include <Prism/Protocols/Proxy/TrustTunnel/Packet.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Header.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Id.hpp>
#include <Prism/Protocols/Proxy/Vmess/Wire/Request.hpp>
#include <Prism/Protocols/Restls/Records.hpp>

#include <TestSupport/Fixtures/Runtime/RunHelp.hpp>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Fixtures/Wire/Ss2022Wire.hpp>
#include <TestSupport/Fixtures/Wire/Transport.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <random>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    template <typename Engine>
    auto FillBytes(Engine& Rng, std::span<std::uint8_t> Out)
        -> void
    {
        for (auto& Byte : Out)
        {
            Byte = static_cast<std::uint8_t>(Rng() & 0xFFU);
        }
    }

    template <typename Engine>
    auto RandomDomain(Engine& Rng, const std::size_t MinLen, const std::size_t MaxLen)
        -> std::string
    {
        const auto Len = MinLen + static_cast<std::size_t>(Rng() % (MaxLen - MinLen + 1U));
        std::string Out;
        Out.reserve(Len);
        for (std::size_t I = 0; I < Len; ++I)
        {
            if (I > 0U && I + 1U < Len && (I % 11U) == 0U && Out.back() != '.')
            {
                Out.push_back('.');
            }
            else
            {
                Out.push_back(static_cast<char>('a' + (Rng() % 26U)));
            }
        }
        return Out;
    }

    TEST(ProtocolCodecPropertyTest, VmessAuthHeaderRoundTripAndShortLengthReject)
    {
        std::mt19937_64 Rng(0x7AE55001ULL);
        for (int Round = 0; Round < 80; ++Round)
        {
            std::array<std::uint8_t, 16> Uuid{};
            std::array<std::uint8_t, 16> ReqIv{};
            std::array<std::uint8_t, 16> ReqKey{};
            std::array<std::uint8_t, 4> AuthRand{};
            FillBytes(Rng, Uuid);
            FillBytes(Rng, ReqIv);
            FillBytes(Rng, ReqKey);
            FillBytes(Rng, AuthRand);

            Prism::Vmess::RequestHeader Header;
            Header.Cmd = Prism::Vmess::CmdTcp;
            Header.sec = Prism::Vmess::Security::Aes128Gcm;
            Header.opt = static_cast<std::uint8_t>(Prism::Vmess::Option::ChunkStream);
            Header.Target.Type = Prism::Vmess::AddressType::Domain;
            Header.Target.Host = RandomDomain(Rng, 3U, 64U);
            Header.Target.Port = static_cast<std::uint16_t>(1U + (Rng() % 65534U));

            const Prism::Vmess::RequestMeta Meta{
                ReqIv, ReqKey, static_cast<std::uint8_t>(Rng() & 0xFFU), static_cast<std::uint8_t>(Rng() % 16U)};
            const auto Plain = Prism::Vmess::BuildRequestHeader(Header, Meta);
            ASSERT_FALSE(Plain.empty());

            const auto CmdKey = Prism::Vmess::CmdKeyFromUuid(Uuid);
            const auto NowSec = static_cast<std::int64_t>(
                std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                    .count());
            const auto Wire = Prism::Vmess::SealAuthHeader(CmdKey,
                Prism::Vmess::AuthHeaderInput{Plain, NowSec, AuthRand});
            ASSERT_GT(Wire.size(), 42U);

            std::vector<std::uint8_t> Opened;
            ASSERT_EQ(Prism::Vmess::OpenAuthHeader(CmdKey, Wire, Opened), Prism::Error::None);
            EXPECT_EQ(Opened, Plain);

            Prism::Vmess::RequestHeader Parsed{};
            Prism::Vmess::RequestMetaOut ParsedMeta{};
            ASSERT_EQ(Prism::Vmess::ParseRequestHeader(Opened, Parsed, ParsedMeta), Prism::Error::None);
            EXPECT_EQ(Parsed.Target.Host, Header.Target.Host);
            EXPECT_EQ(Parsed.Target.Port, Header.Target.Port);
            EXPECT_EQ(ParsedMeta.iv, ReqIv);
            EXPECT_EQ(ParsedMeta.key, ReqKey);
            EXPECT_EQ(ParsedMeta.v, Meta.v);

            // 单比特篡改必须被拒绝
            auto BadWire = Wire;
            BadWire[Rng() % BadWire.size()] ^= 0x80U;
            std::vector<std::uint8_t> BadOut;
            EXPECT_NE(Prism::Vmess::OpenAuthHeader(CmdKey, BadWire, BadOut), Prism::Error::None);
        }

        // CE-2 回归：明文长度 < 2 的畸形头载荷在 OpenAuthHeader 必须拒绝
        std::array<std::uint8_t, 16> Uuid{};
        FillBytes(Rng, Uuid);
        const auto CmdKey = Prism::Vmess::CmdKeyFromUuid(Uuid);
        std::array<std::uint8_t, 4> AuthRand{1, 2, 3, 4};
        std::array<std::uint8_t, 1> TooShort{0x42};
        const auto ShortWire = Prism::Vmess::SealAuthHeader(CmdKey,
            Prism::Vmess::AuthHeaderInput{TooShort, 1700000000, AuthRand});
        if (!ShortWire.empty())
        {
            std::vector<std::uint8_t> Out;
            EXPECT_NE(Prism::Vmess::OpenAuthHeader(CmdKey, ShortWire, Out), Prism::Error::None);
        }
    }

    TEST(ProtocolCodecPropertyTest, Shadowsocks2022IncrementalSplitAndPaddingBounds)
    {
        std::mt19937_64 Rng(0x55202202ULL);
        for (int Round = 0; Round < 80; ++Round)
        {
            std::array<std::uint8_t, 16> Psk{};
            std::array<std::uint8_t, 16> Salt{};
            FillBytes(Rng, Psk);
            FillBytes(Rng, Salt);

            Prism::Shadowsocks2022::Message Msg;
            Msg.dst.Type = Prism::Shadowsocks2022::AddressType::Domain;
            Msg.dst.Host = RandomDomain(Rng, 4U, 80U);
            Msg.dst.Port = static_cast<std::uint16_t>(1U + (Rng() % 65534U));
            const auto InitLen = static_cast<std::size_t>(Rng() % 257U);
            Msg.InitialPayload.resize(InitLen);
            for (auto& Ch : Msg.InitialPayload)
            {
                Ch = static_cast<char>('A' + (Rng() % 26U));
            }

            const auto NowSec = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                    .count());
            const auto PadLen = static_cast<std::uint16_t>(Rng() % 901U);
            const auto Wire = Prism::Testing::Ss2022Wire::Build(Psk, Msg, {Salt, NowSec, PadLen});
            ASSERT_FALSE(Wire.empty());

            // 任意随机分片喂入解析器都必须产生完全相同的握手结果
            Prism::Shadowsocks2022::Parser Parser(Psk);
            std::error_code Ec;
            std::size_t Offset = 0;
            std::size_t Consumed = 0;
            while (Offset < Wire.size() && !Parser.IsDone())
            {
                const auto Step = (std::min)(Wire.size() - Offset,
                    static_cast<std::size_t>(1U + (Rng() % 23U)));
                Consumed = Parser.Put(Net::buffer(Wire.data() + Offset, Step), Ec);
                Offset += Step;
                if (!Parser.IsDone())
                {
                    EXPECT_EQ(Ec, Prism::make_error_code(Prism::Error::NeedMore));
                }
            }
            ASSERT_TRUE(Parser.IsDone());
            EXPECT_FALSE(Ec);
            EXPECT_EQ(Consumed, Offset);
            EXPECT_EQ(Parser.Get().dst.Host, Msg.dst.Host);
            EXPECT_EQ(Parser.Get().dst.Port, Msg.dst.Port);
            EXPECT_EQ(Parser.Get().InitialPayload, Msg.InitialPayload);
            EXPECT_EQ(Parser.TimeSec(), NowSec);
            EXPECT_TRUE(Parser.IsTimestampFresh(30U));

            // 篡改密文字节必须被认证拒绝
            auto BadWire = Wire;
            BadWire[16U + (Rng() % (BadWire.size() - 16U))] ^= 0x01U;
            Prism::Shadowsocks2022::Parser BadParser(Psk);
            std::error_code BadEc;
            (void)BadParser.Put(Net::buffer(BadWire), BadEc);
            EXPECT_FALSE(BadParser.IsDone());
            EXPECT_TRUE(static_cast<bool>(BadEc));
        }
    }

    TEST(ProtocolCodecPropertyTest, TrojanIncrementalSplitAndAuthRejection)
    {
        std::mt19937_64 Rng(0x7A01A403ULL);
        for (int Round = 0; Round < 80; ++Round)
        {
            const std::string Password = "pw-" + std::to_string(Rng());
            const std::string Cred = Prism::Trojan::Credential(Password);
            ASSERT_EQ(Cred.size(), Prism::Trojan::CredentialLen);

            Prism::Trojan::Address Target;
            const auto Kind = Rng() % 3U;
            if (Kind == 0U)
            {
                Target.Type = Prism::Trojan::AddressType::Ipv4;
                Target.Host = std::to_string(1U + (Rng() % 223U)) + "." + std::to_string(Rng() % 256U) +
                    "." + std::to_string(Rng() % 256U) + "." + std::to_string(1U + (Rng() % 254U));
            }
            else if (Kind == 1U)
            {
                Target.Type = Prism::Trojan::AddressType::Domain;
                Target.Host = RandomDomain(Rng, 1U, 255U);
            }
            else
            {
                Target.Type = Prism::Trojan::AddressType::Ipv6;
                Target.Host = "2001:db8::1";
            }
            Target.Port = static_cast<std::uint16_t>(1U + (Rng() % 65534U));

            const auto Wire = Prism::Trojan::BuildRequest(Cred, Prism::Trojan::Command::Connect, Target);
            ASSERT_FALSE(Wire.empty());

            // 附加尾随载荷并按随机分片喂入，验证精确消耗边界
            std::vector<std::uint8_t> Stream = Wire;
            const auto TailLen = static_cast<std::size_t>(Rng() % 33U);
            for (std::size_t I = 0; I < TailLen; ++I)
            {
                Stream.push_back(static_cast<std::uint8_t>(0xAAU ^ I));
            }

            Prism::Trojan::Parser Parser(Password, true);
            std::error_code Ec;
            std::size_t TotalFed = 0;
            std::size_t HeaderConsumed = 0;
            while (TotalFed < Stream.size() && !Parser.IsDone())
            {
                const auto Step = (std::min)(Stream.size() - TotalFed,
                    static_cast<std::size_t>(1U + (Rng() % 17U)));
                const auto N = Parser.Put(Net::buffer(Stream.data() + TotalFed, Step), Ec);
                if (Parser.IsDone())
                {
                    HeaderConsumed = TotalFed + N;
                    break;
                }
                EXPECT_EQ(Ec, Prism::make_error_code(Prism::Error::NeedMore));
                TotalFed += Step;
            }
            ASSERT_TRUE(Parser.IsDone());
            EXPECT_FALSE(Ec);
            EXPECT_EQ(HeaderConsumed, Wire.size());
            EXPECT_EQ(Parser.Get().Target.Type, Target.Type);
            if (Target.Type == Prism::Trojan::AddressType::Ipv6)
            {
                const std::string ExpectedV6("\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01", 16U);
                EXPECT_EQ(Parser.Get().Target.Host, ExpectedV6);
            }
            else
            {
                EXPECT_EQ(Parser.Get().Target.Host, Target.Host);
            }
            EXPECT_EQ(Parser.Get().Target.Port, Target.Port);

            // 错误密码必须拒绝认证
            Prism::Trojan::Parser WrongParser(Password + "x", true);
            std::error_code WrongEc;
            (void)WrongParser.Put(Net::buffer(Wire), WrongEc);
            EXPECT_FALSE(WrongParser.IsDone());
            EXPECT_TRUE(static_cast<bool>(WrongEc));
        }
    }

    TEST(ProtocolCodecPropertyTest, TrustTunnelDgramLengthFramingLargeAndCoalesced)
    {
        // CE-4 反例回归：2 字节长度定界 + ReadExact 必须完整支持 >512B 负载与多包粘包
        Net::io_context Ioc;
        Prism::Testing::RunCoro(Ioc,
            [&]() -> Net::awaitable<void>
            {
                auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(Ioc.get_executor());
                auto ClientUp = std::make_shared<Prism::MemStream>(std::move(ClientRaw));
                auto ServerUp = std::make_shared<Prism::MemStream>(std::move(ServerRaw));

                auto ClientDgram = Prism::Trusttunnel::Dgram::Create({ClientUp});
                auto ServerDgram = Prism::Trusttunnel::Dgram::Create({ServerUp});
                EXPECT_TRUE(ClientDgram.has_value());
                EXPECT_TRUE(ServerDgram.has_value());

                std::mt19937_64 Rng(0x7A057004ULL);
                struct PacketCase
                {
                    std::string Host;
                    std::uint16_t Port;
                    std::vector<std::uint8_t> Payload;
                };
                std::vector<PacketCase> Cases;
                const std::array<std::size_t, 8> Sizes = {0U, 1U, 255U, 512U, 513U, 1400U, 2048U, 4096U};
                for (const auto Size : Sizes)
                {
                    PacketCase Item;
                    Item.Host = RandomDomain(Rng, 3U, 255U);
                    Item.Port = static_cast<std::uint16_t>(1U + (Rng() % 65534U));
                    Item.Payload.resize(Size);
                    FillBytes(Rng, Item.Payload);
                    Cases.push_back(std::move(Item));
                }

                // 连续背靠背发送全部 datagram，制造粘包场景
                for (const auto& Item : Cases)
                {
                    const auto Sent = co_await (*ClientDgram)->AsyncSendTo(Item.Host, Item.Port, Item.Payload);
                    EXPECT_TRUE(Sent.has_value());
                }

                for (const auto& Expected : Cases)
                {
                    std::string GotHost;
                    std::uint16_t GotPort = 0;
                    std::vector<std::uint8_t> GotPayload;
                    const auto Recv = co_await (*ServerDgram)->AsyncReceiveFrom(GotHost, GotPort, GotPayload);
                    EXPECT_TRUE(Recv.has_value());
                    EXPECT_EQ(GotHost, Expected.Host);
                    EXPECT_EQ(GotPort, Expected.Port);
                    EXPECT_EQ(GotPayload, Expected.Payload);
                }

                const auto CReceipt = co_await Prism::Testing::CloseFixture(*ClientDgram);
                const auto SReceipt = co_await Prism::Testing::CloseFixture(*ServerDgram);
                Prism::Testing::ExpectFixtureCloseReceipt(CReceipt);
                Prism::Testing::ExpectFixtureCloseReceipt(SReceipt);
            });
    }

    TEST(ProtocolCodecPropertyTest, RestlsBaseHasherEquivalenceZeroCopyAndTamperReject)
    {
        namespace Restls = Prism::Restls;
        namespace Detail = Prism::Restls::Detail;
        std::mt19937_64 Rng(0xAE571505ULL);

        const auto Secret = Detail::DeriveSecret("property-test-restls-secret");
        std::array<std::uint8_t, 32> ServerRandom{};
        FillBytes(Rng, ServerRandom);

        const auto ToClientBase =
            Detail::MakeDirectionBaseHasher(Secret, ServerRandom, Restls::FlowDirection::ToClient);
        const auto ToServerBase =
            Detail::MakeDirectionBaseHasher(Secret, ServerRandom, Restls::FlowDirection::ToServer);

        std::vector<std::uint8_t> WireWithBase;
        std::vector<std::uint8_t> WireWithoutBase;
        for (int Round = 0; Round < 100; ++Round)
        {
            auto Direction = Restls::FlowDirection::ToServer;
            const auto* Base = &ToServerBase;
            if (Round % 2 == 0)
            {
                Direction = Restls::FlowDirection::ToClient;
                Base = &ToClientBase;
            }
            const auto Counter = static_cast<std::uint64_t>(Round);
            const auto DataLen = static_cast<std::size_t>(Rng() % 2049U);
            const auto PadLen = static_cast<std::size_t>(Rng() % 129U);
            std::vector<std::uint8_t> Data(DataLen);
            FillBytes(Rng, Data);

            const Detail::FrameOptions Opts{
                .Secret = Secret,
                .ServerRandom = ServerRandom,
                .Direction = Direction,
                .Counter = Counter,
                .ClientFinished = {},
                .Data = Data,
                .PaddingLength = PadLen,
                .Command = Restls::CmdTypeNoop,
                .CommandArgument = 0,
            };
            ASSERT_EQ(Detail::BuildFrameInto(Opts, WireWithBase, Base), Prism::Error::None);
            ASSERT_EQ(Detail::BuildFrameInto(Opts, WireWithoutBase, nullptr), Prism::Error::None);
            // 预计算 BaseHasher 与冷初始化结果必须逐字节一致
            EXPECT_EQ(WireWithBase, WireWithoutBase);

            Detail::DecodedFrameView View;
            ASSERT_EQ(
                Detail::DecodeFrameView(WireWithBase,
                    Detail::DecodeOptions{.Secret = Secret,
                        .ServerRandom = ServerRandom,
                        .Direction = Direction,
                        .Counter = Counter,
                        .ClientFinished = {},
                        .BaseHasher = Base},
                    View),
                Prism::Error::None);
            EXPECT_EQ(View.PaddingLength, PadLen);
            EXPECT_TRUE(std::equal(View.Data.begin(), View.Data.end(), Data.begin(), Data.end()));

            // 单比特篡改必须返回 BadAuth
            auto Tampered = WireWithBase;
            Tampered[5U + (Rng() % (Tampered.size() - 5U))] ^= 0x04U;
            Detail::DecodedFrameView BadView;
            EXPECT_NE(
                Detail::DecodeFrameView(Tampered,
                    Detail::DecodeOptions{.Secret = Secret,
                        .ServerRandom = ServerRandom,
                        .Direction = Direction,
                        .Counter = Counter,
                        .ClientFinished = {},
                        .BaseHasher = Base},
                    BadView),
                Prism::Error::None);
        }
    }

    TEST(ProtocolCodecPropertyTest, Hysteria2PipelinedHeaderPayloadPreservation)
    {
        // CE-16 反例回归：Hysteria2 原始请求头后紧跟管道化负载（如 1 字节 'P'）时，
        // ParseRawRequest 必须精确报告 Consumed，且 FastBuf 迁移至 Wire 后不得再按原 Consumed 二次擦除。
        std::mt19937_64 Rng(0x48593250ULL);
        for (int Case = 0; Case < 128; ++Case)
        {
            const std::string Addr = "127.0.0.1:" + std::to_string(10000 + (Rng() % 50000));
            const std::size_t PadLen = static_cast<std::size_t>(Rng() % 32U);
            const std::size_t PayloadLen = static_cast<std::size_t>(Rng() % 64U);

            std::vector<std::byte> Packet;
            // Hysteria2 TCP Request type varint 0x401 = 2-byte QUIC varint: 0x44, 0x01
            Packet.push_back(std::byte{0x44});
            Packet.push_back(std::byte{0x01});
            Packet.push_back(static_cast<std::byte>(Addr.size()));
            for (const char Ch : Addr)
            {
                Packet.push_back(static_cast<std::byte>(Ch));
            }
            Packet.push_back(static_cast<std::byte>(PadLen));
            for (std::size_t I = 0; I < PadLen; ++I)
            {
                Packet.push_back(static_cast<std::byte>(0x20U + (I & 0x3FU)));
            }
            const std::size_t ExpectedHeaderLen = Packet.size();

            std::vector<std::byte> ExpectedPayload(PayloadLen);
            for (std::size_t I = 0; I < PayloadLen; ++I)
            {
                ExpectedPayload[I] = static_cast<std::byte>(Rng() & 0xFFU);
                Packet.push_back(ExpectedPayload[I]);
            }

            Prism::Hysteria2::StreamDetail::RawRequest ParsedReq{};
            const auto Result = Prism::Hysteria2::StreamDetail::ParseRawRequest(Packet, ParsedReq);
            ASSERT_EQ(Result, Prism::Hysteria2::StreamDetail::ParseResult::Ready);
            EXPECT_EQ(ParsedReq.Consumed, ExpectedHeaderLen);

            // 模拟 StreamSession FastBuf -> Wire 迁移逻辑，验证无二次擦除
            std::vector<std::byte> Wire;
            const std::size_t FastLen = Packet.size();
            if (FastLen > 0U && Wire.empty())
            {
                if (FastLen > ParsedReq.Consumed)
                {
                    Wire.assign(Packet.begin() + static_cast<std::ptrdiff_t>(ParsedReq.Consumed),
                        Packet.begin() + static_cast<std::ptrdiff_t>(FastLen));
                }
                ParsedReq.Consumed = 0U;
            }
            Wire.erase(Wire.begin(), Wire.begin() + static_cast<std::ptrdiff_t>(ParsedReq.Consumed));
            EXPECT_EQ(Wire, ExpectedPayload);
        }
    }

    TEST(ProtocolCodecPropertyTest, TrojanBufferedHandshakeArbitraryChunksAndPiggybackEof)
    {
        // Wave 16 属性回归：Trojan 512 B 缓冲握手对任意分片、附带载荷及立即 EOF 均须精确保留边界。
        Net::io_context Ioc;
        const std::array<std::size_t, 6> ChunkSizes = {1U, 3U, 7U, 56U, 68U, 512U};
        Prism::Testing::RunCoro(Ioc,
            [&]() -> Net::awaitable<void>
            {
                std::mt19937_64 Rng(0x7A01A416ULL);
                for (const auto Step : ChunkSizes)
                {
                    const std::string Password = "secret-trojan-prop";
                    const Prism::Trojan::Address Target{Prism::Trojan::AddressType::Ipv4, "127.0.0.1", 8443};
                    auto Wire = Prism::Trojan::BuildRequest(
                        Prism::Trojan::Credential(Password), Prism::Trojan::Command::Connect, Target);
                    std::vector<std::uint8_t> Tail(static_cast<std::size_t>(1U + (Rng() % 128U)));
                    FillBytes(Rng, Tail);
                    Wire.insert(Wire.end(), Tail.begin(), Tail.end());

                    auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(Ioc.get_executor());
                    auto Client = std::make_shared<Prism::MemStream>(std::move(ClientRaw));
                    auto Server = std::make_shared<Prism::MemStream>(std::move(ServerRaw));
                    auto Conn = std::make_shared<Prism::Trojan::Conn<>>(Server, Password);

                    bool WriteDone = false;
                    Net::co_spawn(Ioc,
                        [&]() -> Net::awaitable<void>
                        {
                            for (std::size_t Off = 0; Off < Wire.size(); Off += Step)
                            {
                                const auto N = (std::min)(Step, Wire.size() - Off);
                                const auto W = co_await Client->WriteSome(
                                    std::as_bytes(std::span(Wire.data() + Off, N)));
                                EXPECT_FALSE(W.Failure.Failed());
                            }
                            EXPECT_TRUE((co_await Client->WriteShutdown()).has_value());
                            WriteDone = true;
                        },
                        Net::detached);

                    const auto Hs = co_await Conn->ReadHandshake();
                    EXPECT_TRUE(Hs.has_value());
                    if (Hs)
                    {
                        EXPECT_EQ(Hs->Target.Host, Target.Host);
                        EXPECT_EQ(Hs->Target.Port, Target.Port);
                    }
                    std::vector<std::uint8_t> Got;
                    std::array<std::byte, 64> Buf{};
                    while (true)
                    {
                        const auto R = co_await Conn->ReadSome(Buf);
                        if (R.Bytes > 0U)
                        {
                            const auto* Ptr = reinterpret_cast<const std::uint8_t*>(Buf.data());
                            Got.insert(Got.end(), Ptr, Ptr + R.Bytes);
                        }
                        if (R.Failure.Failed())
                        {
                            EXPECT_EQ(R.Failure.Code, Prism::Fault::Code::Eof);
                            break;
                        }
                    }
                    while (!WriteDone)
                        co_await Net::post(Ioc, Net::use_awaitable);
                    EXPECT_EQ(Got, Tail);
                    Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Conn));
                    Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Client));
                }
            });
    }

    TEST(ProtocolCodecPropertyTest, Shadowsocks2022LazyWindowGrowthMultiChunkRoundtrip)
    {
        // Wave 8/16/17 属性回归：RecWindow 4 KiB->128 KiB 懒扩容 + 批量分块加解密跨 4K/16K/48K/128K 边界一致。
        Net::io_context Ioc;
        Prism::Testing::RunCoro(Ioc,
            [&]() -> Net::awaitable<void>
            {
                std::mt19937_64 Rng(0x55202216ULL);
                std::array<std::uint8_t, 16> Psk{};
                FillBytes(Rng, Psk);
                auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(Ioc.get_executor());
                auto ClientUp = std::make_shared<Prism::MemStream>(std::move(ClientRaw));
                auto ServerUp = std::make_shared<Prism::MemStream>(std::move(ServerRaw));
                const Prism::Shadowsocks2022::ClientConfig Cfg{Psk};
                const Prism::Shadowsocks2022::ServerConfig SCfg{Psk, 30, {}};
                const Prism::Shadowsocks2022::Address Target{
                    Prism::Shadowsocks2022::AddressType::Ipv4, "127.0.0.1", 443};
                std::expected<Prism::Shadowsocks2022::SharedConn, Prism::Fault::Failure> ClientConn;
                std::expected<Prism::Shadowsocks2022::AcceptedConnection, Prism::Fault::Failure> ServerAccepted;
                bool DoneC = false, DoneS = false;
                Net::co_spawn(Ioc, [&]() -> Net::awaitable<void> {
                    ClientConn = co_await Prism::Shadowsocks2022::Connect(ClientUp, Cfg, Target); DoneC = true;
                }, Net::detached);
                Net::co_spawn(Ioc, [&]() -> Net::awaitable<void> {
                    ServerAccepted = co_await Prism::Shadowsocks2022::Accept(ServerUp, SCfg); DoneS = true;
                }, Net::detached);
                while (!DoneC || !DoneS) co_await Net::post(Ioc, Net::use_awaitable);
                EXPECT_TRUE(ClientConn.has_value());
                EXPECT_TRUE(ServerAccepted.has_value());
                if (!ClientConn || !ServerAccepted) co_return;
                for (const auto Size : std::array<std::size_t, 5>{1U, 3000U, 17000U, 49152U, 140000U})
                {
                    std::vector<std::uint8_t> Plain(Size), Received;
                    FillBytes(Rng, Plain);
                    Received.reserve(Size);
                    bool SendDone = false;
                    Net::co_spawn(Ioc, [&]() -> Net::awaitable<void> {
                        for (std::size_t Sent = 0; Sent < Plain.size();)
                        {
                            const auto W = co_await (*ClientConn)->WriteSome(std::as_bytes(std::span(Plain).subspan(Sent)));
                            EXPECT_FALSE(W.Failure.Failed());
                            Sent += W.Bytes;
                        }
                        SendDone = true;
                    }, Net::detached);
                    std::vector<std::byte> Scratch(65536U);
                    while (Received.size() < Size)
                    {
                        const auto R = co_await ServerAccepted->Connection->ReadSome(Scratch);
                        EXPECT_FALSE(R.Failure.Failed());
                        const auto* Ptr = reinterpret_cast<const std::uint8_t*>(Scratch.data());
                        Received.insert(Received.end(), Ptr, Ptr + R.Bytes);
                    }
                    while (!SendDone) co_await Net::post(Ioc, Net::use_awaitable);
                    EXPECT_EQ(Received, Plain);
                }
                Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(*ClientConn));
                Prism::Testing::ExpectFixtureCloseReceipt(
                    co_await Prism::Testing::CloseFixture(ServerAccepted->Connection));
            });
    }

    TEST(ProtocolCodecPropertyTest, Shadowsocks2022PendingLenBatchDecryptAndSyncPartialWriteDrain)
    {
        // CE-26/CE-27 回归：验证任意块尺寸（含 0 字节空块/16 KiB/32 KiB/65500 B）批量解包、
        // PendingChunkLen_ 跨小缓冲保留、以及同步写快路径遇部分写/would_block 后异步续写不重复推进 Nonce。
        Net::io_context Ioc;
        Prism::Testing::RunCoro(Ioc,
            [&]() -> Net::awaitable<void>
            {
                std::mt19937_64 Rng(0x5353323253594E43ULL);
                std::array<std::uint8_t, 16> Psk{};
                FillBytes(Rng, Psk);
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
                while (!Accepted) co_await Net::post(Ioc, Net::use_awaitable);
                Acceptor.close();
                auto ClientUp = Prism::Transport::MakeReliable(std::move(ClientSock));
                auto ServerUp = Prism::Transport::MakeReliable(std::move(ServerSock));
                Prism::Shadowsocks2022::ClientConfig Cfg{Psk};
                Prism::Shadowsocks2022::ServerConfig SCfg{Psk, 30U, {}};
                const Prism::Shadowsocks2022::Address Target{
                    Prism::Shadowsocks2022::AddressType::Ipv4, "127.0.0.1", 8443};
                std::expected<Prism::Shadowsocks2022::SharedConn, Prism::Fault::Failure> ClientConn;
                std::expected<Prism::Shadowsocks2022::AcceptedConnection, Prism::Fault::Failure> ServerAccepted;
                bool DoneC = false, DoneS = false;
                Net::co_spawn(Ioc, [&]() -> Net::awaitable<void> {
                    ClientConn = co_await Prism::Shadowsocks2022::Connect(ClientUp, Cfg, Target); DoneC = true;
                }, Net::detached);
                Net::co_spawn(Ioc, [&]() -> Net::awaitable<void> {
                    ServerAccepted = co_await Prism::Shadowsocks2022::Accept(ServerUp, SCfg); DoneS = true;
                }, Net::detached);
                while (!DoneC || !DoneS) co_await Net::post(Ioc, Net::use_awaitable);
                co_await Net::post(Ioc, Net::use_awaitable);
                EXPECT_TRUE(ClientConn.has_value());
                EXPECT_TRUE(ServerAccepted.has_value());
                if (!ClientConn || !ServerAccepted) co_return;

                auto ClientRelay = (*ClientConn)->AcquireRelayStream();
                auto ServerRelay = ServerAccepted->Connection->AcquireRelayStream();
                EXPECT_NE(ClientRelay, nullptr);
                EXPECT_NE(ServerRelay, nullptr);
                if (!ClientRelay || !ServerRelay) co_return;

                std::vector<std::uint8_t> Expected;
                const std::array<std::size_t, 6> ChunkSizes{17U, 1024U, 16384U, 32768U, 65500U, 31337U};
                for (const auto Size : ChunkSizes)
                {
                    std::vector<std::uint8_t> Piece(Size);
                    FillBytes(Rng, Piece);
                    Expected.insert(Expected.end(), Piece.begin(), Piece.end());
                }

                bool SendDone = false;
                Net::co_spawn(Ioc, [&]() -> Net::awaitable<void> {
                    std::size_t Offset = 0U;
                    for (const auto Size : ChunkSizes)
                    {
                        auto Slice = std::as_bytes(std::span<const std::uint8_t>(Expected.data() + Offset, Size));
                        while (!Slice.empty())
                        {
                            Prism::IoResult W;
                            if (const auto Sync = ClientRelay->TryWriteSomeSync(Slice))
                                W = *Sync;
                            else
                                W = co_await ClientRelay->WriteSome(Slice);
                            EXPECT_FALSE(W.Failure.Failed());
                            Slice = Slice.subspan(W.Bytes);
                        }
                        Offset += Size;
                    }
                    const auto Shut = co_await ClientRelay->ShutdownWrite();
                    EXPECT_TRUE(Shut.has_value());
                    SendDone = true;
                }, Net::detached);

                // 用交替小缓冲（133 B）与大缓冲（65500 B）读出，覆盖 PendingChunkLen_ 缓存与多块批量解密
                std::vector<std::uint8_t> Received;
                Received.reserve(Expected.size());
                std::vector<std::byte> SmallBuf(133U);
                std::vector<std::byte> BigBuf(65500U);
                bool UseSmall = true;
                while (true)
                {
                    auto TargetBuf = UseSmall ? std::span<std::byte>(SmallBuf) : std::span<std::byte>(BigBuf);
                    UseSmall = !UseSmall;
                    Prism::IoResult R;
                    if (const auto Sync = ServerRelay->TryReadSomeSync(TargetBuf))
                        R = *Sync;
                    else
                        R = co_await ServerRelay->ReadSome(TargetBuf);
                    if (R.Bytes > 0U)
                    {
                        const auto* Ptr = reinterpret_cast<const std::uint8_t*>(TargetBuf.data());
                        Received.insert(Received.end(), Ptr, Ptr + R.Bytes);
                    }
                    if (R.Failure.Failed())
                    {
                        EXPECT_EQ(R.Failure.Code, Prism::Fault::Code::Eof);
                        break;
                    }
                }
                while (!SendDone) co_await Net::post(Ioc, Net::use_awaitable);
                EXPECT_EQ(Received, Expected);
                ClientRelay.reset();
                ServerRelay.reset();
                Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(*ClientConn));
                Prism::Testing::ExpectFixtureCloseReceipt(
                    co_await Prism::Testing::CloseFixture(ServerAccepted->Connection));
            });
    }
} // namespace
