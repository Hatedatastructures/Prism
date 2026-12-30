/**
 * @file AuditProtoProp.cpp
 * @brief 支柱 3-4 协议、重放、分帧、XHTTP、内层识别、DNS 与 QUIC 准入深度回归测试。
 */
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Infra/Crypto/ReplayFilter.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Support/IngressGuard.hpp>
#include <Prism/Network/Boundary/QuicInitial.hpp>
#include <Prism/Network/Boundary/QuicRegistry.hpp>
#include <Prism/Network/Dns/Cache.hpp>
#include <Prism/Network/Packet/Classifier.hpp>
#include <Prism/Protocols/Http/V1/Parser.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Http/V2/Wire/Frame.hpp>
#include <Prism/Protocols/Http/V2/Wire/Hpack.hpp>
#include <Prism/Protocols/Proxy/Vmess/Wire/Chunk.hpp>
#include <Prism/Protocols/Xhttp/SplitIo/Io.hpp>
#include <Prism/Runtime/Recognition/Profile/Profile.hpp>

#include <TestSupport/Fixtures/Stream/MemStream.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/use_future.hpp>
#include <gtest/gtest.h>
#include <openssl/aead.h>
#include <openssl/aes.h>
#include <openssl/digest.h>
#include <openssl/hkdf.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    /** @brief 在单线程 io_context 上驱动协程并取回返回值。 */
    template <typename Awaitable>
    auto RunCoro(Net::io_context& Io, Awaitable Coro)
    {
        Io.restart();
        auto Future = Net::co_spawn(Io, std::move(Coro), Net::use_future);
        Io.run();
        return Future.get();
    }

    /** @brief 构造 HTTP/2 客户端连接序言字节。 */
    [[nodiscard]] auto Http2ClientPreface()
        -> std::vector<std::byte>
    {
        constexpr std::string_view Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        std::vector<std::byte> Out(Preface.size());
        std::memcpy(Out.data(), Preface.data(), Preface.size());
        return Out;
    }

    /** @brief 追加大端 16 位整数。 */
    auto AppendU16Be(std::vector<std::uint8_t>& Out, const std::uint16_t Value)
        -> void
    {
        Out.push_back(static_cast<std::uint8_t>((Value >> 8U) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>(Value & 0xFFU));
    }

    /** @brief 追加大端 24 位整数。 */
    auto AppendU24Be(std::vector<std::uint8_t>& Out, const std::size_t Value)
        -> void
    {
        Out.push_back(static_cast<std::uint8_t>((Value >> 16U) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>((Value >> 8U) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>(Value & 0xFFU));
    }

    /** @brief 追加大端 32 位整数。 */
    auto AppendU32Be(std::vector<std::uint8_t>& Out, const std::uint32_t Value)
        -> void
    {
        Out.push_back(static_cast<std::uint8_t>((Value >> 24U) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>((Value >> 16U) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>((Value >> 8U) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>(Value & 0xFFU));
    }

    /** @brief 追加 QUIC 变长整数（支持 0..16383）。 */
    auto AppendVarInt(std::vector<std::uint8_t>& Out, const std::uint64_t Value)
        -> void
    {
        if (Value < 64U)
        {
            Out.push_back(static_cast<std::uint8_t>(Value));
            return;
        }
        Out.push_back(static_cast<std::uint8_t>(0x40U | ((Value >> 8U) & 0x3FU)));
        Out.push_back(static_cast<std::uint8_t>(Value & 0xFFU));
    }

    /** @brief 执行 RFC 8446 / 9001 HKDF-Expand-Label。 */
    [[nodiscard]] auto ExpandLabel(const std::span<const std::uint8_t> Secret, const std::string_view Label,
        const std::span<std::uint8_t> Output)
        -> bool
    {
        std::vector<std::uint8_t> Info;
        AppendU16Be(Info, static_cast<std::uint16_t>(Output.size()));
        const std::string Full = "tls13 " + std::string(Label);
        Info.push_back(static_cast<std::uint8_t>(Full.size()));
        Info.insert(Info.end(), Full.begin(), Full.end());
        Info.push_back(0U);
        return HKDF_expand(Output.data(), Output.size(), EVP_sha256(), Secret.data(), Secret.size(),
                   Info.data(), Info.size()) == 1;
    }

    /** @brief 构造 SNI 在前、ALPN 在后的完整 ClientHello 握手消息。 */
    [[nodiscard]] auto BuildOrderedClientHello(const std::string_view Sni, const std::string_view Alpn)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Body;
        AppendU16Be(Body, 0x0303U);
        Body.insert(Body.end(), 32U, 0x11U);
        Body.push_back(0U);
        AppendU16Be(Body, 2U);
        AppendU16Be(Body, 0x1301U);
        Body.push_back(1U);
        Body.push_back(0U);

        std::vector<std::uint8_t> Ext;
        std::vector<std::uint8_t> SniExt;
        AppendU16Be(SniExt, static_cast<std::uint16_t>(3U + Sni.size()));
        SniExt.push_back(0U);
        AppendU16Be(SniExt, static_cast<std::uint16_t>(Sni.size()));
        SniExt.insert(SniExt.end(), Sni.begin(), Sni.end());
        AppendU16Be(Ext, 0x0000U);
        AppendU16Be(Ext, static_cast<std::uint16_t>(SniExt.size()));
        Ext.insert(Ext.end(), SniExt.begin(), SniExt.end());

        std::vector<std::uint8_t> AlpnExt;
        AppendU16Be(AlpnExt, static_cast<std::uint16_t>(1U + Alpn.size()));
        AlpnExt.push_back(static_cast<std::uint8_t>(Alpn.size()));
        AlpnExt.insert(AlpnExt.end(), Alpn.begin(), Alpn.end());
        AppendU16Be(Ext, 0x0010U);
        AppendU16Be(Ext, static_cast<std::uint16_t>(AlpnExt.size()));
        Ext.insert(Ext.end(), AlpnExt.begin(), AlpnExt.end());

        AppendU16Be(Body, static_cast<std::uint16_t>(Ext.size()));
        Body.insert(Body.end(), Ext.begin(), Ext.end());

        std::vector<std::uint8_t> Message;
        Message.push_back(0x01U);
        AppendU24Be(Message, Body.size());
        Message.insert(Message.end(), Body.begin(), Body.end());
        return Message;
    }

    /** @brief 描述单个加密 QUIC v1 Initial CRYPTO 分片的构造参数。 */
    struct QuicFragmentSpec final
    {
        std::span<const std::uint8_t> Dcid;
        std::uint64_t CryptoOffset{0U};
        std::span<const std::uint8_t> CryptoBytes;
        std::uint8_t PacketNumber{1U};
    };

    /** @brief 构造单个 RFC 9001 QUIC v1 加密 Initial 数据报。 */
    [[nodiscard]] auto SealQuicV1Initial(const QuicFragmentSpec Spec)
        -> std::vector<std::byte>
    {
        constexpr std::array<std::uint8_t, 20> SaltV1 = {
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
            0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        };
        std::array<std::uint8_t, 32> InitialSecret{};
        std::size_t SecretLen = 0U;
        EXPECT_EQ(HKDF_extract(InitialSecret.data(), &SecretLen, EVP_sha256(), Spec.Dcid.data(),
                      Spec.Dcid.size(), SaltV1.data(), SaltV1.size()),
            1);
        std::array<std::uint8_t, 32> ClientSecret{};
        std::array<std::uint8_t, 16> Key{};
        std::array<std::uint8_t, 12> Iv{};
        std::array<std::uint8_t, 16> HpKey{};
        EXPECT_TRUE(ExpandLabel(InitialSecret, "client in", ClientSecret));
        EXPECT_TRUE(ExpandLabel(ClientSecret, "quic key", Key));
        EXPECT_TRUE(ExpandLabel(ClientSecret, "quic iv", Iv));
        EXPECT_TRUE(ExpandLabel(ClientSecret, "quic hp", HpKey));

        std::vector<std::uint8_t> Plaintext;
        Plaintext.push_back(0x06U);
        AppendVarInt(Plaintext, Spec.CryptoOffset);
        AppendVarInt(Plaintext, Spec.CryptoBytes.size());
        Plaintext.insert(Plaintext.end(), Spec.CryptoBytes.begin(), Spec.CryptoBytes.end());

        std::vector<std::uint8_t> Header;
        Header.push_back(0xC1U);
        AppendU32Be(Header, 0x00000001U);
        Header.push_back(static_cast<std::uint8_t>(Spec.Dcid.size()));
        Header.insert(Header.end(), Spec.Dcid.begin(), Spec.Dcid.end());
        Header.push_back(0U);
        AppendVarInt(Header, 0U);
        const auto TargetPlaintext = 1200U - Header.size() - 2U - 2U - 16U;
        Plaintext.resize((std::max)(Plaintext.size(), TargetPlaintext), 0U);
        AppendVarInt(Header, 2U + Plaintext.size() + 16U);
        const auto PnOffset = Header.size();
        Header.push_back(0x00U);
        Header.push_back(Spec.PacketNumber);

        std::array<std::uint8_t, 12> Nonce = Iv;
        Nonce[11] ^= Spec.PacketNumber;

        EVP_AEAD_CTX Ctx{};
        EXPECT_EQ(EVP_AEAD_CTX_init(&Ctx, EVP_aead_aes_128_gcm(), Key.data(), Key.size(), 16U, nullptr), 1);
        std::vector<std::uint8_t> Ciphertext(Plaintext.size() + 16U);
        std::size_t OutLen = 0U;
        EXPECT_EQ(EVP_AEAD_CTX_seal(&Ctx, Ciphertext.data(), &OutLen, Ciphertext.size(), Nonce.data(),
                      Nonce.size(), Plaintext.data(), Plaintext.size(), Header.data(), Header.size()),
            1);
        EVP_AEAD_CTX_cleanup(&Ctx);
        Ciphertext.resize(OutLen);

        std::vector<std::uint8_t> Packet = Header;
        Packet.insert(Packet.end(), Ciphertext.begin(), Ciphertext.end());

        AES_KEY HpSchedule{};
        EXPECT_EQ(AES_set_encrypt_key(HpKey.data(), 128, &HpSchedule), 0);
        std::array<std::uint8_t, 16> Mask{};
        AES_encrypt(Packet.data() + PnOffset + 4U, Mask.data(), &HpSchedule);
        Packet[0] ^= static_cast<std::uint8_t>(Mask[0] & 0x0FU);
        Packet[PnOffset] ^= Mask[1];
        Packet[PnOffset + 1U] ^= Mask[2];

        std::vector<std::byte> Out(Packet.size());
        std::memcpy(Out.data(), Packet.data(), Packet.size());
        return Out;
    }

    /** @brief 测试用最小代次生命周期实现。 */
    class ProtoStubGeneration final : public Prism::Foundation::GenerationLifetime
    {
    public:
        explicit ProtoStubGeneration(const std::uint64_t Value) noexcept : Id_{Value} {}

        [[nodiscard]] auto Id() const noexcept
            -> Prism::GenerationId override
        {
            return Id_;
        }

    private:
        Prism::GenerationId Id_;
    };

    /** @brief 记录命中的 QUIC 连接工厂桩。 */
    class CountingQuicFactory final : public Prism::Contract::QuicConnectionFactory
    {
    public:
        explicit CountingQuicFactory(Prism::Contract::QuicRouteHints Hints) : Hints_(std::move(Hints)) {}

        auto Create(Prism::Contract::QuicAcceptRequest)
            -> std::expected<Prism::Contract::QuicConnectionLease, Prism::Contract::ProviderFailure> override
        {
            ++CreateCalls;
            return std::unexpected(
                Prism::Contract::ProviderFailure{Prism::Contract::ProviderError::InvalidConfiguration, {}, "ok"});
        }

        [[nodiscard]] auto RouteHints() const
            -> Prism::Contract::QuicRouteHints override
        {
            return Hints_;
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return true;
        }

        std::size_t CreateCalls{0U};

    private:
        Prism::Contract::QuicRouteHints Hints_;
    };

    TEST(AuditProtoPropertyTest, VmessChunkEncryptorAndDecryptorFailClosedAtNonceExhaustion)
    {
        std::array<std::uint8_t, 16> Key{};
        std::array<std::uint8_t, 16> Nonce{};
        for (std::size_t Index = 0U; Index < 16U; ++Index)
        {
            Key[Index] = static_cast<std::uint8_t>(0x30U + Index);
            Nonce[Index] = static_cast<std::uint8_t>(0x70U + Index);
        }
        const auto Options = static_cast<std::uint8_t>(Prism::Vmess::Option::ChunkStream);
        Prism::Vmess::ChunkEncryptor Encryptor(Key, Nonce, Options);
        Prism::Vmess::ChunkDecryptor Decryptor(Key, Nonce, Options);

        std::array<std::uint8_t, 1> Plain{0x5AU};
        std::array<std::uint8_t, 64> Wire{};
        std::array<std::uint8_t, 16> Out{};
        for (std::uint32_t Chunk = 0U; Chunk <= 0xFFFFU; ++Chunk)
        {
            Plain[0] = static_cast<std::uint8_t>(Chunk & 0xFFU);
            const auto Written = Encryptor.Seal(Plain, Wire);
            ASSERT_EQ(Written, 2U + 1U + 16U) << Chunk;
            const auto Length = Decryptor.OpenLen(std::span<const std::uint8_t>(Wire.data(), 2U));
            ASSERT_TRUE(Length.has_value()) << Chunk;
            ASSERT_EQ(*Length, 17U) << Chunk;
            ASSERT_EQ(Decryptor.OpenPayload(std::span<const std::uint8_t>(Wire.data() + 2U, 17U), Out),
                Prism::Error::None)
                << Chunk;
            ASSERT_EQ(Out[0], Plain[0]) << Chunk;
        }
        // 第 65,536 块（0x10000）必须 fail-closed，绝不发生 16 位 nonce 回绕。
        EXPECT_EQ(Encryptor.Seal(Plain, Wire), 0U);
        const auto Exhausted = Decryptor.OpenLen(std::span<const std::uint8_t>(Wire.data(), 2U));
        ASSERT_FALSE(Exhausted.has_value());
        EXPECT_EQ(Exhausted.error(), Prism::Error::ProtocolError);
    }

    TEST(AuditProtoPropertyTest, ReplayFilterFailClosedAtCapacityPreservesPreviousGeneration)
    {
        Prism::Crypto::ReplayFilter Filter(4U);
        std::array<std::uint8_t, 16> TargetKey{};
        TargetKey[0] = 0xAAU;
        TargetKey[15] = 0x55U;

        ASSERT_TRUE(Filter.CheckAndInsert(TargetKey, 100, 30));
        EXPECT_FALSE(Filter.CheckAndInsert(TargetKey, 101, 30));

        // 推进 35 秒使 TargetKey 轮转进入 Previous 代次，随后对所有 64 分片注入洪泛键。
        std::size_t RejectedNew = 0U;
        for (std::uint32_t Index = 0U; Index < 2048U; ++Index)
        {
            std::array<std::uint8_t, 16> FloodKey{};
            FloodKey[0] = static_cast<std::uint8_t>(Index & 0xFFU);
            FloodKey[1] = static_cast<std::uint8_t>((Index >> 8U) & 0xFFU);
            FloodKey[2] = 0xCCU;
            if (!Filter.CheckAndInsert(FloodKey, 135, 30))
            {
                ++RejectedNew;
            }
        }
        EXPECT_GT(RejectedNew, 1000U);
        // 洪泛满容后 Previous 中的 TargetKey 绝不能被清空，重放仍须被拒。
        EXPECT_FALSE(Filter.CheckAndInsert(TargetKey, 135, 30));
    }

    TEST(AuditProtoPropertyTest, HttpV1RejectsControlCharsAndWhitespaceInTarget)
    {
        const std::array<std::string_view, 4> BadRequests = {
            "GET /a\x01" "b HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET /a\x7f" "b HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET /a\tb HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET /a\rb HTTP/1.1\r\nHost: example.com\r\n\r\n",
        };
        for (const auto Raw : BadRequests)
        {
            EXPECT_FALSE(Prism::Http11::IsRequestHead(Raw));
            Prism::Http11::HttpRequest Parsed;
            EXPECT_EQ(Prism::Http11::ParseRequest(Raw, Parsed), Prism::Fault::Code::ParseError);
        }
        const std::string_view Valid = "GET /ok?k=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        EXPECT_TRUE(Prism::Http11::IsRequestHead(Valid));
        Prism::Http11::HttpRequest Parsed;
        EXPECT_EQ(Prism::Http11::ParseRequest(Valid, Parsed), Prism::Fault::Code::Success);
    }

    TEST(AuditProtoPropertyTest, HttpV2CapsSettingsEntriesConcurrentStreamsAndRapidReset)
    {
        using namespace Prism::Http2::Detail;
        Net::io_context Io;

        // 1. 超过 64 项 SETTINGS 必须按 BadLength 拒绝。
        {
            Prism::Http2::Session Server(Io.get_executor(), true);
            std::vector<Prism::Http2::SettingsEntry> TooMany(65U, {Prism::Http2::SettingsEnablePush, 0U});
            auto Wire = Http2ClientPreface();
            const auto Payload = EncodeSettings(TooMany);
            ASSERT_TRUE(AppendFrame(Wire, {FrameType::Settings, FlagNone, ConnectionStreamId, Payload}));
            std::error_code Error;
            EXPECT_FALSE(Server.Feed(Wire, Error));
            EXPECT_EQ(Error, make_error_code(Prism::Error::BadLength));
        }

        // 2. 并发活动流超出本地上限（Advertised=2 + Headroom=64 => 66）必须拒绝。
        {
            Prism::Http2::Session Server(Io.get_executor(), true);
            const std::array<Prism::Http2::SettingsEntry, 1> Settings{
                {{Prism::Http2::SettingsMaxConcurrentStreams, 2U}}};
            Server.SendSettings(Settings);
            auto Wire = Http2ClientPreface();
            std::error_code Error;
            ASSERT_TRUE(Server.Feed(Wire, Error));

            CodecState Encoder;
            const Prism::Http2::HeaderList Headers{{":method", "GET"}, {":path", "/"}, {":scheme", "https"}};
            const auto HeaderBlock = Encoder.EncodeHeaders(Headers);
            ASSERT_FALSE(HeaderBlock.empty());

            for (std::uint32_t Index = 0U; Index < 66U; ++Index)
            {
                std::vector<std::byte> Frame;
                ASSERT_TRUE(AppendFrame(Frame,
                    {FrameType::Headers, FlagEndHeaders, 1U + Index * 2U, HeaderBlock}));
                ASSERT_TRUE(Server.Feed(Frame, Error)) << Index;
            }
            std::vector<std::byte> Overflow;
            ASSERT_TRUE(AppendFrame(Overflow, {FrameType::Headers, FlagEndHeaders, 1U + 66U * 2U, HeaderBlock}));
            EXPECT_FALSE(Server.Feed(Overflow, Error));
            EXPECT_EQ(Error, make_error_code(Prism::Error::ProtocolError));
        }

        // 3. 单秒内超过 1000 次对端 RST_STREAM（Rapid Reset）必须断开。
        {
            Prism::Http2::Session Server(Io.get_executor(), true);
            auto Wire = Http2ClientPreface();
            std::error_code Error;
            ASSERT_TRUE(Server.Feed(Wire, Error));

            CodecState Encoder;
            const Prism::Http2::HeaderList Headers{{":method", "GET"}, {":path", "/"}, {":scheme", "https"}};
            const auto HeaderBlock = Encoder.EncodeHeaders(Headers);
            ASSERT_FALSE(HeaderBlock.empty());
            const auto ResetPayload = EncodeRstStream(Prism::Http2::ErrorCancel);

            bool Tripped = false;
            for (std::uint32_t Index = 0U; Index < 1005U; ++Index)
            {
                const auto StreamId = 1U + Index * 2U;
                std::vector<std::byte> Pair;
                ASSERT_TRUE(AppendFrame(Pair, {FrameType::Headers, FlagEndHeaders, StreamId, HeaderBlock}));
                ASSERT_TRUE(AppendFrame(Pair, {FrameType::RstStream, FlagNone, StreamId, ResetPayload}));
                if (!Server.Feed(Pair, Error))
                {
                    Tripped = true;
                    EXPECT_EQ(Error, make_error_code(Prism::Error::ProtocolError));
                    EXPECT_GE(Index, 1000U);
                    break;
                }
            }
            EXPECT_TRUE(Tripped);
        }
    }

    /** @brief 在前一次写入完成回调内同步触发下一次 SplitIo 写入，验证不会死锁。 */
    struct SplitWriteChain final
    {
        std::shared_ptr<Prism::Xhttp::Detail::SplitIo> Split;
        std::span<const std::byte> Payload;
        std::atomic<std::size_t>* Completed{nullptr};

        auto Kick(const std::size_t Remaining)
            -> void
        {
            if (Remaining == 0U)
            {
                return;
            }
            Split->StartWrite(Payload,
                [this, Remaining](const Prism::IoResult Result)
                {
                    EXPECT_FALSE(Result.Failure.Failed());
                    EXPECT_EQ(Result.Bytes, Payload.size());
                    Completed->fetch_add(1U, std::memory_order_relaxed);
                    Kick(Remaining - 1U);
                });
        }
    };

    TEST(AuditProtoPropertyTest, XhttpSplitIoSequentialWritesNoDeadlockAndDrainsWriter)
    {
        Net::io_context Io;
        std::size_t DeliveredCount = 0U;
        std::size_t DeliveredBytes = 0U;
        auto Split = std::make_shared<Prism::Xhttp::Detail::SplitIo>(
            Io.get_executor(),
            [&Io, &DeliveredCount, &DeliveredBytes](const std::span<const std::byte> Chunk)
                -> Net::awaitable<Prism::Xhttp::Detail::SplitIo::WriteResult>
            {
                co_await Net::post(Io.get_executor(), Net::use_awaitable);
                ++DeliveredCount;
                DeliveredBytes += Chunk.size();
                co_return Prism::Xhttp::Detail::SplitIo::WriteResult{};
            },
            []() -> Prism::Fault::Failure { return {}; });

        constexpr std::size_t TotalWrites = 64U;
        const std::array<std::byte, 4> Payload{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        std::atomic<std::size_t> Completed{0U};

        SplitWriteChain Chain{Split, Payload, &Completed};
        Chain.Kick(TotalWrites);

        Io.run();
        EXPECT_EQ(Completed.load(), TotalWrites);
        EXPECT_EQ(DeliveredCount, TotalWrites);
        EXPECT_EQ(DeliveredBytes, TotalWrites * 4U);

        EXPECT_TRUE(Split->OnClose().has_value());
        const auto Drained = RunCoro(Io, Split->DrainWriter());
        EXPECT_TRUE(Drained.has_value());
        EXPECT_TRUE(Split->WriterIsRetired());
    }

    /** @brief 按小分片向内存流写入 40 次数据，驱动内层探测多次读循环。 */
    [[nodiscard]] auto FeedShortChunks(std::shared_ptr<Prism::MemStream> Writer, Net::io_context& Io)
        -> Net::awaitable<void>
    {
        const std::array<std::byte, 2> Chunk{std::byte{0x41}, std::byte{0x42}};
        for (std::size_t Index = 0U; Index < 40U; ++Index)
        {
            const auto Written = co_await Writer->WriteSome(Chunk);
            if (Written.Failure.Failed() || Written.Bytes == 0U)
            {
                break;
            }
            co_await Net::post(Io.get_executor(), Net::use_awaitable);
        }
        (void)Writer->Close();
    }

    TEST(AuditProtoPropertyTest, InnerRouteEnforcesRejectionCacheAndTrialBudget)
    {
        Net::io_context Io;
        auto Pair = Prism::MakeMemoryPair(Io.get_executor());
        auto Client = std::make_shared<Prism::MemStream>(std::move(Pair.first));
        auto Server = std::make_shared<Prism::MemStream>(std::move(Pair.second));

        std::atomic<std::size_t> RejectedInspects{0U};
        std::atomic<std::size_t> PrepareCalls{0U};

        auto Rejecting = std::make_shared<Prism::Recognition::InnerProtocolBinding>();
        Rejecting->Spec.Id = 1U;
        Rejecting->Spec.Name = "reject-once";
        Rejecting->Spec.Inspect = [&RejectedInspects](const Prism::Recognition::ProbeSnapshot&)
        {
            RejectedInspects.fetch_add(1U, std::memory_order_relaxed);
            return Prism::Recognition::MatchState::Rejected;
        };

        auto Greedy = std::make_shared<Prism::Recognition::InnerProtocolBinding>();
        Greedy->Spec.Id = 2U;
        Greedy->Spec.Name = "need-more-prepare";
        Greedy->Spec.Inspect = [](const Prism::Recognition::ProbeSnapshot&)
        { return Prism::Recognition::MatchState::Structural; };
        Greedy->Spec.Prepare = [](const Prism::Recognition::PrepareContext&)
            -> Net::awaitable<Prism::Recognition::PrepareResult>
        {
            Prism::Recognition::PrepareResult Result;
            Result.Status = Prism::Recognition::RecognitionStatus::NoMatch;
            Result.NeedMore = true;
            co_return Result;
        };
        Greedy->Spec.SyncPrepare = [&PrepareCalls](const Prism::Recognition::PrepareContext&)
        {
            PrepareCalls.fetch_add(1U, std::memory_order_relaxed);
            Prism::Recognition::PrepareResult Result;
            Result.Status = Prism::Recognition::RecognitionStatus::NoMatch;
            Result.NeedMore = true;
            return Result;
        };

        auto Dispatch = Prism::Recognition::MakeInnerProtocolDispatch({Rejecting, Greedy});
        auto Pool = std::make_shared<Prism::Memory::BytePool>();
        Prism::Contract::StreamAcceptInput AcceptInput;
        AcceptInput.Inbound = Server;
        AcceptInput.Bytes = Pool;

        auto FeederFuture = Net::co_spawn(Io, FeedShortChunks(Client, Io), Net::use_future);
        auto AcceptFuture = Net::co_spawn(Io, Dispatch->Accept(std::move(AcceptInput)), Net::use_future);
        Io.run();
        FeederFuture.get();
        const auto Outcome = AcceptFuture.get();
        ASSERT_FALSE(Outcome.has_value());
        EXPECT_EQ(Outcome.error().Code, Prism::Fault::Code::ProtocolError);
        EXPECT_EQ(RejectedInspects.load(), 1U);
        EXPECT_EQ(PrepareCalls.load(), 32U);
    }

    TEST(AuditProtoPropertyTest, DnsCacheClampsExtremeTtlWithoutOverflow)
    {
        Prism::Network::Dns::CacheOptions Options;
        Options.TtlMax = std::chrono::seconds{0};
        Prism::Network::Dns::Cache Cache(Options);

        Prism::Network::Dns::PutInput Input;
        Input.Domain = "ttl-overflow.example";
        Input.QType = 1U;
        Input.Ips.push_back(Net::ip::make_address("1.1.1.1"));
        Input.Ttl = std::chrono::seconds{(std::numeric_limits<std::uint32_t>::max)()};
        Cache.Put(Input);

        const auto Hit = Cache.Get("ttl-overflow.example", 1U);
        ASSERT_TRUE(Hit.has_value());
        ASSERT_EQ(Hit->size(), 1U);
        EXPECT_EQ((*Hit)[0], Net::ip::make_address("1.1.1.1"));
    }

    TEST(AuditProtoPropertyTest, QuicRegistryCapsPerIpPendingAndPreservesSplitAlpn)
    {
        namespace Boundary = Prism::Boundary;
        namespace Contract = Prism::Contract;

        const auto Gen = std::make_shared<ProtoStubGeneration>(1U);
        const auto Use = std::make_shared<Prism::Foundation::GenerationUseState>();
        Contract::RequestMetadata Meta;
        Meta.TaskIdentity.Generation = Gen->Id();
        auto Hy2 = std::make_shared<CountingQuicFactory>(
            Contract::QuicRouteHints{"h3", "shared.example.com", false});
        auto Tuic = std::make_shared<CountingQuicFactory>(
            Contract::QuicRouteHints{"tuic", "shared.example.com", false});
        const auto Snapshot = std::make_shared<const Contract::QuicIngressBindingSnapshot>(
            Contract::QuicIngressBindingSnapshot::Options{
                Gen, Use, Meta,
                {
                    {"hysteria2", Hy2, Hy2->RouteHints()},
                    {"tuic", Tuic, Tuic->RouteHints()},
                }});
        ASSERT_TRUE(Snapshot->IsValid());

        Boundary::QuicRegistry Registry({.AdmissionBudget = std::make_shared<Boundary::QuicBudget>()});
        const Boundary::DatagramClassifier Classifier;
        const Net::ip::udp::endpoint SamePeer(Net::ip::make_address("192.0.2.50"), 41000);

        // 1. 单源 IP 最多暂存 8 个未完整 Initial，第 9 个返回 CapacityExceeded。
        const auto FullHy2 = BuildOrderedClientHello("shared.example.com", "h3");
        const auto ShortPrefix = std::span<const std::uint8_t>(FullHy2).first(40U);
        for (std::uint8_t Index = 0U; Index < 9U; ++Index)
        {
            const std::array<std::uint8_t, 8> Dcid = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, Index};
            const auto Packet = SealQuicV1Initial({Dcid, 0U, ShortPrefix, 1U});
            const auto Class = Classifier.Classify(Packet);
            auto Expected = Boundary::QuicAdmissionDisposition::CapacityExceeded;
            if (Index < 8U)
            {
                Expected = Boundary::QuicAdmissionDisposition::Accepted;
            }
            EXPECT_EQ(Registry.Handle({Packet, SamePeer, Class}, Snapshot), Expected) << static_cast<int>(Index);
        }

        // 2. 完整但未命中任何 ALPN 的 ClientHello 必须立即拒绝，不得占用 PendingInitials 槽位。
        const auto UnmatchedFull = BuildOrderedClientHello("shared.example.com", "unknown-alpn");
        const std::array<std::uint8_t, 8> UnmatchedDcid = {0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58};
        const auto UnmatchedPacket = SealQuicV1Initial({UnmatchedDcid, 0U, UnmatchedFull, 1U});
        EXPECT_EQ(Registry.Handle({UnmatchedPacket, SamePeer, Classifier.Classify(UnmatchedPacket)}, Snapshot),
            Boundary::QuicAdmissionDisposition::Rejected);

        // 3. 分片 1 已含完整共享 SNI 但截断于 ALPN 之前：不得早退拒绝，分片 2 补齐 h3 后须命中 hy2。
        const std::array<std::uint8_t, 8> SplitDcid = {0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98};
        const Net::ip::udp::endpoint SplitPeer(Net::ip::make_address("192.0.2.51"), 42000);
        const auto SplitAt = FullHy2.size() - 6U;
        const auto FirstPart = SealQuicV1Initial(
            {SplitDcid, 0U, std::span<const std::uint8_t>(FullHy2).first(SplitAt), 1U});
        const auto SecondPart = SealQuicV1Initial(
            {SplitDcid, SplitAt, std::span<const std::uint8_t>(FullHy2).subspan(SplitAt), 2U});
        EXPECT_EQ(Registry.Handle({FirstPart, SplitPeer, Classifier.Classify(FirstPart)}, Snapshot),
            Boundary::QuicAdmissionDisposition::Accepted);
        EXPECT_EQ(Hy2->CreateCalls, 0U);
        (void)Registry.Handle({SecondPart, SplitPeer, Classifier.Classify(SecondPart)}, Snapshot);
        EXPECT_EQ(Hy2->CreateCalls, 1U);
        EXPECT_EQ(Tuic->CreateCalls, 0U);
    }

} // namespace
