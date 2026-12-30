/**
 * @file QuicNetProp.cpp
 * @brief QUIC 后量子分片/v1+v2/ACK 分流、分协议活跃计数与弱网高丢包恢复属性测试。
 */

#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Infra/Support/IngressGuard.hpp>
#include <Prism/Network/Boundary/QuicInitial.hpp>
#include <Prism/Network/Boundary/QuicRegistry.hpp>
#include <Prism/Network/Packet/Classifier.hpp>
#include <Prism/Protocols/Quic/Quic.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>
#include <openssl/aead.h>
#include <openssl/aes.h>
#include <openssl/digest.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Ssl = Net::ssl;
    namespace Boundary = Prism::Boundary;
    namespace Contract = Prism::Contract;
    namespace Foundation = Prism::Foundation;
    namespace Quic = Prism::Quic;
    using boost::asio::experimental::awaitable_operators::operator&&;

    auto AppendU16Be(std::vector<std::uint8_t>& Out, const std::uint16_t Value)
        -> void
    {
        Out.push_back(static_cast<std::uint8_t>((Value >> 8U) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>(Value & 0xFFU));
    }

    auto AppendU24Be(std::vector<std::uint8_t>& Out, const std::size_t Value)
        -> void
    {
        Out.push_back(static_cast<std::uint8_t>((Value >> 16U) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>((Value >> 8U) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>(Value & 0xFFU));
    }

    auto AppendU32Be(std::vector<std::uint8_t>& Out, const std::uint32_t Value)
        -> void
    {
        Out.push_back(static_cast<std::uint8_t>((Value >> 24U) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>((Value >> 16U) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>((Value >> 8U) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>(Value & 0xFFU));
    }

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

    [[nodiscard]] auto ExpandHkdfLabel(const std::span<const std::uint8_t> Secret, const std::string_view Label,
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

    /** @brief 构造后量子大 KeyShare 在前、SNI 与 ALPN 在后的 ClientHello 握手消息。 */
    [[nodiscard]] auto BuildPostQuantumHello(const std::string_view Sni, const std::string_view Alpn)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Body;
        AppendU16Be(Body, 0x0303U);
        Body.insert(Body.end(), 32U, 0x11U);
        Body.push_back(32U);
        Body.insert(Body.end(), 32U, 0x22U);
        AppendU16Be(Body, 4U);
        AppendU16Be(Body, 0x1301U);
        AppendU16Be(Body, 0x1302U);
        Body.push_back(1U);
        Body.push_back(0U);

        std::vector<std::uint8_t> Ext;
        std::vector<std::uint8_t> KeyShareList;
        AppendU16Be(KeyShareList, 0x11ECU);
        AppendU16Be(KeyShareList, 1216U);
        KeyShareList.insert(KeyShareList.end(), 1216U, 0x5AU);
        AppendU16Be(Ext, 0x0033U);
        AppendU16Be(Ext, static_cast<std::uint16_t>(2U + KeyShareList.size()));
        AppendU16Be(Ext, static_cast<std::uint16_t>(KeyShareList.size()));
        Ext.insert(Ext.end(), KeyShareList.begin(), KeyShareList.end());

        std::vector<std::uint8_t> SniPayload;
        AppendU16Be(SniPayload, static_cast<std::uint16_t>(3U + Sni.size()));
        SniPayload.push_back(0U);
        AppendU16Be(SniPayload, static_cast<std::uint16_t>(Sni.size()));
        SniPayload.insert(SniPayload.end(), Sni.begin(), Sni.end());
        AppendU16Be(Ext, 0x0000U);
        AppendU16Be(Ext, static_cast<std::uint16_t>(SniPayload.size()));
        Ext.insert(Ext.end(), SniPayload.begin(), SniPayload.end());

        std::vector<std::uint8_t> AlpnPayload;
        AppendU16Be(AlpnPayload, static_cast<std::uint16_t>(1U + Alpn.size()));
        AlpnPayload.push_back(static_cast<std::uint8_t>(Alpn.size()));
        AlpnPayload.insert(AlpnPayload.end(), Alpn.begin(), Alpn.end());
        AppendU16Be(Ext, 0x0010U);
        AppendU16Be(Ext, static_cast<std::uint16_t>(AlpnPayload.size()));
        Ext.insert(Ext.end(), AlpnPayload.begin(), AlpnPayload.end());

        AppendU16Be(Body, static_cast<std::uint16_t>(Ext.size()));
        Body.insert(Body.end(), Ext.begin(), Ext.end());
        std::vector<std::uint8_t> Message;
        Message.push_back(0x01U);
        AppendU24Be(Message, Body.size());
        Message.insert(Message.end(), Body.begin(), Body.end());
        return Message;
    }

    /** @brief 构造任意明文帧载荷的加密 QUIC v1/v2 Initial 数据报。 */
    [[nodiscard]] auto SealQuicInitial(const std::uint32_t Version, const std::span<const std::uint8_t> Dcid,
        const std::uint16_t PacketNumber, std::vector<std::uint8_t> Plaintext)
        -> std::vector<std::byte>
    {
        const bool IsV2 = Version == 0x6B3343CFU;
        const std::array<std::uint8_t, 20> SaltV1 = {
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
            0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        };
        const std::array<std::uint8_t, 20> SaltV2 = {
            0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
            0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
        };
        std::span<const std::uint8_t> Salt = SaltV1;
        std::string_view KeyLabel = "quic key";
        std::string_view IvLabel = "quic iv";
        std::string_view HpLabel = "quic hp";
        std::uint8_t FirstByte = 0xC1U;
        if (IsV2)
        {
            Salt = SaltV2;
            KeyLabel = "quicv2 key";
            IvLabel = "quicv2 iv";
            HpLabel = "quicv2 hp";
            FirstByte = 0xD1U;
        }
        std::array<std::uint8_t, 32> InitialSecret{};
        std::size_t SecretLen = 0;
        EXPECT_EQ(HKDF_extract(InitialSecret.data(), &SecretLen, EVP_sha256(), Dcid.data(), Dcid.size(),
                      Salt.data(), Salt.size()),
            1);
        std::array<std::uint8_t, 32> ClientSecret{};
        std::array<std::uint8_t, 16> Key{};
        std::array<std::uint8_t, 12> Iv{};
        std::array<std::uint8_t, 16> HpKey{};
        EXPECT_TRUE(ExpandHkdfLabel(InitialSecret, "client in", ClientSecret));
        EXPECT_TRUE(ExpandHkdfLabel(ClientSecret, KeyLabel, Key));
        EXPECT_TRUE(ExpandHkdfLabel(ClientSecret, IvLabel, Iv));
        EXPECT_TRUE(ExpandHkdfLabel(ClientSecret, HpLabel, HpKey));

        std::vector<std::uint8_t> Header;
        Header.push_back(FirstByte);
        AppendU32Be(Header, Version);
        Header.push_back(static_cast<std::uint8_t>(Dcid.size()));
        Header.insert(Header.end(), Dcid.begin(), Dcid.end());
        Header.push_back(0U);
        AppendVarInt(Header, 0U);
        constexpr std::size_t PnLen = 2U;
        constexpr std::size_t LengthField = 2U;
        constexpr std::size_t TagSize = 16U;
        const std::size_t MinPlaintext = 1200U - Header.size() - LengthField - PnLen - TagSize;
        Plaintext.resize((std::max)(Plaintext.size(), MinPlaintext), 0U);
        AppendVarInt(Header, PnLen + Plaintext.size() + TagSize);
        const std::size_t PnOffset = Header.size();
        Header.push_back(static_cast<std::uint8_t>((PacketNumber >> 8U) & 0xFFU));
        Header.push_back(static_cast<std::uint8_t>(PacketNumber & 0xFFU));

        std::array<std::uint8_t, 12> Nonce = Iv;
        Nonce[10] ^= static_cast<std::uint8_t>((PacketNumber >> 8U) & 0xFFU);
        Nonce[11] ^= static_cast<std::uint8_t>(PacketNumber & 0xFFU);

        EVP_AEAD_CTX Ctx{};
        EXPECT_EQ(EVP_AEAD_CTX_init(&Ctx, EVP_aead_aes_128_gcm(), Key.data(), Key.size(), TagSize, nullptr), 1);
        std::vector<std::uint8_t> Ciphertext(Plaintext.size() + TagSize);
        std::size_t OutLen = 0;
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

        std::vector<std::byte> Result(Packet.size());
        std::memcpy(Result.data(), Packet.data(), Packet.size());
        return Result;
    }

    /** @brief 用于验证分协议活跃连接计数的轻量 QUIC 连接 owner。 */
    class StubQuicOwner final : public Contract::QuicConnectionOwner
    {
    public:
        auto Start()
            -> void override
        {
        }

        [[nodiscard]] auto ReceivePacket(std::span<const std::byte>, const Net::ip::udp::endpoint&)
            -> bool override
        {
            return !Closed.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto State() const noexcept
            -> Contract::QuicConnectionState override
        {
            return {true, Closed.load(std::memory_order_acquire)};
        }

        [[nodiscard]] auto RequestClose() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            Closed.store(true, std::memory_order_release);
            return {};
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            Closed.store(true, std::memory_order_release);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        std::atomic<bool> Closed{false};
    };

    /** @brief 返回 StubQuicOwner 并记录命中的 QUIC 路由工厂。 */
    class RecordingQuicFactory final : public Contract::QuicConnectionFactory
    {
    public:
        explicit RecordingQuicFactory(Contract::QuicRouteHints Hints) : Hints_(std::move(Hints))
        {
        }

        [[nodiscard]] auto Create(Contract::QuicAcceptRequest)
            -> std::expected<Contract::QuicConnectionLease, Contract::ProviderFailure> override
        {
            auto Owner = std::make_shared<StubQuicOwner>();
            Owners.push_back(Owner);
            return Contract::QuicConnectionLease(std::move(Owner));
        }

        [[nodiscard]] auto RouteHints() const
            -> Contract::QuicRouteHints override
        {
            return Hints_;
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return false;
        }

        std::vector<std::shared_ptr<StubQuicOwner>> Owners;

    private:
        Contract::QuicRouteHints Hints_;
    };

    /** @brief 用于绑定快照的测试代次桩。 */
    class StubGeneration final : public Foundation::GenerationLifetime
    {
    public:
        explicit StubGeneration(const Prism::GenerationId Id) : Id_(Id)
        {
        }

        [[nodiscard]] auto Id() const noexcept
            -> Prism::GenerationId override
        {
            return Id_;
        }

    private:
        Prism::GenerationId Id_;
    };

    /** @brief 通过原生 UDP socket 异步批量回包的 QUIC sender。 */
    class DirectUdpQuicSender final : public Contract::QuicDatagramSender
    {
    public:
        explicit DirectUdpQuicSender(std::shared_ptr<Net::ip::udp::socket> Socket)
            : Socket_(std::move(Socket))
        {
        }

        [[nodiscard]] auto SendTo(const std::span<const std::byte> Payload,
            const Net::ip::udp::endpoint& Peer)
            -> Net::awaitable<boost::system::error_code> override
        {
            boost::system::error_code Error;
            (void)co_await Socket_->async_send_to(Net::buffer(Payload.data(), Payload.size()), Peer,
                Net::redirect_error(Net::use_awaitable, Error));
            co_return Error;
        }

        [[nodiscard]] auto SendBatch(std::span<const std::span<const std::byte>> Packets,
            const Net::ip::udp::endpoint& Peer)
            -> Net::awaitable<std::vector<boost::system::error_code>> override
        {
            std::vector<boost::system::error_code> Results(Packets.size());
            for (std::size_t Index = 0U; Index < Packets.size(); ++Index)
            {
                boost::system::error_code Error;
                (void)co_await Socket_->async_send_to(Net::buffer(Packets[Index].data(), Packets[Index].size()),
                    Peer, Net::redirect_error(Net::use_awaitable, Error));
                Results[Index] = Error;
            }
            co_return Results;
        }

    private:
        std::shared_ptr<Net::ip::udp::socket> Socket_;
    };

    auto SelectTestAlpn(SSL*, const unsigned char** Out, unsigned char* OutLen, const unsigned char* In,
        const unsigned int InLen, void*)
        -> int
    {
        static constexpr unsigned char Alpn[] = {0x02, 'h', '3'};
        if (SSL_select_next_proto(const_cast<unsigned char**>(Out), OutLen, Alpn, sizeof(Alpn), In, InLen) ==
            OPENSSL_NPN_NEGOTIATED)
        {
            return SSL_TLSEXT_ERR_OK;
        }
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }

    /** @brief 为 QUIC 测试上下文安装内存自签名证书。 */
    auto InstallSelfSignedTls(Ssl::context& ServerTls, Ssl::context& ClientTls)
        -> void
    {
        auto* KeyContext = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
        EVP_PKEY* Key = nullptr;
        ASSERT_NE(KeyContext, nullptr);
        ASSERT_GT(EVP_PKEY_keygen_init(KeyContext), 0);
        ASSERT_GT(EVP_PKEY_CTX_set_rsa_keygen_bits(KeyContext, 2048), 0);
        ASSERT_GT(EVP_PKEY_keygen(KeyContext, &Key), 0);
        EVP_PKEY_CTX_free(KeyContext);

        auto* Cert = X509_new();
        ASSERT_NE(Cert, nullptr);
        ASSERT_GT(X509_set_version(Cert, 2), 0);
        ASSERT_GT(ASN1_INTEGER_set(X509_get_serialNumber(Cert), 1), 0);
        ASSERT_NE(X509_gmtime_adj(X509_get_notBefore(Cert), 0), nullptr);
        ASSERT_NE(X509_gmtime_adj(X509_get_notAfter(Cert), 3600), nullptr);
        auto* Name = X509_NAME_new();
        ASSERT_GT(X509_NAME_add_entry_by_txt(Name, "CN", MBSTRING_ASC,
                      reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0),
            0);
        ASSERT_GT(X509_set_subject_name(Cert, Name), 0);
        ASSERT_GT(X509_set_issuer_name(Cert, Name), 0);
        X509_NAME_free(Name);
        ASSERT_GT(X509_set_pubkey(Cert, Key), 0);
        ASSERT_GT(X509_sign(Cert, Key, EVP_sha256()), 0);
        ASSERT_EQ(SSL_CTX_use_certificate(ServerTls.native_handle(), Cert), 1);
        ASSERT_EQ(SSL_CTX_use_PrivateKey(ServerTls.native_handle(), Key), 1);
        X509_free(Cert);
        EVP_PKEY_free(Key);

        SSL_CTX_set_alpn_select_cb(ServerTls.native_handle(), &SelectTestAlpn, nullptr);
        static constexpr unsigned char ClientAlpn[] = {0x02, 'h', '3'};
        ClientTls.set_verify_mode(Ssl::verify_none);
        ASSERT_EQ(SSL_CTX_set_alpn_protos(ClientTls.native_handle(), ClientAlpn, sizeof(ClientAlpn)), 0);
    }

    /** @brief 弱网 UDP 中继节点：注入单向延迟、抖动和确定性丢包以测试真实 QUIC 恢复。 */
    struct WeakNetworkRelay final
    {
        Net::ip::udp::socket ProxySocket;
        Net::ip::udp::endpoint ServerEndpoint;
        Net::ip::udp::endpoint ClientEndpoint;
        bool HasClient{false};
        std::atomic<bool> Stop{false};
        std::atomic<std::uint64_t> Forwarded{0U};
        std::atomic<std::uint64_t> Dropped{0U};

        WeakNetworkRelay(const Net::any_io_executor Executor, Net::ip::udp::endpoint Server)
            : ProxySocket(Executor, Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0)),
              ServerEndpoint(Server)
        {
            boost::system::error_code OptionError;
            ProxySocket.set_option(Net::socket_base::receive_buffer_size(1024 * 1024), OptionError);
            ProxySocket.set_option(Net::socket_base::send_buffer_size(1024 * 1024), OptionError);
        }

        auto ForwardAfterDelay(std::vector<std::byte> Data, const Net::ip::udp::endpoint Destination,
            const unsigned DelayMs)
            -> Net::awaitable<void>
        {
            Net::steady_timer Timer(ProxySocket.get_executor(), std::chrono::milliseconds(DelayMs));
            boost::system::error_code Error;
            co_await Timer.async_wait(Net::redirect_error(Net::use_awaitable, Error));
            if (Stop.load(std::memory_order_acquire) || Error)
            {
                co_return;
            }
            co_await ProxySocket.async_send_to(Net::buffer(Data), Destination,
                Net::redirect_error(Net::use_awaitable, Error));
            if (!Error)
            {
                Forwarded.fetch_add(1U, std::memory_order_relaxed);
            }
        }

        auto ScheduleForward(std::vector<std::byte> Packet, const Net::ip::udp::endpoint Destination,
            const std::uint64_t Sequence)
            -> void
        {
            if (Sequence > 12U && (Sequence % 33U) == 0U)
            {
                Dropped.fetch_add(1U, std::memory_order_relaxed);
                return;
            }
            const auto DelayMs = 12U + static_cast<unsigned>(Sequence % 9U);
            Net::co_spawn(ProxySocket.get_executor(),
                ForwardAfterDelay(std::move(Packet), Destination, DelayMs), Net::detached);
        }

        auto Run()
            -> Net::awaitable<void>
        {
            std::array<std::byte, 65536> Buffer{};
            std::uint64_t Sequence = 0U;
            while (!Stop.load(std::memory_order_acquire))
            {
                Net::ip::udp::endpoint From;
                boost::system::error_code Error;
                const auto Bytes = co_await ProxySocket.async_receive_from(Net::buffer(Buffer), From,
                    Net::redirect_error(Net::use_awaitable, Error));
                if (Error || Stop.load(std::memory_order_acquire))
                {
                    co_return;
                }
                ++Sequence;
                std::vector<std::byte> Copy(Buffer.begin(), Buffer.begin() + static_cast<std::ptrdiff_t>(Bytes));
                if (From == ServerEndpoint)
                {
                    if (HasClient)
                    {
                        ScheduleForward(std::move(Copy), ClientEndpoint, Sequence);
                    }
                }
                else
                {
                    ClientEndpoint = From;
                    HasClient = true;
                    ScheduleForward(std::move(Copy), ServerEndpoint, Sequence);
                }
            }
        }
    };

    auto ReadQuicStreamPayload(Quic::SharedStreamProvider Stream, const std::vector<std::byte>& Expected,
        std::atomic<std::size_t>& Verified, std::atomic<std::size_t>& Remaining,
        Net::experimental::channel<void(boost::system::error_code)>& Done)
        -> Net::awaitable<void>
    {
        std::vector<std::byte> Buffer(16U * 1024U);
        std::vector<std::byte> Collected;
        Collected.reserve(Expected.size());
        while (Collected.size() < Expected.size())
        {
            std::error_code ReadError;
            const auto Got = co_await Stream->Read(Buffer, ReadError);
            if (ReadError || Got == 0U)
            {
                break;
            }
            Collected.insert(Collected.end(), Buffer.begin(),
                Buffer.begin() + static_cast<std::ptrdiff_t>(Got));
        }
        if (Collected == Expected)
        {
            Verified.fetch_add(1U, std::memory_order_relaxed);
        }
        if (Remaining.fetch_sub(1U, std::memory_order_acq_rel) == 1U)
        {
            (void)Done.try_send(boost::system::error_code{});
        }
    }

    auto OpenAndWriteQuicStream(const std::shared_ptr<Quic::Client>& Client,
        const std::vector<std::byte>& Payload, std::atomic<std::size_t>& Remaining,
        Net::experimental::channel<void(boost::system::error_code)>& Done)
        -> Net::awaitable<void>
    {
        auto Stream = co_await Client->OpenBidirectionalStream();
        EXPECT_TRUE(Stream.has_value());
        if (Stream)
        {
            std::error_code WriteError;
            (void)co_await (*Stream)->Write(Payload, WriteError);
            EXPECT_FALSE(WriteError);
        }
        if (Remaining.fetch_sub(1U, std::memory_order_acq_rel) == 1U)
        {
            (void)Done.try_send(boost::system::error_code{});
        }
    }

    auto AcceptAndReadQuicStreams(Net::io_context& Io, const std::shared_ptr<Quic::Server>& Server,
        const std::size_t StreamCount, const std::vector<std::byte>& Expected,
        std::atomic<std::size_t>& Verified, std::atomic<std::size_t>& Remaining,
        Net::experimental::channel<void(boost::system::error_code)>& Done)
        -> Net::awaitable<void>
    {
        for (std::size_t Index = 0U; Index < StreamCount; ++Index)
        {
            auto Stream = co_await Server->AcceptBidirectionalStream();
            EXPECT_TRUE(Stream.has_value());
            if (!Stream)
            {
                const auto Skipped = StreamCount - Index;
                if (Remaining.fetch_sub(Skipped, std::memory_order_acq_rel) <= Skipped)
                {
                    (void)Done.try_send(boost::system::error_code{});
                }
                co_return;
            }
            Net::co_spawn(Io, ReadQuicStreamPayload(*Stream, Expected, Verified, Remaining, Done),
                Net::detached);
        }
    }

    auto RunWeakNetScenario(Net::io_context& Io, const std::shared_ptr<Quic::Client>& Client,
        const std::shared_ptr<Quic::Server>& Server, WeakNetworkRelay& Relay,
        Net::steady_timer& Watchdog, std::atomic<std::size_t>& VerifiedStreams, std::atomic<bool>& Completed)
        -> Net::awaitable<void>
    {
        constexpr std::size_t StreamCount = 4U;
        constexpr std::size_t BytesPerStream = 128U * 1024U;
        const auto Start = std::chrono::steady_clock::now();
        Server->Start();
        Client->Start();
        const auto [ClientOk, ServerOk] = co_await (Client->WaitHandshake() && Server->WaitHandshake());
        EXPECT_TRUE(ClientOk);
        EXPECT_TRUE(ServerOk);
        if (ClientOk && ServerOk)
        {
            std::vector<std::byte> Payload(BytesPerStream);
            for (std::size_t Index = 0U; Index < Payload.size(); ++Index)
            {
                Payload[Index] = static_cast<std::byte>((Index * 31U) & 0xFFU);
            }
            std::atomic<std::size_t> Remaining{StreamCount * 2U};
            Net::experimental::channel<void(boost::system::error_code)> Done(Io.get_executor(), 1U);
            Net::co_spawn(Io,
                AcceptAndReadQuicStreams(Io, Server, StreamCount, Payload, VerifiedStreams, Remaining, Done),
                Net::detached);
            for (std::size_t StreamIndex = 0U; StreamIndex < StreamCount; ++StreamIndex)
            {
                Net::co_spawn(Io, OpenAndWriteQuicStream(Client, Payload, Remaining, Done), Net::detached);
            }
            boost::system::error_code DoneError;
            co_await Done.async_receive(Net::redirect_error(Net::use_awaitable, DoneError));
            const auto WallSeconds =
                std::chrono::duration<double>(std::chrono::steady_clock::now() - Start).count();
            const double TotalKiB = static_cast<double>(StreamCount * BytesPerStream) / 1024.0;
            std::printf("[QuicNet WeakNetQuic] rtt=24-40ms loss~3%% streams=%zu kib=%.0f "
                        "wall=%.3fs goodput=%.1f KiB/s fwd=%llu drop=%llu\n",
                StreamCount, TotalKiB, WallSeconds, TotalKiB / (std::max)(WallSeconds, 1e-6),
                static_cast<unsigned long long>(Relay.Forwarded.load()),
                static_cast<unsigned long long>(Relay.Dropped.load()));
        }
        Relay.Stop.store(true, std::memory_order_release);
        boost::system::error_code CloseError;
        Relay.ProxySocket.close(CloseError);
        Client->Close();
        Server->Close();
        const auto [ClientDrain, ServerDrain] = co_await (Client->Drain() && Server->Drain());
        EXPECT_TRUE(ClientDrain.has_value());
        EXPECT_TRUE(ServerDrain.has_value());
        Completed.store(true, std::memory_order_release);
        Watchdog.cancel();
    }

    TEST(QuicNetPropertyTest, QuicPostQuantumFragmentedAndPerProtocolAccounting)
    {
        const std::array<std::uint8_t, 8> TuicDcid = {0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18};
        const std::array<std::uint8_t, 8> Hy2Dcid = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
        const auto TuicHello = BuildPostQuantumHello("tuic.example.com", "tuic");
        ASSERT_GT(TuicHello.size(), 1200U);

        constexpr std::size_t SplitOffset = 900U;
        std::vector<std::uint8_t> Plain1;
        Plain1.push_back(0x06U);
        AppendVarInt(Plain1, 0U);
        AppendVarInt(Plain1, SplitOffset);
        Plain1.insert(Plain1.end(), TuicHello.begin(), TuicHello.begin() + SplitOffset);
        const auto TuicPkt1 = SealQuicInitial(0x00000001U, TuicDcid, 1U, std::move(Plain1));

        std::vector<std::uint8_t> Plain2;
        Plain2.insert(Plain2.end(), {0x02U, 0x00U, 0x00U, 0x00U, 0x00U});
        Plain2.push_back(0x06U);
        AppendVarInt(Plain2, SplitOffset);
        AppendVarInt(Plain2, TuicHello.size() - SplitOffset);
        Plain2.insert(Plain2.end(), TuicHello.begin() + SplitOffset, TuicHello.end());
        const auto TuicPkt2 = SealQuicInitial(0x00000001U, TuicDcid, 2U, std::move(Plain2));

        Boundary::QuicInitialHello SingleHello;
        EXPECT_FALSE(Boundary::ExtractQuicInitialHello(TuicPkt1, SingleHello));

        Boundary::QuicInitialAssembler Assembler;
        ASSERT_TRUE(Assembler.Feed(TuicPkt1));
        EXPECT_FALSE(Assembler.TryParseHello(SingleHello));
        ASSERT_TRUE(Assembler.Feed(TuicPkt2));
        ASSERT_TRUE(Assembler.TryParseHello(SingleHello));
        EXPECT_EQ(SingleHello.ServerName(), "tuic.example.com");
        ASSERT_EQ(SingleHello.AlpnCount, 1U);
        EXPECT_EQ(SingleHello.AlpnAt(0), "tuic");

        const Boundary::DatagramClassifier Classifier;
        const auto Hy2HelloBytes = BuildPostQuantumHello("hy2.example.com", "h3");
        std::vector<std::uint8_t> Hy2Plain1;
        Hy2Plain1.push_back(0x06U);
        AppendVarInt(Hy2Plain1, 0U);
        AppendVarInt(Hy2Plain1, SplitOffset);
        Hy2Plain1.insert(Hy2Plain1.end(), Hy2HelloBytes.begin(), Hy2HelloBytes.begin() + SplitOffset);
        std::vector<std::uint8_t> Hy2Plain2;
        Hy2Plain2.push_back(0x06U);
        AppendVarInt(Hy2Plain2, SplitOffset);
        AppendVarInt(Hy2Plain2, Hy2HelloBytes.size() - SplitOffset);
        Hy2Plain2.insert(Hy2Plain2.end(), Hy2HelloBytes.begin() + SplitOffset, Hy2HelloBytes.end());
        const auto Hy2Pkt1 = SealQuicInitial(0x6B3343CFU, Hy2Dcid, 1U, std::move(Hy2Plain1));
        const auto Hy2Pkt2 = SealQuicInitial(0x6B3343CFU, Hy2Dcid, 2U, std::move(Hy2Plain2));
        const auto TuicClass1 = Classifier.Classify(TuicPkt1);
        const auto TuicClass2 = Classifier.Classify(TuicPkt2);
        const auto Hy2Class1 = Classifier.Classify(Hy2Pkt1);
        const auto Hy2Class2 = Classifier.Classify(Hy2Pkt2);
        EXPECT_EQ(TuicClass1.Kind, Boundary::DatagramKind::Quic);
        EXPECT_EQ(Hy2Class1.Kind, Boundary::DatagramKind::Quic);

        const auto Gen = std::make_shared<StubGeneration>(Prism::GenerationId{11});
        const auto Use = std::make_shared<Foundation::GenerationUseState>();
        Contract::RequestMetadata Meta;
        Meta.TaskIdentity.Generation = Gen->Id();
        auto Hy2Factory = std::make_shared<RecordingQuicFactory>(Contract::QuicRouteHints{"h3", "", false});
        auto TuicFactory = std::make_shared<RecordingQuicFactory>(Contract::QuicRouteHints{"tuic", "", false});
        const auto Snapshot = std::make_shared<const Contract::QuicIngressBindingSnapshot>(
            Contract::QuicIngressBindingSnapshot::Options{Gen, Use, Meta,
                {
                    {"hysteria2", Hy2Factory, Hy2Factory->RouteHints()},
                    {"tuic", TuicFactory, TuicFactory->RouteHints()},
                }});
        ASSERT_TRUE(Snapshot->IsValid());

        const auto Guard = Foundation::IngressGuard::Create({.MaxConcurrentPerIp = 1U});
        Boundary::QuicRegistry Registry({.AdmissionBudget = std::make_shared<Boundary::QuicBudget>(),
            .Ingress = Guard});
        const Net::ip::udp::endpoint PeerTuic(Net::ip::make_address("198.51.100.10"), 41001);
        const Net::ip::udp::endpoint PeerHy2(Net::ip::make_address("198.51.100.11"), 41002);
        using enum Boundary::QuicAdmissionDisposition;
        const auto Before = std::chrono::steady_clock::now();
        ASSERT_EQ(Registry.Handle({TuicPkt1, PeerTuic, TuicClass1}, Snapshot), Accepted);
        Registry.ReclaimIdle(Before + std::chrono::seconds{5});
        EXPECT_FALSE(Guard->TryAdmit(PeerTuic.address()).has_value());
        const auto After = std::chrono::steady_clock::now() + std::chrono::seconds{6};
        Registry.ReclaimIdle(After);
        Registry.ReclaimIdle(After);
        EXPECT_TRUE(Guard->TryAdmit(PeerTuic.address()).has_value());
        ASSERT_EQ(Registry.Handle({Hy2Pkt1, PeerHy2, Hy2Class1}, Snapshot), Accepted);
        ASSERT_EQ(Registry.Handle({TuicPkt1, PeerTuic, TuicClass1}, Snapshot), Accepted);
        EXPECT_EQ(Hy2Factory->Owners.size(), 0U);
        EXPECT_EQ(TuicFactory->Owners.size(), 0U);
        EXPECT_EQ(Registry.Handle({TuicPkt2, PeerTuic, TuicClass2}, Snapshot), Accepted);
        EXPECT_EQ(TuicFactory->Owners.size(), 1U);
        EXPECT_EQ(Hy2Factory->Owners.size(), 0U);
        EXPECT_EQ(Registry.ActiveConnectionCountByBinding("tuic"), 1U);
        EXPECT_EQ(Registry.ActiveConnectionCountByBinding("hysteria2"), 0U);

        EXPECT_EQ(Registry.Handle({Hy2Pkt2, PeerHy2, Hy2Class2}, Snapshot), Accepted);
        EXPECT_EQ(Hy2Factory->Owners.size(), 1U);
        Registry.ReclaimIdle(std::chrono::steady_clock::now() + std::chrono::seconds{6});
        EXPECT_EQ(Registry.ActiveConnectionCountByBinding("tuic"), 1U);
        EXPECT_EQ(Registry.ActiveConnectionCountByBinding("hysteria2"), 1U);
        EXPECT_TRUE(Registry.Close().has_value());
        EXPECT_TRUE(Registry.OnOwnerClosed(std::as_bytes(std::span{TuicDcid})));
        EXPECT_TRUE(Registry.OnOwnerClosed(std::as_bytes(std::span{Hy2Dcid})));
        EXPECT_EQ(Registry.ActiveConnectionCountByBinding("tuic"), 0U);
        EXPECT_EQ(Registry.ActiveConnectionCountByBinding("hysteria2"), 0U);
        EXPECT_TRUE(Registry.IsRetired());
    }

    TEST(QuicNetPropertyTest, WeakNetworkQuicResilience)
    {
        Net::io_context Io;
        auto ServerTls = std::make_shared<Ssl::context>(Ssl::context::tlsv13_server);
        auto ClientTls = std::make_shared<Ssl::context>(Ssl::context::tlsv13_client);
        InstallSelfSignedTls(*ServerTls, *ClientTls);

        auto ServerSocket = std::make_shared<Net::ip::udp::socket>(
            Io, Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));
        auto ClientSocket = std::make_shared<Net::ip::udp::socket>(
            Io, Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));
        WeakNetworkRelay Relay(Io.get_executor(), ServerSocket->local_endpoint());

        Quic::ServerOptions ServerOptions;
        ServerOptions.Executor = Io.get_executor();
        ServerOptions.Socket = ServerSocket;
        ServerOptions.Sender = std::make_shared<DirectUdpQuicSender>(ServerSocket);
        ServerOptions.TlsContext = ServerTls;
        ServerOptions.ExpectedAlpn = "h3";
        auto Server = std::make_shared<Quic::Server>(ServerOptions);

        Quic::ClientOptions ClientOptions;
        ClientOptions.Executor = Io.get_executor();
        ClientOptions.Socket = ClientSocket;
        ClientOptions.Peer = Relay.ProxySocket.local_endpoint();
        ClientOptions.TlsContext = ClientTls;
        ClientOptions.ServerName = "localhost";
        auto Client = std::make_shared<Quic::Client>(ClientOptions);

        std::atomic<bool> Completed{false};
        std::atomic<std::size_t> VerifiedStreams{0U};
        Net::steady_timer Watchdog(Io, std::chrono::seconds(20));
        Net::co_spawn(Io, Relay.Run(), Net::detached);
        Net::co_spawn(Io,
            RunWeakNetScenario(Io, Client, Server, Relay, Watchdog, VerifiedStreams, Completed),
            Net::detached);
        Watchdog.async_wait(
            [&](const boost::system::error_code Error)
            {
                if (!Error && !Completed.load(std::memory_order_acquire))
                {
                    Relay.Stop.store(true, std::memory_order_release);
                    boost::system::error_code CloseError;
                    Relay.ProxySocket.close(CloseError);
                    Client->Close();
                    Server->Close();
                }
            });
        Io.run();
        Watchdog.cancel();

        EXPECT_TRUE(Completed.load());
        EXPECT_EQ(VerifiedStreams.load(), 4U);
        EXPECT_GT(Relay.Dropped.load(), 0U);
    }
} // namespace
