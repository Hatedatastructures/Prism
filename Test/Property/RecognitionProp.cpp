/**
 * @file RecognitionProp.cpp
 * @brief 单端口全协议纳秒级识别、零拷贝 TLS/SNI 路由与多 QUIC RFC 9001 Initial 分流属性测试。
 */

#include <Prism/Application/Composition/Recognition/CandidateFactory.hpp>
#include <Prism/Application/Composition/Recognition/ProfileBuilder.hpp>
#include <Prism/Application/Composition/Recognition/Transport/TlsFactory.hpp>
#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Network/Boundary/QuicInitial.hpp>
#include <Prism/Network/Boundary/QuicRegistry.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Wire.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Credential.hpp>
#include <Prism/Runtime/Recognition/FastClassifier.hpp>
#include <Prism/Runtime/Recognition/Profile/Profile.hpp>
#include <Prism/Runtime/Recognition/Tls.hpp>

#include <gtest/gtest.h>
#include <openssl/aead.h>
#include <openssl/aes.h>
#include <openssl/digest.h>
#include <openssl/hkdf.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace
{
    namespace Core = Prism::Recognition;
    namespace Composition = Prism::Composition::Recognition;
    namespace Boundary = Prism::Boundary;
    namespace Contract = Prism::Contract;

    auto AppendU16Be(std::vector<std::uint8_t>& Out, const std::uint16_t Value) -> void
    {
        Out.push_back(static_cast<std::uint8_t>((Value >> 8U) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>(Value & 0xFFU));
    }

    auto AppendU24Be(std::vector<std::uint8_t>& Out, const std::size_t Value) -> void
    {
        Out.push_back(static_cast<std::uint8_t>((Value >> 16U) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>((Value >> 8U) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>(Value & 0xFFU));
    }

    auto AppendU32Be(std::vector<std::uint8_t>& Out, const std::uint32_t Value) -> void
    {
        Out.push_back(static_cast<std::uint8_t>((Value >> 24U) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>((Value >> 16U) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>((Value >> 8U) & 0xFFU));
        Out.push_back(static_cast<std::uint8_t>(Value & 0xFFU));
    }

    auto AppendVarInt(std::vector<std::uint8_t>& Out, const std::uint64_t Value) -> void
    {
        if (Value < 64U)
        {
            Out.push_back(static_cast<std::uint8_t>(Value));
            return;
        }
        Out.push_back(static_cast<std::uint8_t>(0x40U | ((Value >> 8U) & 0x3FU)));
        Out.push_back(static_cast<std::uint8_t>(Value & 0xFFU));
    }

    /** @brief 构造标准 TLS 1.3 ClientHello 握手消息（不含 TLS Record 头）。 */
    auto BuildClientHelloMessage(const std::string_view Sni,
        const std::initializer_list<std::string_view> Alpns, const bool IncludeEch,
        const bool IncludeHybridKeyShare)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Body;
        AppendU16Be(Body, 0x0303U);
        for (std::uint8_t Index = 0; Index < 32U; ++Index)
        {
            Body.push_back(static_cast<std::uint8_t>(0x10U + Index));
        }
        Body.push_back(32U);
        for (std::uint8_t Index = 0; Index < 32U; ++Index)
        {
            Body.push_back(static_cast<std::uint8_t>(0xA0U + Index));
        }
        AppendU16Be(Body, 4U);
        AppendU16Be(Body, 0x1301U);
        AppendU16Be(Body, 0x1302U);
        Body.push_back(1U);
        Body.push_back(0U);

        std::vector<std::uint8_t> Ext;
        if (!Sni.empty())
        {
            std::vector<std::uint8_t> SniPayload;
            AppendU16Be(SniPayload, static_cast<std::uint16_t>(3U + Sni.size()));
            SniPayload.push_back(0U);
            AppendU16Be(SniPayload, static_cast<std::uint16_t>(Sni.size()));
            SniPayload.insert(SniPayload.end(), Sni.begin(), Sni.end());
            AppendU16Be(Ext, 0x0000U);
            AppendU16Be(Ext, static_cast<std::uint16_t>(SniPayload.size()));
            Ext.insert(Ext.end(), SniPayload.begin(), SniPayload.end());
        }
        if (Alpns.size() > 0U)
        {
            std::vector<std::uint8_t> AlpnList;
            for (const auto Proto : Alpns)
            {
                AlpnList.push_back(static_cast<std::uint8_t>(Proto.size()));
                AlpnList.insert(AlpnList.end(), Proto.begin(), Proto.end());
            }
            std::vector<std::uint8_t> AlpnPayload;
            AppendU16Be(AlpnPayload, static_cast<std::uint16_t>(AlpnList.size()));
            AlpnPayload.insert(AlpnPayload.end(), AlpnList.begin(), AlpnList.end());
            AppendU16Be(Ext, 0x0010U);
            AppendU16Be(Ext, static_cast<std::uint16_t>(AlpnPayload.size()));
            Ext.insert(Ext.end(), AlpnPayload.begin(), AlpnPayload.end());
        }
        // supported_versions (0x002B): TLS 1.3 + TLS 1.2
        AppendU16Be(Ext, 0x002BU);
        AppendU16Be(Ext, 5U);
        Ext.push_back(4U);
        AppendU16Be(Ext, 0x0304U);
        AppendU16Be(Ext, 0x0303U);

        // key_share (0x0033)
        std::vector<std::uint8_t> KeyShareList;
        if (IncludeHybridKeyShare)
        {
            AppendU16Be(KeyShareList, 0x11ECU);
            AppendU16Be(KeyShareList, static_cast<std::uint16_t>(1184U + 32U));
            KeyShareList.insert(KeyShareList.end(), 1184U, 0x5AU);
            for (std::uint8_t Index = 0; Index < 32U; ++Index)
            {
                KeyShareList.push_back(static_cast<std::uint8_t>(0x70U + Index));
            }
        }
        else
        {
            AppendU16Be(KeyShareList, 0x001DU);
            AppendU16Be(KeyShareList, 32U);
            for (std::uint8_t Index = 0; Index < 32U; ++Index)
            {
                KeyShareList.push_back(static_cast<std::uint8_t>(0x30U + Index));
            }
        }
        AppendU16Be(Ext, 0x0033U);
        AppendU16Be(Ext, static_cast<std::uint16_t>(2U + KeyShareList.size()));
        AppendU16Be(Ext, static_cast<std::uint16_t>(KeyShareList.size()));
        Ext.insert(Ext.end(), KeyShareList.begin(), KeyShareList.end());

        if (IncludeEch)
        {
            AppendU16Be(Ext, 0xFE0DU);
            AppendU16Be(Ext, 4U);
            Ext.insert(Ext.end(), {0x00U, 0x01U, 0x02U, 0x03U});
        }

        AppendU16Be(Body, static_cast<std::uint16_t>(Ext.size()));
        Body.insert(Body.end(), Ext.begin(), Ext.end());

        std::vector<std::uint8_t> Msg;
        Msg.push_back(0x01U);
        AppendU24Be(Msg, Body.size());
        Msg.insert(Msg.end(), Body.begin(), Body.end());
        return Msg;
    }

    auto WrapTlsRecord(const std::vector<std::uint8_t>& Handshake) -> std::vector<std::byte>
    {
        std::vector<std::uint8_t> Raw;
        Raw.push_back(0x16U);
        Raw.push_back(0x03U);
        Raw.push_back(0x01U);
        AppendU16Be(Raw, static_cast<std::uint16_t>(Handshake.size()));
        Raw.insert(Raw.end(), Handshake.begin(), Handshake.end());
        std::vector<std::byte> Out(Raw.size());
        std::memcpy(Out.data(), Raw.data(), Raw.size());
        return Out;
    }

    auto HkdfLabelTest(const std::span<const std::uint8_t> Secret, const std::string_view Label,
        const std::span<std::uint8_t> Output) -> bool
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

    /** @brief 按 RFC 9001 / RFC 9369 将 CRYPTO 字节封装为真实加密的 QUIC v1/v2 Initial 首包。 */
    auto SealQuicInitialCrypto(const std::uint32_t Version, const std::span<const std::uint8_t> Dcid,
        const std::span<const std::uint8_t> CryptoBytes)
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
        EXPECT_TRUE(HkdfLabelTest(InitialSecret, "client in", ClientSecret));
        EXPECT_TRUE(HkdfLabelTest(ClientSecret, KeyLabel, Key));
        EXPECT_TRUE(HkdfLabelTest(ClientSecret, IvLabel, Iv));
        EXPECT_TRUE(HkdfLabelTest(ClientSecret, HpLabel, HpKey));

        std::vector<std::uint8_t> Plaintext;
        Plaintext.push_back(0x06U); // CRYPTO frame
        AppendVarInt(Plaintext, 0U);
        AppendVarInt(Plaintext, CryptoBytes.size());
        Plaintext.insert(Plaintext.end(), CryptoBytes.begin(), CryptoBytes.end());

        std::vector<std::uint8_t> Header;
        Header.push_back(FirstByte);
        AppendU32Be(Header, Version);
        Header.push_back(static_cast<std::uint8_t>(Dcid.size()));
        Header.insert(Header.end(), Dcid.begin(), Dcid.end());
        Header.push_back(0U); // SCID len
        AppendVarInt(Header, 0U); // Token len
        const std::size_t PnLen = 2U;
        constexpr std::size_t LengthField = 2U;
        constexpr std::size_t TagSize = 16U;
        const auto TargetPlaintext = 1200U - Header.size() - LengthField - PnLen - TagSize;
        Plaintext.resize((std::max)(Plaintext.size(), TargetPlaintext), 0U);
        const std::size_t PayloadLen = PnLen + Plaintext.size() + 16U;
        AppendVarInt(Header, PayloadLen);
        const std::size_t PnOffset = Header.size();
        Header.push_back(0x00U);
        Header.push_back(0x01U); // PN = 1

        std::array<std::uint8_t, 12> Nonce = Iv;
        Nonce[11] ^= 0x01U;

        EVP_AEAD_CTX Ctx{};
        EXPECT_EQ(EVP_AEAD_CTX_init(&Ctx, EVP_aead_aes_128_gcm(), Key.data(), Key.size(), 16U, nullptr), 1);
        std::vector<std::uint8_t> Ciphertext(Plaintext.size() + 16U);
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

        std::vector<std::byte> Out(Packet.size());
        std::memcpy(Out.data(), Packet.data(), Packet.size());
        return Out;
    }

    /** @brief 按 RFC 9001 / RFC 9369 构造真实加密的 QUIC v1/v2 Initial 首包。 */
    auto BuildEncryptedQuicInitial(const std::uint32_t Version, const std::span<const std::uint8_t> Dcid,
        const std::string_view Sni, const std::initializer_list<std::string_view> Alpns)
        -> std::vector<std::byte>
    {
        const auto Hello = BuildClientHelloMessage(Sni, Alpns, false, false);
        return SealQuicInitialCrypto(Version, Dcid, Hello);
    }

    class StubQuicFactory final : public Contract::QuicConnectionFactory
    {
    public:
        explicit StubQuicFactory(Contract::QuicRouteHints Hints) : Hints_(std::move(Hints)) {}

        auto Create(Contract::QuicAcceptRequest Request)
            -> std::expected<Contract::QuicConnectionLease, Contract::ProviderFailure> override
        {
            Authentication = std::move(Request.OnAuthentication);
            return std::unexpected(
                Contract::ProviderFailure{Contract::ProviderError::InvalidConfiguration, {}, "stub"});
        }

        auto RouteHints() const -> Contract::QuicRouteHints override
        {
            return Hints_;
        }

        auto IsRetired() const noexcept -> bool override
        {
            return true;
        }

        Contract::QuicAuthenticationObserver Authentication;

    private:
        Contract::QuicRouteHints Hints_;
    };

    class StubGeneration final : public Prism::Foundation::GenerationLifetime
    {
    public:
        explicit StubGeneration(const Prism::GenerationId IdValue) : Id_(IdValue) {}
        auto Id() const noexcept -> Prism::GenerationId override { return Id_; }
    private:
        Prism::GenerationId Id_;
    };

    auto DummyCommit(Core::CommitContext Context) -> boost::asio::awaitable<Core::CommitResult>
    {
        Core::CommitResult Result;
        Result.Candidate = Context.Candidate;
        Result.Status = Core::RecognitionStatus::Accepted;
        Result.Transport = std::move(Context.Inbound);
        co_return Result;
    }

    /** @brief 构建涵盖全部 8 大协议族的单端口 MixedTrial Profile。 */
    auto BuildAllProtocolSinglePortProfile(const std::string& Password,
        const std::array<std::uint8_t, 16>& VlessUuid)
        -> Core::SharedProfile
    {
        const auto TrojanCred = Prism::Trojan::Credential(Password);
        const auto AnytlsHash = Prism::Anytls::PasswordHash(Password);

        Core::ProfileSpec Spec;
        Spec.Mode = Core::RecognitionMode::MixedTrial;
        Spec.Budget.MaxCandidates = 16;
        Spec.Budget.MaxCryptoTrials = 8;

        // 0: SOCKS5 (Cleartext, 0x05)
        {
            Core::CandidateSpec C;
            C.Id = 0;
            C.Name = "socks5";
            C.Protocol = Contract::ProtocolType::Socks5;
            C.Kind = Core::CandidateKind::Cleartext;
            C.MinimumBytes = 2;
            C.FirstBytes = {0x05U};
            C.Inspect = [](const Core::ProbeSnapshot& S) { return Core::MatchSocks5GreetingFast(S.Data()); };
            C.Commit = DummyCommit;
            Spec.Candidates.push_back(std::move(C));
        }
        // 1: HTTP/1.1 + HTTP/2 (Cleartext)
        {
            Core::CandidateSpec C;
            C.Id = 1;
            C.Name = "http";
            C.Protocol = Contract::ProtocolType::Http;
            C.Kind = Core::CandidateKind::Cleartext;
            C.MinimumBytes = 1;
            C.FirstBytes = {'C', 'G', 'P', 'H', 'O', 'T', 'D'};
            C.RequiresAuthentication = true;
            C.InspectSatisfiesPrepare = true;
            C.Inspect = [](const Core::ProbeSnapshot& S) { return Core::MatchHttpPrefixFast(S.Data()); };
            C.Prepare = [](Core::PrepareContext Ctx) -> boost::asio::awaitable<Core::PrepareResult>
            {
                Core::PrepareResult R;
                R.Candidate = Ctx.Candidate;
                R.Status = Core::RecognitionStatus::Accepted;
                co_return R;
            };
            C.Commit = DummyCommit;
            Spec.Candidates.push_back(std::move(C));
        }
        // 2: VLESS (Cleartext 0x00 + UUID SyncPrepare)
        {
            Core::CandidateSpec C;
            C.Id = 2;
            C.Name = "vless";
            C.Protocol = Contract::ProtocolType::Vless;
            C.Kind = Core::CandidateKind::Cleartext;
            C.MinimumBytes = 19;
            C.FirstBytes = {0x00U};
            C.RequiresAuthentication = true;
            C.Inspect = [](const Core::ProbeSnapshot& S)
            {
                const auto D = S.Data();
                if (D.empty())
                    return Core::MatchState::NeedMore;
                if (std::to_integer<std::uint8_t>(D[0]) != 0x00U)
                    return Core::MatchState::Rejected;
                if (D.size() < 19U)
                    return Core::MatchState::NeedMore;
                return Core::MatchState::Structural;
            };
            C.SyncPrepare = [VlessUuid](const Core::PrepareContext& Ctx)
            {
                Core::PrepareResult R;
                R.Candidate = Ctx.Candidate;
                const auto D = Ctx.Snapshot.Data();
                if (D.size() >= 19U && std::memcmp(D.data() + 1U, VlessUuid.data(), 16U) == 0)
                {
                    R.Status = Core::RecognitionStatus::Accepted;
                }
                return R;
            };
            C.Prepare = [Sync = C.SyncPrepare](Core::PrepareContext Ctx)
                -> boost::asio::awaitable<Core::PrepareResult> { co_return Sync(Ctx); };
            C.Commit = DummyCommit;
            Spec.Candidates.push_back(std::move(C));
        }
        // 3: TLS Carrier A (native-tls, app.example.com)
        {
            Core::CandidateSpec C;
            C.Id = 3;
            C.Name = "tls-app";
            C.Scheme = "native";
            C.Protocol = Contract::ProtocolType::Tls;
            C.Kind = Core::CandidateKind::TlsCarrier;
            C.MinimumBytes = Core::TlsRecordHeaderSize;
            C.FirstBytes = {0x16U};
            C.Inspect = [](const Core::ProbeSnapshot& S) { return Core::MatchTlsRecordFast(S.Data()); };
            C.Commit = DummyCommit;
            Spec.Candidates.push_back(std::move(C));
        }
        // 4: TLS Carrier B (reality, *.cdn.example.com)
        {
            Core::CandidateSpec C;
            C.Id = 4;
            C.Name = "tls-cdn";
            C.Scheme = "reality";
            C.Protocol = Contract::ProtocolType::Tls;
            C.Kind = Core::CandidateKind::TlsCarrier;
            C.MinimumBytes = Core::TlsRecordHeaderSize;
            C.FirstBytes = {0x16U};
            C.Inspect = [](const Core::ProbeSnapshot& S) { return Core::MatchTlsRecordFast(S.Data()); };
            C.Commit = DummyCommit;
            Spec.Candidates.push_back(std::move(C));
        }
        // 5: Trojan (Opaque, 56B hex + CRLF)
        {
            Core::CandidateSpec C;
            C.Id = 5;
            C.Name = "trojan";
            C.Protocol = Contract::ProtocolType::Trojan;
            C.Kind = Core::CandidateKind::Opaque;
            C.RequiresAuthentication = true;
            C.Fallback = true;
            C.MinimumBytes = 58;
            C.Inspect = [](const Core::ProbeSnapshot& S) { return Core::MatchTrojanHex56CrLfFast(S.Data()); };
            C.SyncPrepare = [TrojanCred](const Core::PrepareContext& Ctx)
            {
                Core::PrepareResult R;
                R.Candidate = Ctx.Candidate;
                const auto D = Ctx.Snapshot.Data();
                if (D.size() >= 58U && std::memcmp(D.data(), TrojanCred.data(), 56U) == 0)
                {
                    R.Status = Core::RecognitionStatus::Accepted;
                }
                return R;
            };
            C.Prepare = [Sync = C.SyncPrepare](Core::PrepareContext Ctx)
                -> boost::asio::awaitable<Core::PrepareResult> { co_return Sync(Ctx); };
            C.Commit = DummyCommit;
            Spec.Candidates.push_back(std::move(C));
        }
        // 6: AnyTLS (Opaque, 32B SHA256(pwd))
        {
            Core::CandidateSpec C;
            C.Id = 6;
            C.Name = "anytls";
            C.Protocol = Contract::ProtocolType::AnyTls;
            C.Kind = Core::CandidateKind::Opaque;
            C.RequiresAuthentication = true;
            C.Fallback = true;
            C.MinimumBytes = 34;
            C.Inspect = [AnytlsHash](const Core::ProbeSnapshot& S)
            {
                const auto D = S.Data();
                if (D.size() < 34U)
                    return Core::MatchState::NeedMore;
                if (std::memcmp(D.data(), AnytlsHash.data(), 32U) != 0)
                    return Core::MatchState::Rejected;
                return Core::MatchState::Authenticated;
            };
            C.SyncPrepare = [AnytlsHash](const Core::PrepareContext& Ctx)
            {
                Core::PrepareResult R;
                R.Candidate = Ctx.Candidate;
                const auto D = Ctx.Snapshot.Data();
                if (D.size() >= 34U && std::memcmp(D.data(), AnytlsHash.data(), 32U) == 0)
                {
                    R.Status = Core::RecognitionStatus::Accepted;
                }
                return R;
            };
            C.Prepare = [Sync = C.SyncPrepare](Core::PrepareContext Ctx)
                -> boost::asio::awaitable<Core::PrepareResult> { co_return Sync(Ctx); };
            C.Commit = DummyCommit;
            Spec.Candidates.push_back(std::move(C));
        }
        // 7: SS2022 (Opaque 43B fallback)
        {
            Core::CandidateSpec C;
            C.Id = 7;
            C.Name = "ss2022";
            C.Protocol = Contract::ProtocolType::Shadowsocks;
            C.Kind = Core::CandidateKind::Opaque;
            C.RequiresAuthentication = true;
            C.Fallback = true;
            C.MinimumBytes = 43;
            C.Inspect = [](const Core::ProbeSnapshot& S)
            {
                if (S.Size() < 43U)
                {
                    return Core::MatchState::NeedMore;
                }
                return Core::MatchState::Structural;
            };
            C.SyncPrepare = [](const Core::PrepareContext& Ctx)
            {
                Core::PrepareResult R;
                R.Candidate = Ctx.Candidate;
                const auto D = Ctx.Snapshot.Data();
                if (D.size() >= 43U && std::to_integer<std::uint8_t>(D[42]) == 0xEEU &&
                    std::to_integer<std::uint8_t>(D[41]) == 0x22U)
                {
                    R.Status = Core::RecognitionStatus::Accepted;
                }
                return R;
            };
            C.Prepare = [Sync = C.SyncPrepare](Core::PrepareContext Ctx)
                -> boost::asio::awaitable<Core::PrepareResult> { co_return Sync(Ctx); };
            C.Commit = DummyCommit;
            Spec.Candidates.push_back(std::move(C));
        }
        // 8: VMess AEAD (Opaque 60B fallback)
        {
            Core::CandidateSpec C;
            C.Id = 8;
            C.Name = "vmess";
            C.Protocol = Contract::ProtocolType::Vmess;
            C.Kind = Core::CandidateKind::Opaque;
            C.RequiresAuthentication = true;
            C.Fallback = true;
            C.MinimumBytes = 60;
            C.Inspect = [](const Core::ProbeSnapshot& S)
            {
                if (S.Size() < 60U)
                {
                    return Core::MatchState::NeedMore;
                }
                return Core::MatchState::Structural;
            };
            C.SyncPrepare = [](const Core::PrepareContext& Ctx)
            {
                Core::PrepareResult R;
                R.Candidate = Ctx.Candidate;
                const auto D = Ctx.Snapshot.Data();
                if (D.size() >= 60U && std::to_integer<std::uint8_t>(D[59]) == 0xAAU &&
                    std::to_integer<std::uint8_t>(D[58]) == 0x55U)
                {
                    R.Status = Core::RecognitionStatus::Accepted;
                }
                return R;
            };
            C.Prepare = [Sync = C.SyncPrepare](Core::PrepareContext Ctx)
                -> boost::asio::awaitable<Core::PrepareResult> { co_return Sync(Ctx); };
            C.Commit = DummyCommit;
            Spec.Candidates.push_back(std::move(C));
        }

        Spec.Routes = {
            Core::RouteBinding{"app.example.com", 3},
            Core::RouteBinding{"*.cdn.example.com", 4},
        };
        Spec.DefaultCandidate = 3;

        auto Compiled = Core::Profile::Compile(std::move(Spec));
        EXPECT_TRUE(Compiled.has_value());
        return *Compiled;
    }

    TEST(RecognitionPropertyTest, ZeroCopyClientHelloViewAndFlatRouteEquivalence)
    {
        for (const bool Hybrid : {false, true})
        {
            for (const bool Ech : {false, true})
            {
                const auto Msg = BuildClientHelloMessage("Edge.CDN.Example.COM", {"h3", "h2", "http/1.1"},
                    Ech, Hybrid);
                const auto Record = WrapTlsRecord(Msg);
                const auto Bytes = std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(Record.data()), Record.size());

                const auto [OldErr, OldFeat] = Core::ParseClientHelloProgress(Bytes);
                Core::ClientHelloView View;
                const auto NewErr = Core::ParseClientHelloView(Bytes, View);
                ASSERT_EQ(NewErr, Prism::Error::None);
                ASSERT_EQ(OldErr, Prism::Error::None);
                EXPECT_EQ(View.ServerName, OldFeat.ServerName);
                EXPECT_EQ(View.HasEch, OldFeat.HasEch);
                EXPECT_EQ(View.HasAlpn, OldFeat.HasAlpn);
                EXPECT_EQ(View.HasX25519, OldFeat.HasX25519);
                EXPECT_EQ(View.HasX25519MLKEM768, OldFeat.HasX25519MLKEM768);
                EXPECT_EQ(View.ConsumedBytes, OldFeat.ConsumedBytes);
                ASSERT_EQ(View.AlpnCount, OldFeat.AlpnProtocols.size());
                for (std::size_t I = 0; I < View.AlpnCount; ++I)
                {
                    EXPECT_EQ(View.AlpnProtocols[I], OldFeat.AlpnProtocols[I]);
                }
                if (View.HasX25519)
                {
                    ASSERT_EQ(View.X25519Key.size(), OldFeat.X25519Key.size());
                    EXPECT_EQ(std::memcmp(View.X25519Key.data(), OldFeat.X25519Key.data(), 32U), 0);
                }

                // 任意截断长度都必须返回 NeedMore 且 RequiredBytes > Trunc
                for (std::size_t Trunc = 1U; Trunc < Bytes.size(); Trunc += 19U)
                {
                    Core::ClientHelloView TruncView;
                    EXPECT_EQ(Core::ParseClientHelloView(Bytes.first(Trunc), TruncView),
                        Prism::Error::NeedMore);
                    EXPECT_GT(TruncView.RequiredBytes, Trunc);
                }
            }
        }

        // 验证平坦零分配 SNI 路由与大小写/尾点/单标签通配符语义一致
        const auto Profile = BuildAllProtocolSinglePortProfile("secret-pass", {});
        EXPECT_EQ(Profile->LookupRoute("app.example.com"), Core::CandidateId{3});
        EXPECT_EQ(Profile->LookupRoute("APP.EXAMPLE.COM."), Core::CandidateId{3});
        EXPECT_EQ(Profile->LookupRoute("edge01.cdn.example.com"), Core::CandidateId{4});
        EXPECT_EQ(Profile->LookupRoute("EDGE01.CDN.EXAMPLE.COM."), Core::CandidateId{4});
        // 多标签前缀不匹配 *.cdn.example.com，回落到默认候选 3
        EXPECT_EQ(Profile->LookupRoute("a.b.cdn.example.com"), Core::CandidateId{3});
    }

    TEST(RecognitionPropertyTest, SimdSwarProtocolGatesAndTrojanHexBoundaries)
    {
        const auto AsBytes = [](const std::string_view Text)
        {
            return std::span<const std::byte>(reinterpret_cast<const std::byte*>(Text.data()), Text.size());
        };
        for (const std::string_view ValidHttp :
            {"GET / HTTP/1.1\r\n\r\n", "POST /api HTTP/1.1\r\n\r\n", "CONNECT a:443 HTTP/1.1\r\n\r\n",
                "HEAD / HTTP/1.1\r\n\r\n", "PUT /x HTTP/1.1\r\n\r\n", "DELETE /x HTTP/1.1\r\n\r\n",
                "OPTIONS * HTTP/1.1\r\n\r\n", "PATCH /x HTTP/1.1\r\n\r\n",
                "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"})
        {
            EXPECT_EQ(Core::MatchHttpPrefixFast(AsBytes(ValidHttp)), Core::MatchState::Structural);
        }
        EXPECT_EQ(Core::MatchHttpPrefixFast(AsBytes("CO")), Core::MatchState::NeedMore);
        EXPECT_EQ(Core::MatchHttpPrefixFast(AsBytes("XXXX / HTTP/1.1")), Core::MatchState::Rejected);

        // Trojan 56B hex + CRLF：翻转任意 1 个位置到非十六进制字符都必须立即拒绝
        std::string TrojanValid = Prism::Trojan::Credential("prism-trojan-key") + "\r\n";
        ASSERT_EQ(TrojanValid.size(), 58U);
        EXPECT_EQ(Core::MatchTrojanHex56CrLfFast(AsBytes(TrojanValid)), Core::MatchState::Structural);
        for (std::size_t Pos = 0; Pos < 56U; ++Pos)
        {
            std::string Mutated = TrojanValid;
            Mutated[Pos] = 'g';
            EXPECT_EQ(Core::MatchTrojanHex56CrLfFast(AsBytes(Mutated)), Core::MatchState::Rejected)
                << "Pos=" << Pos;
            Mutated[Pos] = 'A'; // 大写非合法 Trojan 小写 hex
            EXPECT_EQ(Core::MatchTrojanHex56CrLfFast(AsBytes(Mutated)), Core::MatchState::Rejected)
                << "UpperPos=" << Pos;
        }
        std::string BadCr = TrojanValid;
        BadCr[56] = ' ';
        EXPECT_EQ(Core::MatchTrojanHex56CrLfFast(AsBytes(BadCr)), Core::MatchState::Rejected);
        EXPECT_EQ(Core::MatchTrojanHex56CrLfFast(AsBytes(std::string_view(TrojanValid).substr(0, 32U))),
            Core::MatchState::NeedMore);
    }

    TEST(RecognitionPropertyTest, SinglePortAllProtocolsFastClassifierAndShortPacketAntiDeadlock)
    {
        const std::string Password = "prism-all-in-one-port";
        const std::array<std::uint8_t, 16> Uuid = {
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
            0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
        };
        const auto Profile = BuildAllProtocolSinglePortProfile(Password, Uuid);

        // 1. 3B SOCKS5 短首包在 SS2022(43B)/Trojan(58B)/VMess(60B) 共存时必须零等待立即胜出（防死锁）
        const std::array<std::byte, 3> Socks5Pkt = {std::byte{0x05}, std::byte{0x01}, std::byte{0x00}};
        const auto V0 = Profile->ClassifySync(Socks5Pkt);
        EXPECT_EQ(V0.Decision, Core::FastDecision::Accepted);
        EXPECT_EQ(V0.Winner, Core::CandidateId{0});

        // 2. HTTP/1.1
        const std::string_view HttpReq = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        const auto V1 = Profile->ClassifySync(std::as_bytes(std::span<const char>(HttpReq)));
        EXPECT_EQ(V1.Decision, Core::FastDecision::Accepted);
        EXPECT_EQ(V1.Winner, Core::CandidateId{1});

        // 3. VLESS (0x00 + UUID + addon + cmd)
        std::array<std::byte, 24> VlessPkt{};
        VlessPkt[0] = std::byte{0x00};
        std::memcpy(VlessPkt.data() + 1U, Uuid.data(), 16U);
        const auto V2 = Profile->ClassifySync(VlessPkt);
        EXPECT_EQ(V2.Decision, Core::FastDecision::Accepted);
        EXPECT_EQ(V2.Winner, Core::CandidateId{2});

        // 4. TLS SNI -> app.example.com (id=3) 与 *.cdn.example.com (id=4)
        const auto TlsApp = WrapTlsRecord(BuildClientHelloMessage("app.example.com", {"h2"}, false, false));
        const auto V3 = Profile->ClassifySync(TlsApp);
        EXPECT_EQ(V3.Decision, Core::FastDecision::Accepted);
        EXPECT_EQ(V3.Winner, Core::CandidateId{3});
        EXPECT_TRUE(V3.HasClientHello);

        const auto TlsCdn = WrapTlsRecord(BuildClientHelloMessage("hk01.cdn.example.com", {"h2"}, false, false));
        const auto V4 = Profile->ClassifySync(TlsCdn);
        EXPECT_EQ(V4.Decision, Core::FastDecision::Accepted);
        EXPECT_EQ(V4.Winner, Core::CandidateId{4});

        // 5. Trojan
        const std::string TrojanStr = Prism::Trojan::Credential(Password) + "\r\n\x01\x01\x7f\x00\x00\x01\x01\xbb";
        const auto V5 = Profile->ClassifySync(std::as_bytes(std::span<const char>(TrojanStr)));
        EXPECT_EQ(V5.Decision, Core::FastDecision::Accepted);
        EXPECT_EQ(V5.Winner, Core::CandidateId{5});

        // 6. AnyTLS
        const auto AnytlsHash = Prism::Anytls::PasswordHash(Password);
        std::array<std::byte, 40> AnytlsPkt{};
        std::memcpy(AnytlsPkt.data(), AnytlsHash.data(), 32U);
        const auto V6 = Profile->ClassifySync(AnytlsPkt);
        EXPECT_EQ(V6.Decision, Core::FastDecision::Accepted);
        EXPECT_EQ(V6.Winner, Core::CandidateId{6});

        // 7. SS2022（即使首字节碰巧碰撞 0x05 SOCKS5，密文认证仍必须绝对胜出！）
        std::array<std::byte, 48> SsPkt{};
        SsPkt[0] = std::byte{0x05};
        SsPkt[1] = std::byte{0x01};
        SsPkt[2] = std::byte{0x00};
        SsPkt[41] = std::byte{0x22};
        SsPkt[42] = std::byte{0xEE};
        const auto V7 = Profile->ClassifySync(SsPkt);
        EXPECT_EQ(V7.Decision, Core::FastDecision::Accepted);
        EXPECT_EQ(V7.Winner, Core::CandidateId{7});

        // 8. VMess（即使首字节碰巧碰撞 0x05 SOCKS5，密文认证仍必须绝对胜出！）
        std::array<std::byte, 64> VmessPkt{};
        VmessPkt[0] = std::byte{0x05};
        VmessPkt[1] = std::byte{0x01};
        VmessPkt[2] = std::byte{0x00};
        VmessPkt[58] = std::byte{0x55};
        VmessPkt[59] = std::byte{0xAA};
        const auto V8 = Profile->ClassifySync(VmessPkt);
        EXPECT_EQ(V8.Decision, Core::FastDecision::Accepted);
        EXPECT_EQ(V8.Winner, Core::CandidateId{8});

        struct TimingCase
        {
            std::string_view Name;
            std::span<const std::byte> Packet;
            Core::CandidateId Winner;
            double BudgetNs;
        };

        const auto Cases = std::to_array<TimingCase>({
            {"socks5", Socks5Pkt, 0, 500.0},
            {"http", std::as_bytes(std::span<const char>(HttpReq)), 1, 500.0},
            {"vless", VlessPkt, 2, 500.0},
            {"tls-sni", TlsCdn, 4, 1000.0},
            {"trojan", std::as_bytes(std::span<const char>(TrojanStr)), 5, 500.0},
            {"anytls", AnytlsPkt, 6, 500.0},
            {"ss2022", SsPkt, 7, 1000.0},
            {"vmess", VmessPkt, 8, 1000.0},
        });

        constexpr int Iters = 50000;
        for (const auto& [Name, Packet, Winner, BudgetNs] : Cases)
        {
            const auto Start = std::chrono::steady_clock::now();
            std::uint64_t Sink = 0;
            for (int Iteration = 0; Iteration < Iters; ++Iteration)
            {
                const auto Result = Profile->ClassifySync(Packet);
                Sink += static_cast<std::uint64_t>(Result.Winner);
            }
            const auto ElapsedNs = std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - Start).count();
            const double PerOpNs = static_cast<double>(ElapsedNs) / static_cast<double>(Iters);
            EXPECT_EQ(Sink, static_cast<std::uint64_t>(Winner) * static_cast<std::uint64_t>(Iters)) << Name;
            std::printf("[FastClassifier] %-10.*s => %6.1f ns/op\n", static_cast<int>(Name.size()),
                Name.data(), PerOpNs);

            if constexpr (PRISM_ENABLE_ASAN == 0)
            {
                EXPECT_LT(PerOpNs, BudgetNs) << Name;
            }
        }
    }

    TEST(RecognitionPropertyTest, QuicInitialRfc9001V1V2ExtractAndMultiQuicSinglePortDemux)
    {
        const std::array<std::uint8_t, 8> DcidV1 = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
        const std::array<std::uint8_t, 8> DcidV2 = {0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0};

        // 1. RFC 9001 QUIC v1 Initial -> Hysteria2 (alpn=h3, sni=hy2.example.com)
        const auto Hy2Pkt = BuildEncryptedQuicInitial(0x00000001U, DcidV1, "hy2.example.com", {"h3"});
        Boundary::QuicInitialHello Hy2Hello;
        ASSERT_TRUE(Boundary::ExtractQuicInitialHello(Hy2Pkt, Hy2Hello));
        EXPECT_EQ(Hy2Hello.Version, 0x00000001U);
        EXPECT_EQ(Hy2Hello.ServerName(), "hy2.example.com");
        ASSERT_EQ(Hy2Hello.AlpnCount, 1U);
        EXPECT_EQ(Hy2Hello.AlpnAt(0), "h3");

        // 2. RFC 9369 QUIC v2 Initial -> TUIC (alpn=tuic, sni=tuic.example.com)
        const auto TuicPkt = BuildEncryptedQuicInitial(0x6B3343CFU, DcidV2, "tuic.example.com", {"tuic"});
        Boundary::QuicInitialHello TuicHello;
        ASSERT_TRUE(Boundary::ExtractQuicInitialHello(TuicPkt, TuicHello));
        EXPECT_EQ(TuicHello.Version, 0x6B3343CFU);
        EXPECT_EQ(TuicHello.ServerName(), "tuic.example.com");
        ASSERT_EQ(TuicHello.AlpnCount, 1U);
        EXPECT_EQ(TuicHello.AlpnAt(0), "tuic");

        // 3. 篡改任意密文字节必须被 AEAD 拒绝
        auto Tampered = Hy2Pkt;
        Tampered[Tampered.size() - 5U] ^= std::byte{0xFFU};
        Boundary::QuicInitialHello BadHello;
        EXPECT_FALSE(Boundary::ExtractQuicInitialHello(Tampered, BadHello));

        // 4. 验证同一 UDP 端口上同时挂载 Hysteria2 + TUIC + TrustTunnel H3 三协议零冲突路由
        const auto Gen = std::make_shared<StubGeneration>(Prism::GenerationId{99});
        const auto Use = std::make_shared<Prism::Foundation::GenerationUseState>();
        Contract::RequestMetadata Meta;
        Meta.TaskIdentity.Generation = Gen->Id();
        auto Hy2Factory = std::make_shared<StubQuicFactory>(Contract::QuicRouteHints{"h3", "hy2.example.com", false});
        auto TuicFactory = std::make_shared<StubQuicFactory>(Contract::QuicRouteHints{"tuic", "", false});
        auto TtFactory = std::make_shared<StubQuicFactory>(Contract::QuicRouteHints{"h3", "*.tt.example.com", false});

        const auto Snapshot = std::make_shared<const Contract::QuicIngressBindingSnapshot>(
            Contract::QuicIngressBindingSnapshot::Options{
            Gen, Use, Meta,
            {
                Contract::QuicIngressBindingSnapshot::Binding{"hysteria2", Hy2Factory, Hy2Factory->RouteHints()},
                Contract::QuicIngressBindingSnapshot::Binding{"tuic", TuicFactory, TuicFactory->RouteHints()},
                Contract::QuicIngressBindingSnapshot::Binding{"trusttunnel", TtFactory, TtFactory->RouteHints()},
            }});
        ASSERT_TRUE(Snapshot->IsValid());
        ASSERT_EQ(Snapshot->ListenerCount(), 3U);

        const std::array<std::string_view, 1> AlpnH3 = {"h3"};
        const std::array<std::string_view, 1> AlpnTuic = {"tuic"};

        const auto* SelHy2 = Snapshot->SelectBinding(Hy2Hello.ServerName(), AlpnH3);
        ASSERT_NE(SelHy2, nullptr);
        EXPECT_EQ(SelHy2->Id, "hysteria2");

        const auto* SelTuic = Snapshot->SelectBinding(TuicHello.ServerName(), AlpnTuic);
        ASSERT_NE(SelTuic, nullptr);
        EXPECT_EQ(SelTuic->Id, "tuic");

        const auto* SelTt = Snapshot->SelectBinding("edge.tt.example.com", AlpnH3);
        ASSERT_NE(SelTt, nullptr);
        EXPECT_EQ(SelTt->Id, "trusttunnel");

        // 同端口未匹配的未知 SNI+ALPN 应拒绝而非误路由
        EXPECT_EQ(Snapshot->SelectBinding("unknown.example.com", AlpnH3), nullptr);

        const auto Guard = Prism::Foundation::IngressGuard::Create({.AuthFailureThreshold = 1U});
        Boundary::QuicRegistry Registry({.AdmissionBudget = std::make_shared<Boundary::QuicBudget>(),
            .Ingress = Guard});
        const Boundary::DatagramClassifier Classifier;
        const auto Classification = Classifier.Classify(Hy2Pkt);
        ASSERT_EQ(Hy2Pkt.size(), 1200U);
        ASSERT_EQ(Classification.Kind, Boundary::DatagramKind::Quic);
        const boost::asio::ip::udp::endpoint First(boost::asio::ip::make_address("192.0.2.10"), 50000);
        const auto ShortDatagram = std::span<const std::byte>(Hy2Pkt).first(1199);
        using Boundary::QuicAdmissionDisposition;
        EXPECT_EQ(Registry.Handle({ShortDatagram, First, Classification}, Snapshot),
            QuicAdmissionDisposition::Rejected);
        EXPECT_FALSE(Hy2Factory->Authentication);
        (void)Registry.Handle({Hy2Pkt, First, Classification}, Snapshot);
        ASSERT_TRUE(Hy2Factory->Authentication);
        EXPECT_TRUE(Hy2Factory->Authentication(Prism::Fault::Code::AuthFailed));
        EXPECT_TRUE(Guard->IsBanned(First.address()));

        // 完整但未匹配的 ClientHello 应立即拒收，不得占用暂存槽位。
        const auto UnknownComplete = BuildEncryptedQuicInitial(1U, DcidV1, "unknown.example.com", {"h3"});
        const auto UnknownClass = Classifier.Classify(UnknownComplete);
        const boost::asio::ip::udp::endpoint Owner(boost::asio::ip::make_address("192.0.2.11"), 50000);
        const boost::asio::ip::udp::endpoint Other(boost::asio::ip::make_address("192.0.2.12"), 50000);
        EXPECT_EQ(Registry.Handle({UnknownComplete, Owner, UnknownClass}, Snapshot),
            QuicAdmissionDisposition::Rejected);

        // 真正分片的未完整首包进入暂存，且拒绝非原对端复用同一 DCID。
        const auto FullHello = BuildClientHelloMessage("hy2.example.com", {"h3"}, false, false);
        const auto FragmentPrefix = std::span<const std::uint8_t>(FullHello).first(40U);
        const auto Pending = SealQuicInitialCrypto(1U, DcidV1, FragmentPrefix);
        const auto PendingClass = Classifier.Classify(Pending);
        EXPECT_EQ(Registry.Handle({Pending, Owner, PendingClass}, Snapshot), QuicAdmissionDisposition::Accepted);
        EXPECT_EQ(Registry.Handle({Pending, Other, PendingClass}, Snapshot), QuicAdmissionDisposition::Rejected);
    }

} // namespace
