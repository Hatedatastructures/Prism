/**
 * @file CompositeProp.cpp
 * @brief 协议组合多模式多路复用协商与零拷贝进程内递归代理剥壳属性测试。
 */

#include <Prism/Application/Composition/MuxProvider.hpp>
#include <Prism/Contracts/Ingress/Protocol.hpp>
#include <Prism/Contracts/Plane/DataPlane.hpp>
#include <Prism/Contracts/Plane/StreamFactory.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Host.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Shadowsocks2022.hpp>
#include <Prism/Protocols/Proxy/Socks5/Socks5.hpp>
#include <Prism/Protocols/Proxy/Trojan/Trojan.hpp>
#include <Prism/Protocols/Proxy/Vless/Vless.hpp>
#include <Prism/Runtime/Recognition/FastClassifier.hpp>
#include <Prism/Runtime/Recognition/PeelChain.hpp>
#include <Prism/Runtime/Recognition/Profile/Profile.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Contract = Prism::Contract;
    namespace Recognition = Prism::Recognition;
    namespace Provider = Prism::Composition::Provider;
    namespace Socks5 = Prism::Socks5;
    namespace Vless = Prism::Vless;
    namespace Trojan = Prism::Trojan;
    namespace Ss2022 = Prism::Shadowsocks2022;

    inline constexpr std::array<std::uint8_t, 16> TestPsk{
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
        0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30};
    inline constexpr std::string_view TestTrojanPassword = "prism-composite-secret-2026";
    inline constexpr std::string_view DetourHost = "detour.prism.internal";
    inline constexpr std::uint16_t DetourPort = 443;
    inline constexpr std::string_view FinalHost = "93.184.216.34";
    inline constexpr std::uint16_t FinalPort = 443;
    inline constexpr std::uint64_t FnvOffset = 14695981039346656037ULL;

    [[nodiscard]] auto MakeVlessUuid() -> std::array<std::uint8_t, Vless::UuidLen>
    {
        std::array<std::uint8_t, Vless::UuidLen> Uuid{};
        for (std::size_t Index = 0; Index < Uuid.size(); ++Index)
        {
            Uuid[Index] = static_cast<std::uint8_t>(0x30U + Index);
        }
        return Uuid;
    }

    [[nodiscard]] auto MakeTarget(const std::string_view HostText, const std::uint16_t Port,
        const bool IsIpv4) -> Prism::Network::Target
    {
        Prism::Network::HostEncoding Encoding = Prism::Network::HostEncoding::Domain;
        if (IsIpv4)
        {
            Encoding = Prism::Network::HostEncoding::Ipv4Text;
        }
        auto Decoded = Prism::Network::DecodeHost(Encoding, HostText);
        EXPECT_TRUE(Decoded.has_value());
        Prism::Network::Target Target{};
        if (Decoded)
        {
            Target.Host = std::move(*Decoded);
        }
        Target.Port = Port;
        return Target;
    }

    [[nodiscard]] auto IsDetourTarget(const Prism::Network::Target& Target) noexcept -> bool
    {
        const auto Text = Prism::Network::ToText(Target.Host);
        return Text.View() == DetourHost && Target.Port == DetourPort;
    }

    [[nodiscard]] auto Fnv1aUpdate(std::uint64_t Hash, std::span<const std::byte> Bytes) noexcept
        -> std::uint64_t
    {
        for (const auto Byte : Bytes)
        {
            Hash ^= std::to_integer<std::uint8_t>(Byte);
            Hash *= 1099511628211ULL;
        }
        return Hash;
    }

    template <typename Awaitable>
    auto RunCoro(Net::io_context& Io, Awaitable Coro) -> void
    {
        std::exception_ptr Error;
        Net::co_spawn(Io, std::move(Coro),
            [&Error, &Io](std::exception_ptr Caught) -> void
            {
                Error = Caught;
                Io.stop();
            });
        Io.run();
        if (Error)
        {
            std::rethrow_exception(Error);
        }
    }

    struct BulkStats final
    {
        std::size_t Bytes{0};
        std::uint64_t Hash{FnvOffset};
        double ThroughputMiBs{0.0};
    };

    [[nodiscard]] auto ReceiveBulk(Prism::SharedIoTransport Stream, const std::size_t TotalBytes,
        const std::size_t ChunkSize) -> Net::awaitable<BulkStats>
    {
        BulkStats Stats{};
        std::vector<std::byte> Buf(ChunkSize);
        const auto Start = std::chrono::steady_clock::now();
        while (Stats.Bytes < TotalBytes)
        {
            const auto Want = std::min(ChunkSize, TotalBytes - Stats.Bytes);
            const auto ReadRes = co_await Stream->ReadSome(std::span<std::byte>(Buf.data(), Want));
            if (ReadRes.Failure.Failed() || ReadRes.Bytes == 0)
            {
                break;
            }
            Stats.Hash = Fnv1aUpdate(Stats.Hash, std::span<const std::byte>(Buf.data(), ReadRes.Bytes));
            Stats.Bytes += ReadRes.Bytes;
        }
        const auto End = std::chrono::steady_clock::now();
        const double Sec = std::chrono::duration<double>(End - Start).count();
        if (Sec > 0.0)
        {
            Stats.ThroughputMiBs = (static_cast<double>(Stats.Bytes) / (1024.0 * 1024.0)) / Sec;
        }
        co_return Stats;
    }

    [[nodiscard]] auto SendBulk(Prism::SharedIoTransport Stream, const std::size_t TotalBytes,
        const std::size_t ChunkSize, const std::uint8_t Seed) -> Net::awaitable<std::uint64_t>
    {
        std::vector<std::byte> Payload(ChunkSize);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
        {
            Payload[Index] = static_cast<std::byte>((Index * Seed + 7U) & 0xFFU);
        }
        std::uint64_t Hash = FnvOffset;
        std::size_t Sent = 0;
        while (Sent < TotalBytes)
        {
            const auto WriteLen = std::min(ChunkSize, TotalBytes - Sent);
            const auto View = std::span<const std::byte>(Payload.data(), WriteLen);
            const auto WriteRes = co_await Stream->WriteExact(View);
            EXPECT_FALSE(WriteRes.Failure.Failed());
            if (WriteRes.Failure.Failed())
            {
                break;
            }
            Hash = Fnv1aUpdate(Hash, View);
            Sent += WriteLen;
        }
        co_return Hash;
    }

    /** @brief 记录严格逆序排空顺序的间谍退休 owner。 */
    class SpyRetirementOwner final : public Contract::Ingress::SessionRetirementOwner
    {
    public:
        SpyRetirementOwner(std::string Tag, std::shared_ptr<std::vector<std::string>> DrainLog)
            : Tag_(std::move(Tag)), DrainLog_(std::move(DrainLog))
        {
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            if (DrainLog_)
            {
                DrainLog_->push_back(Tag_);
            }
            Retired_ = true;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        [[nodiscard]] auto IsRetired() const noexcept -> bool override
        {
            return Retired_;
        }

    private:
        std::string Tag_;
        std::shared_ptr<std::vector<std::string>> DrainLog_;
        bool Retired_{false};
    };

    /** @brief 通用真实协议入站测试工厂。 */
    class Ss2022TestFactory final : public Contract::StreamFactory
    {
    public:
        Ss2022TestFactory(Ss2022::ServerConfig Config, std::string SpyTag,
            std::shared_ptr<std::vector<std::string>> DrainLog)
            : Config_(std::move(Config)), SpyTag_(std::move(SpyTag)), DrainLog_(std::move(DrainLog))
        {
        }

        [[nodiscard]] auto Accept(Contract::StreamAcceptInput Input)
            -> Net::awaitable<Contract::AcceptOutcome> override
        {
            auto Accepted = co_await Ss2022::Accept(std::move(Input.Inbound), Config_);
            if (!Accepted)
            {
                co_return std::unexpected(Accepted.error());
            }
            Contract::ProtocolDataPlane Plane{};
            Plane.Protocol = Contract::ProtocolType::Shadowsocks;
            Plane.Root = Contract::StreamDataPlane{std::move(Accepted->Connection), {}, {}};
            const bool IsIpv4 = Accepted->Request.dst.Type == Ss2022::AddressType::Ipv4;
            Plane.Target = MakeTarget(Accepted->Request.dst.Host, Accepted->Request.dst.Port, IsIpv4);
            Plane.ProtocolAuthenticated = true;
            if (!SpyTag_.empty())
            {
                Plane.AdmissionOwner = std::make_shared<SpyRetirementOwner>(SpyTag_, DrainLog_);
            }
            co_return Plane;
        }

        [[nodiscard]] auto Name() const -> std::string_view override
        {
            return "shadowsocks2022";
        }

    private:
        Ss2022::ServerConfig Config_;
        std::string SpyTag_;
        std::shared_ptr<std::vector<std::string>> DrainLog_;
    };

    class TrojanTestFactory final : public Contract::StreamFactory
    {
    public:
        TrojanTestFactory(Trojan::ServerConfig Config, std::string SpyTag,
            std::shared_ptr<std::vector<std::string>> DrainLog)
            : Config_(std::move(Config)), SpyTag_(std::move(SpyTag)), DrainLog_(std::move(DrainLog))
        {
        }

        [[nodiscard]] auto Accept(Contract::StreamAcceptInput Input)
            -> Net::awaitable<Contract::AcceptOutcome> override
        {
            auto Accepted = co_await Trojan::Accept(std::move(Input.Inbound), Config_);
            if (!Accepted)
            {
                co_return std::unexpected(Accepted.error());
            }
            Contract::ProtocolDataPlane Plane{};
            Plane.Protocol = Contract::ProtocolType::Trojan;
            Plane.Root = Contract::StreamDataPlane{std::move(Accepted->Connection), {}, {}};
            const bool IsIpv4 = Accepted->Request.Target.Type == Trojan::AddressType::Ipv4;
            Plane.Target = MakeTarget(Accepted->Request.Target.Host, Accepted->Request.Target.Port, IsIpv4);
            Plane.ProtocolAuthenticated = true;
            if (!SpyTag_.empty())
            {
                Plane.AdmissionOwner = std::make_shared<SpyRetirementOwner>(SpyTag_, DrainLog_);
            }
            co_return Plane;
        }

        [[nodiscard]] auto Name() const -> std::string_view override
        {
            return "trojan";
        }

    private:
        Trojan::ServerConfig Config_;
        std::string SpyTag_;
        std::shared_ptr<std::vector<std::string>> DrainLog_;
    };

    class VlessTestFactory final : public Contract::StreamFactory
    {
    public:
        VlessTestFactory(Vless::ServerConfig Config, std::string SpyTag,
            std::shared_ptr<std::vector<std::string>> DrainLog)
            : Config_(std::move(Config)), SpyTag_(std::move(SpyTag)), DrainLog_(std::move(DrainLog))
        {
        }

        [[nodiscard]] auto Accept(Contract::StreamAcceptInput Input)
            -> Net::awaitable<Contract::AcceptOutcome> override
        {
            auto Accepted = co_await Vless::Accept(std::move(Input.Inbound), Config_);
            if (!Accepted)
            {
                co_return std::unexpected(Accepted.error());
            }
            Contract::ProtocolDataPlane Plane{};
            Plane.Protocol = Contract::ProtocolType::Vless;
            Plane.Root = Contract::StreamDataPlane{std::move(Accepted->Connection), {}, {}};
            const bool IsIpv4 = Accepted->Request.Target.Type == Vless::AddressType::Ipv4;
            Plane.Target = MakeTarget(Accepted->Request.Target.Host, Accepted->Request.Target.Port, IsIpv4);
            Plane.ProtocolAuthenticated = true;
            if (!SpyTag_.empty())
            {
                Plane.AdmissionOwner = std::make_shared<SpyRetirementOwner>(SpyTag_, DrainLog_);
            }
            co_return Plane;
        }

        [[nodiscard]] auto Name() const -> std::string_view override
        {
            return "vless";
        }

    private:
        Vless::ServerConfig Config_;
        std::string SpyTag_;
        std::shared_ptr<std::vector<std::string>> DrainLog_;
    };

    class Socks5TestFactory final : public Contract::StreamFactory
    {
    public:
        Socks5TestFactory(Socks5::ServerConfig Config, std::string SpyTag,
            std::shared_ptr<std::vector<std::string>> DrainLog)
            : Config_(std::move(Config)), SpyTag_(std::move(SpyTag)), DrainLog_(std::move(DrainLog))
        {
        }

        [[nodiscard]] auto Accept(Contract::StreamAcceptInput Input)
            -> Net::awaitable<Contract::AcceptOutcome> override
        {
            auto Accepted = co_await Socks5::Accept(std::move(Input.Inbound), Config_);
            if (!Accepted)
            {
                co_return std::unexpected(Accepted.error());
            }
            Contract::ProtocolDataPlane Plane{};
            Plane.Protocol = Contract::ProtocolType::Socks5;
            Plane.Root = Contract::StreamDataPlane{std::move(Accepted->Connection), {}, {}};
            const bool IsIpv4 = Accepted->RequestValue.Target.Type == Socks5::AddressType::Ipv4;
            Plane.Target =
                MakeTarget(Accepted->RequestValue.Target.Host, Accepted->RequestValue.Target.Port, IsIpv4);
            if (Config_.DeferConnectReply)
            {
                auto Trace = Input.Metadata.Trace;
                Plane.PostDial = [Trace](Prism::SharedIoTransport Carrier, Prism::Fault::Failure Status)
                    -> Net::awaitable<Prism::Fault::Failure>
                {
                    co_return co_await Socks5::SendConnectDeferredReply(std::move(Carrier), Trace, Status);
                };
            }
            if (!SpyTag_.empty())
            {
                Plane.AdmissionOwner = std::make_shared<SpyRetirementOwner>(SpyTag_, DrainLog_);
            }
            co_return Plane;
        }

        [[nodiscard]] auto Name() const -> std::string_view override
        {
            return "socks5";
        }

    private:
        Socks5::ServerConfig Config_;
        std::string SpyTag_;
        std::shared_ptr<std::vector<std::string>> DrainLog_;
    };

    /** @brief 构造包含真实密码学验证的全协议内层 FastClassifier Profile。 */
    [[nodiscard]] auto BuildInnerAllProtocolProfile() -> Recognition::SharedProfile
    {
        const auto VlessUuid = MakeVlessUuid();
        auto PassthroughCommit = [](Recognition::CommitContext Ctx)
            -> Net::awaitable<Recognition::CommitResult>
        {
            Recognition::CommitResult Result;
            Result.Candidate = Ctx.Candidate;
            Result.Status = Recognition::RecognitionStatus::Accepted;
            Result.Transport = std::move(Ctx.Inbound);
            co_return Result;
        };

        Recognition::ProfileSpec Spec;
        Spec.Mode = Recognition::RecognitionMode::MixedTrial;
        Spec.Budget.MaxProbeBytes = 4096;
        Spec.Budget.MaxCryptoTrials = 8;

        {
            Recognition::CandidateSpec C;
            C.Id = 0;
            C.Name = "socks5-in";
            C.Protocol = Contract::ProtocolType::Socks5;
            C.Kind = Recognition::CandidateKind::Cleartext;
            C.MinimumBytes = 3;
            C.FirstBytes = {0x05U};
            C.RequiresAuthentication = true;
            C.InspectSatisfiesPrepare = true;
            C.Inspect = [](const Recognition::ProbeSnapshot& S)
            {
                return Recognition::MatchSocks5GreetingFast(S.Data());
            };
            C.Prepare = [](Recognition::PrepareContext Ctx) -> Net::awaitable<Recognition::PrepareResult>
            {
                Recognition::PrepareResult R;
                R.Candidate = Ctx.Candidate;
                R.Status = Recognition::RecognitionStatus::Accepted;
                co_return R;
            };
            C.Commit = PassthroughCommit;
            Spec.Candidates.push_back(std::move(C));
        }

        {
            Recognition::CandidateSpec C;
            C.Id = 1;
            C.Name = "http-in";
            C.Protocol = Contract::ProtocolType::Http;
            C.Kind = Recognition::CandidateKind::Cleartext;
            C.MinimumBytes = 4;
            C.FirstBytes = {'C', 'G', 'P', 'H', 'O', 'T', 'D'};
            C.RequiresAuthentication = true;
            C.InspectSatisfiesPrepare = true;
            C.Inspect = [](const Recognition::ProbeSnapshot& S)
            {
                return Recognition::MatchHttpPrefixFast(S.Data());
            };
            C.Prepare = [](Recognition::PrepareContext Ctx) -> Net::awaitable<Recognition::PrepareResult>
            {
                Recognition::PrepareResult R;
                R.Candidate = Ctx.Candidate;
                R.Status = Recognition::RecognitionStatus::Accepted;
                co_return R;
            };
            C.Commit = PassthroughCommit;
            Spec.Candidates.push_back(std::move(C));
        }

        {
            Recognition::CandidateSpec C;
            C.Id = 2;
            C.Name = "vless-in";
            C.Protocol = Contract::ProtocolType::Vless;
            C.Kind = Recognition::CandidateKind::Cleartext;
            C.MinimumBytes = 19;
            C.FirstBytes = {0x00U};
            C.RequiresAuthentication = true;
            C.Inspect = [](const Recognition::ProbeSnapshot& S)
            {
                const auto D = S.Data();
                if (D.empty())
                {
                    return Recognition::MatchState::NeedMore;
                }
                if (std::to_integer<std::uint8_t>(D[0]) != 0x00U)
                {
                    return Recognition::MatchState::Rejected;
                }
                if (D.size() < 19U)
                {
                    return Recognition::MatchState::NeedMore;
                }
                return Recognition::MatchState::Structural;
            };
            C.SyncPrepare = [VlessUuid](const Recognition::PrepareContext& Ctx)
            {
                Recognition::PrepareResult R;
                R.Candidate = Ctx.Candidate;
                const auto D = Ctx.Snapshot.Data();
                if (D.size() >= 19U && std::memcmp(D.data() + 1U, VlessUuid.data(), 16U) == 0)
                {
                    R.Status = Recognition::RecognitionStatus::Accepted;
                }
                return R;
            };
            C.Prepare = [Sync = C.SyncPrepare](Recognition::PrepareContext Ctx)
                -> Net::awaitable<Recognition::PrepareResult> { co_return Sync(Ctx); };
            C.Commit = PassthroughCommit;
            Spec.Candidates.push_back(std::move(C));
        }

        {
            Recognition::CandidateSpec C;
            C.Id = 3;
            C.Name = "trojan-in";
            C.Protocol = Contract::ProtocolType::Trojan;
            C.Kind = Recognition::CandidateKind::Opaque;
            C.RequiresAuthentication = true;
            C.Fallback = true;
            C.MinimumBytes = 58;
            C.InspectSatisfiesPrepare = true;
            C.Inspect = [](const Recognition::ProbeSnapshot& S)
            {
                return Recognition::MatchTrojanHex56CrLfFast(S.Data());
            };
            C.Prepare = [](Recognition::PrepareContext Ctx) -> Net::awaitable<Recognition::PrepareResult>
            {
                Recognition::PrepareResult R;
                R.Candidate = Ctx.Candidate;
                R.Status = Recognition::RecognitionStatus::Accepted;
                co_return R;
            };
            C.Commit = PassthroughCommit;
            Spec.Candidates.push_back(std::move(C));
        }

        {
            Recognition::CandidateSpec C;
            C.Id = 4;
            C.Name = "ss2022-in";
            C.Protocol = Contract::ProtocolType::Shadowsocks;
            C.Kind = Recognition::CandidateKind::Opaque;
            C.RequiresAuthentication = true;
            C.Fallback = true;
            C.MinimumBytes = 43;
            C.Inspect = [](const Recognition::ProbeSnapshot& S)
            {
                if (S.Data().size() < 43U)
                {
                    return Recognition::MatchState::NeedMore;
                }
                return Recognition::MatchState::Structural;
            };
            C.SyncPrepare = [](const Recognition::PrepareContext& Ctx)
            {
                Recognition::PrepareResult R;
                R.Candidate = Ctx.Candidate;
                const auto D = Ctx.Snapshot.Data();
                Ss2022::Parser ProbeParser(TestPsk);
                std::error_code ParseEc;
                (void)ProbeParser.Put(Net::buffer(D.data(), D.size()), ParseEc);
                if (!ParseEc && ProbeParser.IsDone())
                {
                    R.Status = Recognition::RecognitionStatus::Accepted;
                }
                else if (ParseEc == Prism::make_error_code(Prism::Error::NeedMore))
                {
                    R.NeedMore = true;
                }
                return R;
            };
            C.Prepare = [Sync = C.SyncPrepare](Recognition::PrepareContext Ctx)
                -> Net::awaitable<Recognition::PrepareResult> { co_return Sync(Ctx); };
            C.Commit = PassthroughCommit;
            Spec.Candidates.push_back(std::move(C));
        }

        auto Compiled = Recognition::Profile::Compile(std::move(Spec));
        EXPECT_TRUE(Compiled.has_value());
        if (!Compiled)
        {
            return {};
        }
        return *Compiled;
    }

    TEST(CompositePropertyTest, MuxProviderMultiModeNegotiatesAuto)
    {
        Contract::ProtocolConfig VlessCfg{};
        VlessCfg.Builtin = "vless";

        Contract::ProtocolBindingConfiguration Binding{};
        Binding.MuxModes = {"Smux"};
        EXPECT_EQ(Provider::ConfiguredMuxMode(VlessCfg, Binding), Prism::Mux::Mode::Smux);

        Binding.MuxModes = {"Yamux"};
        EXPECT_EQ(Provider::ConfiguredMuxMode(VlessCfg, Binding), Prism::Mux::Mode::Yamux);

        Binding.MuxModes = {"H2Mux"};
        EXPECT_EQ(Provider::ConfiguredMuxMode(VlessCfg, Binding), Prism::Mux::Mode::H2Mux);

        Binding.MuxModes = {"H2Mux", "H2Mux"};
        EXPECT_EQ(Provider::ConfiguredMuxMode(VlessCfg, Binding), Prism::Mux::Mode::H2Mux);

        Binding.MuxModes = {"Smux", "Yamux", "H2Mux"};
        EXPECT_EQ(Provider::ConfiguredMuxMode(VlessCfg, Binding), Prism::Mux::Mode::Auto);

        Binding.MuxModes = {"Smux", "H2Mux"};
        EXPECT_EQ(Provider::ConfiguredMuxMode(VlessCfg, Binding), Prism::Mux::Mode::Auto);

        Contract::ProtocolConfig AnytlsCfg{};
        AnytlsCfg.Builtin = "anytls";
        EXPECT_FALSE(Provider::ConfiguredMuxMode(AnytlsCfg, Binding).has_value());
    }

    TEST(CompositePropertyTest, PeelChainTwoLayerSs2022OverTrojanZeroSocketThroughputAndRetirement)
    {
        Net::io_context Io;
        auto Bytes = std::make_shared<Prism::Memory::BytePool>();
        auto InnerProfile = BuildInnerAllProtocolProfile();
        ASSERT_TRUE(InnerProfile);
        auto DrainLog = std::make_shared<std::vector<std::string>>();

        Ss2022::ServerConfig SsServerCfg{TestPsk};
        Trojan::ServerConfig TrojanServerCfg{std::string(TestTrojanPassword)};
        auto SsFactory = std::make_shared<Ss2022TestFactory>(SsServerCfg, "outer-ss2022", DrainLog);
        auto TrojanFactory = std::make_shared<TrojanTestFactory>(TrojanServerCfg, "inner-trojan", DrainLog);

        Recognition::PeelPolicy Policy{};
        Policy.InnerProfile = InnerProfile;
        Policy.Bytes = Bytes;
        Policy.MaxDepth = 4;
        Policy.ShouldPeel = [](const Contract::ProtocolDataPlane& Plane, const std::uint8_t) -> bool
        {
            return IsDetourTarget(Plane.Target);
        };
        Policy.ResolveFactory = [TrojanFactory](const Recognition::RecognizeResult& Rec)
            -> std::shared_ptr<Contract::StreamFactory>
        {
            if (Rec.detected == Contract::ProtocolType::Trojan)
            {
                return TrojanFactory;
            }
            return {};
        };

        auto [ClientMem, ServerMem] = Prism::MakeMemoryPair(Io.get_executor());
        auto ClientTransport = std::make_shared<Prism::MemStream>(std::move(ClientMem));
        auto ServerTransport = std::make_shared<Prism::MemStream>(std::move(ServerMem));

        constexpr std::size_t TotalBytes = 4U * 1024U * 1024U;
        constexpr std::size_t ChunkSize = 32U * 1024U;
        BulkStats ServerStats{};
        std::uint64_t ClientHash = FnvOffset;
        double PeelMicros = 0.0;
        bool ServerOk = false;

        auto ServerDone =
            std::make_shared<Net::experimental::channel<void(boost::system::error_code, bool)>>(
                Io.get_executor(), 1);

        Net::co_spawn(
            Io,
            [&, ServerTransport, ServerDone]() -> Net::awaitable<void>
            {
                auto OuterAccepted = co_await SsFactory->Accept(
                    Contract::StreamAcceptInput{ServerTransport, {}, Bytes, {}, {}});
                EXPECT_TRUE(OuterAccepted.has_value());
                if (!OuterAccepted)
                {
                    (void)ServerDone->try_send(boost::system::error_code{}, false);
                    co_return;
                }

                Recognition::PeelChain Chain(Policy);
                const auto PeelStart = std::chrono::steady_clock::now();
                auto Peeled = co_await Chain.Peel(std::move(*OuterAccepted), {});
                const auto PeelEnd = std::chrono::steady_clock::now();
                PeelMicros = std::chrono::duration<double, std::micro>(PeelEnd - PeelStart).count();

                EXPECT_TRUE(Peeled.has_value());
                if (!Peeled)
                {
                    (void)ServerDone->try_send(boost::system::error_code{}, false);
                    co_return;
                }

                EXPECT_EQ(Peeled->Depth, 1U);
                EXPECT_EQ(Peeled->OuterLayers.size(), 1U);
                if (!Peeled->OuterLayers.empty())
                {
                    EXPECT_EQ(Peeled->OuterLayers[0].Protocol, Contract::ProtocolType::Shadowsocks);
                }
                EXPECT_EQ(Peeled->Plane.Protocol, Contract::ProtocolType::Trojan);
                const auto TargetText = Prism::Network::ToText(Peeled->Plane.Target.Host);
                EXPECT_EQ(TargetText.View(), FinalHost);
                EXPECT_EQ(Peeled->Plane.Target.Port, FinalPort);

                auto InnerStream = Peeled->Plane.Transport();
                ServerStats = co_await ReceiveBulk(InnerStream, TotalBytes, ChunkSize);
                EXPECT_EQ(ServerStats.Bytes, TotalBytes);

                (void)InnerStream->Close();
                (void)co_await InnerStream->AwaitCloseDispatch();
                EXPECT_TRUE(Peeled->Plane.AdmissionOwner != nullptr);
                if (Peeled->Plane.AdmissionOwner != nullptr)
                {
                    const auto DrainRes = co_await Peeled->Plane.AdmissionOwner->Drain();
                    EXPECT_TRUE(DrainRes.has_value());
                    EXPECT_TRUE(Peeled->Plane.AdmissionOwner->IsRetired());
                }

                ServerOk = (ServerStats.Bytes == TotalBytes);
                (void)ServerDone->try_send(boost::system::error_code{}, ServerOk);
            },
            Net::detached);

        RunCoro(Io, [&]() -> Net::awaitable<void>
        {
            Ss2022::ClientConfig SsClientCfg{TestPsk};
            Ss2022::Address SsTarget{Ss2022::AddressType::Domain, std::string(DetourHost), DetourPort};
            auto OuterConn = co_await Ss2022::Connect(ClientTransport, SsClientCfg, SsTarget);
            EXPECT_TRUE(OuterConn.has_value());
            if (!OuterConn)
            {
                co_return;
            }

            Trojan::ClientConfig TrojanClientCfg{std::string(TestTrojanPassword)};
            Trojan::Address TrojanTarget{Trojan::AddressType::Ipv4, std::string(FinalHost), FinalPort};
            auto InnerConn = co_await Trojan::Connect(
                Trojan::ConnectParameters{*OuterConn, TrojanClientCfg, TrojanTarget});
            EXPECT_TRUE(InnerConn.has_value());
            if (!InnerConn)
            {
                co_return;
            }

            ClientHash = co_await SendBulk(*InnerConn, TotalBytes, ChunkSize, 31U);
            (void)(*InnerConn)->Close();
            (void)co_await (*InnerConn)->AwaitCloseDispatch();
            (void)co_await ServerDone->async_receive(Net::use_awaitable);
        }());

        EXPECT_TRUE(ServerOk);
        EXPECT_EQ(ServerStats.Hash, ClientHash);
        ASSERT_EQ(DrainLog->size(), 2U);
        EXPECT_EQ((*DrainLog)[0], "inner-trojan");
        EXPECT_EQ((*DrainLog)[1], "outer-ss2022");
        std::printf("[PeelChain 2-Layer SS2022->Trojan] peel=%.1f us  bulk_4MiB=%.1f MiB/s\n",
            PeelMicros, ServerStats.ThroughputMiBs);
    }

    TEST(CompositePropertyTest, PeelChainThreeLayerSocks5VlessSs2022PostDialAndLifoDrain)
    {
        Net::io_context Io;
        auto Bytes = std::make_shared<Prism::Memory::BytePool>();
        auto InnerProfile = BuildInnerAllProtocolProfile();
        ASSERT_TRUE(InnerProfile);
        auto DrainLog = std::make_shared<std::vector<std::string>>();

        Socks5::ServerConfig SocksCfg{};
        SocksCfg.DeferConnectReply = true;
        Vless::ServerConfig VlessCfg{};
        VlessCfg.uuid = MakeVlessUuid();
        Ss2022::ServerConfig SsCfg{TestPsk};

        auto SocksFactory = std::make_shared<Socks5TestFactory>(SocksCfg, "layer0-socks5", DrainLog);
        auto VlessFactory = std::make_shared<VlessTestFactory>(VlessCfg, "layer1-vless", DrainLog);
        auto SsFactory = std::make_shared<Ss2022TestFactory>(SsCfg, "layer2-ss2022", DrainLog);

        Recognition::PeelPolicy Policy{};
        Policy.InnerProfile = InnerProfile;
        Policy.Bytes = Bytes;
        Policy.MaxDepth = 4;
        Policy.ShouldPeel = [](const Contract::ProtocolDataPlane& Plane, const std::uint8_t) -> bool
        {
            return IsDetourTarget(Plane.Target);
        };
        Policy.ResolveFactory = [VlessFactory, SsFactory](const Recognition::RecognizeResult& Rec)
            -> std::shared_ptr<Contract::StreamFactory>
        {
            if (Rec.detected == Contract::ProtocolType::Vless)
            {
                return VlessFactory;
            }
            if (Rec.detected == Contract::ProtocolType::Shadowsocks)
            {
                return SsFactory;
            }
            return {};
        };

        auto [ClientMem, ServerMem] = Prism::MakeMemoryPair(Io.get_executor());
        auto ClientTransport = std::make_shared<Prism::MemStream>(std::move(ClientMem));
        auto ServerTransport = std::make_shared<Prism::MemStream>(std::move(ServerMem));

        constexpr std::size_t TotalBytes = 4U * 1024U * 1024U;
        constexpr std::size_t ChunkSize = 32U * 1024U;
        BulkStats ServerStats{};
        std::uint64_t ClientHash = FnvOffset;
        double PeelMicros = 0.0;
        bool ServerOk = false;

        auto ServerDone =
            std::make_shared<Net::experimental::channel<void(boost::system::error_code, bool)>>(
                Io.get_executor(), 1);

        Net::co_spawn(
            Io,
            [&, ServerTransport, ServerDone]() -> Net::awaitable<void>
            {
                auto Layer0 = co_await SocksFactory->Accept(
                    Contract::StreamAcceptInput{ServerTransport, {}, Bytes, {}, {}});
                EXPECT_TRUE(Layer0.has_value());
                if (!Layer0)
                {
                    (void)ServerDone->try_send(boost::system::error_code{}, false);
                    co_return;
                }

                Recognition::PeelChain Chain(Policy);
                const auto PeelStart = std::chrono::steady_clock::now();
                auto Peeled = co_await Chain.Peel(std::move(*Layer0), {});
                const auto PeelEnd = std::chrono::steady_clock::now();
                PeelMicros = std::chrono::duration<double, std::micro>(PeelEnd - PeelStart).count();

                EXPECT_TRUE(Peeled.has_value());
                if (!Peeled)
                {
                    (void)ServerDone->try_send(boost::system::error_code{}, false);
                    co_return;
                }

                EXPECT_EQ(Peeled->Depth, 2U);
                EXPECT_EQ(Peeled->OuterLayers.size(), 2U);
                if (Peeled->OuterLayers.size() == 2U)
                {
                    EXPECT_EQ(Peeled->OuterLayers[0].Protocol, Contract::ProtocolType::Socks5);
                    EXPECT_EQ(Peeled->OuterLayers[1].Protocol, Contract::ProtocolType::Vless);
                }
                EXPECT_EQ(Peeled->Plane.Protocol, Contract::ProtocolType::Shadowsocks);
                const auto TargetText = Prism::Network::ToText(Peeled->Plane.Target.Host);
                EXPECT_EQ(TargetText.View(), FinalHost);
                EXPECT_EQ(Peeled->Plane.Target.Port, FinalPort);

                auto InnerStream = Peeled->Plane.Transport();
                ServerStats = co_await ReceiveBulk(InnerStream, TotalBytes, ChunkSize);
                EXPECT_EQ(ServerStats.Bytes, TotalBytes);

                (void)InnerStream->Close();
                (void)co_await InnerStream->AwaitCloseDispatch();
                EXPECT_TRUE(Peeled->Plane.AdmissionOwner != nullptr);
                if (Peeled->Plane.AdmissionOwner != nullptr)
                {
                    const auto DrainRes = co_await Peeled->Plane.AdmissionOwner->Drain();
                    EXPECT_TRUE(DrainRes.has_value());
                    EXPECT_TRUE(Peeled->Plane.AdmissionOwner->IsRetired());
                }

                ServerOk = (ServerStats.Bytes == TotalBytes);
                (void)ServerDone->try_send(boost::system::error_code{}, ServerOk);
            },
            Net::detached);

        RunCoro(Io, [&]() -> Net::awaitable<void>
        {
            Socks5::ClientConfig SocksClientCfg{};
            Socks5::Address SocksTarget{Socks5::AddressType::Domain, std::string(DetourHost), DetourPort};
            auto Layer0Conn = co_await Socks5::Connect(
                Socks5::ConnectParameters{ClientTransport, SocksClientCfg, SocksTarget});
            EXPECT_TRUE(Layer0Conn.has_value());
            if (!Layer0Conn)
            {
                co_return;
            }

            Vless::ClientConfig VlessClientCfg{MakeVlessUuid()};
            Vless::Address VlessTarget{Vless::AddressType::Domain, std::string(DetourHost), DetourPort};
            auto Layer1Conn = co_await Vless::Connect(
                Vless::ConnectParameters{*Layer0Conn, VlessClientCfg, VlessTarget});
            EXPECT_TRUE(Layer1Conn.has_value());
            if (!Layer1Conn)
            {
                co_return;
            }

            Ss2022::ClientConfig SsClientCfg{TestPsk};
            Ss2022::Address SsTarget{Ss2022::AddressType::Ipv4, std::string(FinalHost), FinalPort};
            auto Layer2Conn = co_await Ss2022::Connect(*Layer1Conn, SsClientCfg, SsTarget);
            EXPECT_TRUE(Layer2Conn.has_value());
            if (!Layer2Conn)
            {
                co_return;
            }

            ClientHash = co_await SendBulk(*Layer2Conn, TotalBytes, ChunkSize, 17U);
            (void)(*Layer2Conn)->Close();
            (void)co_await (*Layer2Conn)->AwaitCloseDispatch();
            (void)co_await ServerDone->async_receive(Net::use_awaitable);
        }());

        EXPECT_TRUE(ServerOk);
        EXPECT_EQ(ServerStats.Hash, ClientHash);
        ASSERT_EQ(DrainLog->size(), 3U);
        EXPECT_EQ((*DrainLog)[0], "layer2-ss2022");
        EXPECT_EQ((*DrainLog)[1], "layer1-vless");
        EXPECT_EQ((*DrainLog)[2], "layer0-socks5");
        std::printf("[PeelChain 3-Layer SOCKS5->VLESS->SS2022] peel=%.1f us  bulk_4MiB=%.1f MiB/s\n",
            PeelMicros, ServerStats.ThroughputMiBs);
    }

    TEST(CompositePropertyTest, PeelChainCycleGuardAndInnerAuthFailureRetireAllOuterLayers)
    {
        Net::io_context Io;
        auto Bytes = std::make_shared<Prism::Memory::BytePool>();
        auto InnerProfile = BuildInnerAllProtocolProfile();
        ASSERT_TRUE(InnerProfile);

        // Case 1: MaxDepth=1 hit by 2-layer detour -> deterministic ProtocolError + reverse drain
        {
            auto DrainLog = std::make_shared<std::vector<std::string>>();
            auto [ClientMem, ServerMem] = Prism::MakeMemoryPair(Io.get_executor());
            auto ClientTransport = std::make_shared<Prism::MemStream>(std::move(ClientMem));
            auto ServerTransport = std::make_shared<Prism::MemStream>(std::move(ServerMem));

            Vless::ServerConfig VlessCfg{};
            VlessCfg.uuid = MakeVlessUuid();
            auto VlessFactory = std::make_shared<VlessTestFactory>(VlessCfg, "cycle-vless-1", DrainLog);

            Recognition::PeelPolicy Policy{};
            Policy.InnerProfile = InnerProfile;
            Policy.Bytes = Bytes;
            Policy.MaxDepth = 1;
            Policy.ShouldPeel = [](const Contract::ProtocolDataPlane&, const std::uint8_t) -> bool
            {
                return true;
            };
            Policy.ResolveFactory = [VlessFactory](const Recognition::RecognizeResult&)
                -> std::shared_ptr<Contract::StreamFactory>
            {
                return VlessFactory;
            };

            auto ServerDone =
                std::make_shared<Net::experimental::channel<void(boost::system::error_code, bool)>>(
                    Io.get_executor(), 1);

            Net::co_spawn(
                Io,
                [&, ServerTransport, ServerDone]() -> Net::awaitable<void>
                {
                    Contract::ProtocolDataPlane Initial{};
                    Initial.Protocol = Contract::ProtocolType::Vless;
                    Initial.Root = Contract::StreamDataPlane{ServerTransport, {}, {}};
                    Initial.Target = MakeTarget(DetourHost, DetourPort, false);
                    Initial.AdmissionOwner = std::make_shared<SpyRetirementOwner>("cycle-outer-0", DrainLog);

                    Recognition::PeelChain Chain(Policy);
                    auto Res = co_await Chain.Peel(std::move(Initial), {});
                    EXPECT_FALSE(Res.has_value());
                    if (!Res)
                    {
                        EXPECT_EQ(Res.error().Code, Prism::Fault::Code::ProtocolError);
                    }
                    (void)ServerDone->try_send(boost::system::error_code{}, !Res.has_value());
                },
                Net::detached);

            Io.restart();
            RunCoro(Io, [&]() -> Net::awaitable<void>
            {
                Vless::ClientConfig VlessClientCfg{MakeVlessUuid()};
                Vless::Address VlessTarget{Vless::AddressType::Domain, std::string(DetourHost), DetourPort};
                auto Conn = co_await Vless::Connect(
                    Vless::ConnectParameters{ClientTransport, VlessClientCfg, VlessTarget});
                if (Conn)
                {
                    (void)(*Conn)->Close();
                }
                (void)co_await ServerDone->async_receive(Net::use_awaitable);
            }());

            ASSERT_EQ(DrainLog->size(), 2U);
            EXPECT_EQ((*DrainLog)[0], "cycle-vless-1");
            EXPECT_EQ((*DrainLog)[1], "cycle-outer-0");
        }

        // Case 2: Wrong inner Trojan password inside valid outer SS2022 -> auth failure + outer drained
        {
            auto DrainLog = std::make_shared<std::vector<std::string>>();
            auto [ClientMem, ServerMem] = Prism::MakeMemoryPair(Io.get_executor());
            auto ClientTransport = std::make_shared<Prism::MemStream>(std::move(ClientMem));
            auto ServerTransport = std::make_shared<Prism::MemStream>(std::move(ServerMem));

            Ss2022::ServerConfig SsCfg{TestPsk};
            Trojan::ServerConfig TrojanCfg{std::string(TestTrojanPassword)};
            auto SsFactory = std::make_shared<Ss2022TestFactory>(SsCfg, "authfail-outer-ss2022", DrainLog);
            auto TrojanFactory = std::make_shared<TrojanTestFactory>(TrojanCfg, "authfail-inner-trojan", DrainLog);

            Recognition::PeelPolicy Policy{};
            Policy.InnerProfile = InnerProfile;
            Policy.Bytes = Bytes;
            Policy.MaxDepth = 4;
            Policy.ShouldPeel = [](const Contract::ProtocolDataPlane& Plane, const std::uint8_t) -> bool
            {
                return IsDetourTarget(Plane.Target);
            };
            Policy.ResolveFactory = [TrojanFactory](const Recognition::RecognizeResult& Rec)
                -> std::shared_ptr<Contract::StreamFactory>
            {
                if (Rec.detected == Contract::ProtocolType::Trojan)
                {
                    return TrojanFactory;
                }
                return {};
            };

            auto ServerDone =
                std::make_shared<Net::experimental::channel<void(boost::system::error_code, bool)>>(
                    Io.get_executor(), 1);

            Net::co_spawn(
                Io,
                [&, ServerTransport, ServerDone]() -> Net::awaitable<void>
                {
                    auto Outer = co_await SsFactory->Accept(
                        Contract::StreamAcceptInput{ServerTransport, {}, Bytes, {}, {}});
                    EXPECT_TRUE(Outer.has_value());
                    if (!Outer)
                    {
                        (void)ServerDone->try_send(boost::system::error_code{}, false);
                        co_return;
                    }
                    Recognition::PeelChain Chain(Policy);
                    auto Res = co_await Chain.Peel(std::move(*Outer), {});
                    EXPECT_FALSE(Res.has_value());
                    (void)ServerDone->try_send(boost::system::error_code{}, !Res.has_value());
                },
                Net::detached);

            Io.restart();
            RunCoro(Io, [&]() -> Net::awaitable<void>
            {
                Ss2022::ClientConfig SsClientCfg{TestPsk};
                Ss2022::Address SsTarget{Ss2022::AddressType::Domain, std::string(DetourHost), DetourPort};
                auto OuterConn = co_await Ss2022::Connect(ClientTransport, SsClientCfg, SsTarget);
                if (OuterConn)
                {
                    Trojan::ClientConfig WrongTrojanCfg{"wrong-password-999"};
                    Trojan::Address TrojanTarget{Trojan::AddressType::Ipv4, std::string(FinalHost), FinalPort};
                    auto InnerConn = co_await Trojan::Connect(
                        Trojan::ConnectParameters{*OuterConn, WrongTrojanCfg, TrojanTarget});
                    if (InnerConn)
                    {
                        (void)(*InnerConn)->Close();
                    }
                }
                (void)co_await ServerDone->async_receive(Net::use_awaitable);
            }());

            ASSERT_EQ(DrainLog->size(), 1U);
            EXPECT_EQ((*DrainLog)[0], "authfail-outer-ss2022");
        }
    }

    TEST(CompositePropertyTest, CryptographicEvidenceDominatesHigherPrioritySocks5On0x05Collision)
    {
        auto PassthroughCommit = [](Recognition::CommitContext Ctx)
            -> Net::awaitable<Recognition::CommitResult>
        {
            Recognition::CommitResult Result;
            Result.Candidate = Ctx.Candidate;
            Result.Status = Recognition::RecognitionStatus::Accepted;
            Result.Transport = std::move(Ctx.Inbound);
            co_return Result;
        };

        Recognition::ProfileSpec Spec;
        Spec.Mode = Recognition::RecognitionMode::MixedTrial;
        Spec.Budget.MaxProbeBytes = 4096;
        Spec.Budget.MaxCryptoTrials = 8;

        {
            Recognition::CandidateSpec C;
            C.Id = 0;
            C.Name = "socks5-hi";
            C.Protocol = Contract::ProtocolType::Socks5;
            C.Kind = Recognition::CandidateKind::Cleartext;
            C.Priority = 100;
            C.MinimumBytes = 2;
            C.FirstBytes = {0x05U};
            C.Inspect = [](const Recognition::ProbeSnapshot& S)
            {
                return Recognition::MatchSocks5GreetingFast(S.Data());
            };
            C.Commit = PassthroughCommit;
            Spec.Candidates.push_back(std::move(C));
        }

        {
            Recognition::CandidateSpec C;
            C.Id = 1;
            C.Name = "opaque-auth-lo";
            C.Protocol = Contract::ProtocolType::Shadowsocks;
            C.Kind = Recognition::CandidateKind::Opaque;
            C.Priority = 1;
            C.RequiresAuthentication = true;
            C.Fallback = true;
            C.MinimumBytes = 43;
            C.Inspect = [](const Recognition::ProbeSnapshot& S)
            {
                if (S.Data().size() < 43U)
                {
                    return Recognition::MatchState::NeedMore;
                }
                return Recognition::MatchState::Structural;
            };
            C.SyncPrepare = [](const Recognition::PrepareContext& Ctx)
            {
                Recognition::PrepareResult R;
                R.Candidate = Ctx.Candidate;
                const auto D = Ctx.Snapshot.Data();
                if (D.size() >= 43U && std::to_integer<std::uint8_t>(D[42]) == 0xA5U)
                {
                    R.Status = Recognition::RecognitionStatus::Accepted;
                }
                return R;
            };
            C.Prepare = [Sync = C.SyncPrepare](Recognition::PrepareContext Ctx)
                -> Net::awaitable<Recognition::PrepareResult> { co_return Sync(Ctx); };
            C.Commit = PassthroughCommit;
            Spec.Candidates.push_back(std::move(C));
        }

        auto Compiled = Recognition::Profile::Compile(std::move(Spec));
        ASSERT_TRUE(Compiled.has_value());
        const auto& ProfileRef = **Compiled;
        const auto& Classifier = ProfileRef.Classifier();

        // Genuine 3-byte SOCKS5 greeting still wins immediately without deadlock.
        const std::array<std::byte, 3> Socks5Pkt{std::byte{0x05}, std::byte{0x01}, std::byte{0x00}};
        const auto Socks5Verdict = Classifier.ClassifySync(ProfileRef, Socks5Pkt);
        EXPECT_EQ(Socks5Verdict.Decision, Recognition::FastDecision::Accepted);
        EXPECT_EQ(Socks5Verdict.Winner, 0U);

        // All 64 colliding 0x05 [0x01..0x40] authenticated opaque packets MUST route to opaque-auth-lo (Id=1).
        for (std::uint8_t NMethods = 1U; NMethods <= 64U; ++NMethods)
        {
            std::array<std::byte, 70> Colliding{};
            Colliding[0] = std::byte{0x05};
            Colliding[1] = static_cast<std::byte>(NMethods);
            Colliding[42] = std::byte{0xA5};
            const auto Verdict = Classifier.ClassifySync(ProfileRef, Colliding);
            EXPECT_EQ(Verdict.Decision, Recognition::FastDecision::Accepted);
            EXPECT_EQ(Verdict.Winner, 1U);
        }
    }

} // namespace
