/**
 * @file TcpAdmission.cpp
 * @brief SS2022 TCP admission 与目标投影实现。
 */
#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Network/Transport/Stream/ReplayIo.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Shadowsocks2022.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/TcpAdmission.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/KeyDerive.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Request.hpp>
#include <Prism/Protocols/Multiplex/Root/Options.hpp>

#include <boost/asio/buffer.hpp>
#include <openssl/mem.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "Detail/Accept.hpp"

namespace Prism::Shadowsocks2022
{

    namespace Detail
    {
        [[nodiscard]] static auto FailureForWireError(const Prism::Error Value)
            -> Prism::Fault::Failure
        {
            return {Prism::Fault::Detail::MapProtocolCategoryValue(static_cast<int>(Value)), {}};
        }

        [[nodiscard]] static auto IsRetryableAuthenticationFailure(
            const Prism::Fault::Failure& Failure) noexcept
            -> bool
        {
            if (Failure.Code != Prism::Fault::Code::AuthFailed)
                return false;
            if (!Failure.Native)
                return true;
            static const auto& ProtocolCategory =
                static_cast<const std::error_category&>(Prism::ErrorCategory());
            return &Failure.Native.category() == &ProtocolCategory &&
                Failure.Native.value() == static_cast<int>(Prism::Error::BadAuth);
        }
    } // namespace Detail

    [[nodiscard]] auto InspectTcp(const Prepared& Value, std::span<const std::byte> Bytes)
        -> Prism::Error
    {
        constexpr std::size_t FixedTotal = 16U + FixedHdrSize;
        if (Bytes.size() < FixedTotal)
        {
            if (Value.Credentials.empty())
            {
                return Prism::Error::BadAuth;
            }
            return Prism::Error::NeedMore;
        }
        const auto Raw =
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(Bytes.data()), Bytes.size());
        const auto Salt = Raw.first(16U);
        const auto FixedCipher = Raw.subspan(16U, FixedHdrPlain + AeadTagLen);
        const auto Now = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
                .count());
        const auto Window = (std::min)(Value.Input.Config.TimeWindow, MaxTimestampSkewSeconds);

        bool More = false;
        std::array<std::uint8_t, 16> DerivedKey{};
        std::array<std::uint8_t, FixedHdrPlain> FixedPlain{};
        std::array<std::uint8_t, 512> SmallPlain{};
        for (const auto& Credential : Value.Credentials)
        {
            SessionKey(WireKey(Credential), Salt, std::span<std::uint8_t>(DerivedKey));
            ChunkCodec Codec(DerivedKey);
            const bool FixedOk = Codec.OpenRawTo(FixedCipher, FixedPlain) &&
                FixedPlain[0] == HeaderTypeClient;
            OPENSSL_cleanse(DerivedKey.data(), DerivedKey.size());
            if (!FixedOk)
            {
                continue;
            }
            FixedHeader FixedHeaderValue;
            if (ParseFixedHeader(FixedPlain, FixedHeaderValue) != Error::None)
            {
                continue;
            }
            std::uint64_t Difference = 0;
            if (Now >= FixedHeaderValue.TimeSec)
            {
                Difference = Now - FixedHeaderValue.TimeSec;
            }
            else
            {
                Difference = FixedHeaderValue.TimeSec - Now;
            }
            if (Difference > Window)
            {
                continue;
            }
            const auto ExpectedSize =
                FixedTotal + static_cast<std::size_t>(FixedHeaderValue.VarLen) + AeadTagLen;
            if (Raw.size() < ExpectedSize)
            {
                More = true;
                continue;
            }
            const auto EncodedVar = Raw.subspan(FixedTotal, ExpectedSize - FixedTotal);
            const auto VarPlainLen = static_cast<std::size_t>(FixedHeaderValue.VarLen);
            std::vector<std::uint8_t> LargePlain;
            std::span<std::uint8_t> VariablePlain;
            if (VarPlainLen <= SmallPlain.size())
            {
                VariablePlain = std::span<std::uint8_t>(SmallPlain).first(VarPlainLen);
            }
            else
            {
                LargePlain.resize(VarPlainLen);
                VariablePlain = std::span<std::uint8_t>(LargePlain);
            }
            if (!Codec.OpenRawTo(EncodedVar, VariablePlain))
            {
                continue;
            }
            Address Target{};
            std::size_t Offset = 0;
            if (ParseAddress(VariablePlain, Target, Offset) != Error::None ||
                VariablePlain.size() - Offset < 2U)
            {
                continue;
            }
            const auto PaddingLength =
                static_cast<std::size_t>(VariablePlain[Offset]) << 8U | VariablePlain[Offset + 1U];
            Offset += 2U;
            if (VariablePlain.size() - Offset < PaddingLength || VariablePlain.size() == Offset)
            {
                continue;
            }
            return Prism::Error::None;
        }
        if (More)
        {
            return Prism::Error::NeedMore;
        }
        return Prism::Error::BadAuth;
    }

    auto AcceptTcp(TcpIngress Input, const Prepared& Value)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        if (!Input.Bytes)
        {
            co_return co_await Input.Admission.Reject(
                Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        // 单凭据场景免去 64 KiB ReplayIo 包装及额外虚调用层，直接读写原始入站载体。
        std::shared_ptr<Prism::Transport::ReplayIo> Replay;
        Prism::SharedIoTransport AcceptInbound = Input.Inbound;
        if (Value.Credentials.size() > 1U)
        {
            auto Created = Prism::Transport::ReplayIo::Create(Input.Inbound,
                Prism::Transport::ReplayOptions{64U * 1024U, Prism::Transport::ReplayMode::Candidate,
                    std::move(Input.Bytes)});
            if (!Created)
            {
                co_return co_await Input.Admission.Reject(Created.error());
            }
            Replay = std::move(*Created);
            if (const auto Tracked = Input.Admission.Track(Replay); !Tracked)
            {
                co_return co_await Input.Admission.Reject(Tracked.error());
            }
            Replay->EnableWrites();
            AcceptInbound = Replay;
        }
        for (const auto& Credential : Value.Credentials)
        {
            ServerConfig Config;
            Config.Psk = WireKey(Credential);
            Config.TimeWindow = Value.Input.Config.TimeWindow;
            Config.Authenticator = Value.Services.Authentication.Authenticator;
            auto Accepted =
                co_await Detail::Accept(AcceptInbound, Config, Detail::AcceptFailurePolicy::PreserveUpstream);
            if (!Accepted)
            {
                const auto Failure = Accepted.error();
                if (Replay && Detail::IsRetryableAuthenticationFailure(Failure))
                {
                    const auto Rewound = Replay->Rewind();
                    if (Rewound)
                    {
                        continue;
                    }
                    co_return co_await Input.Admission.Reject(Rewound.error());
                }
                co_return co_await Input.Admission.Reject(Failure);
            }

            auto Request = std::move(Accepted->Request);
            auto Connection = std::move(Accepted->Connection);
            if (!Connection)
            {
                co_return co_await Input.Admission.Reject(
                    Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            if (const auto TrackedConnection = Input.Admission.Track(Connection); !TrackedConnection)
            {
                co_return co_await Input.Admission.Reject(TrackedConnection.error());
            }
            if (Replay)
                Replay->Commit();
            Prism::Contract::ProtocolDataPlane Plane;
            Plane.Protocol = Prism::Contract::ProtocolType::Shadowsocks;
            auto Target = Prism::Protocol::Common::ToNetworkTarget(Request.dst);
            if (!Target)
            {
                co_return co_await Input.Admission.Reject(std::move(Plane), Target.error());
            }
            Plane.Target = std::move(*Target);
            Plane.ProtocolAuthenticated = true;
            Plane.AccountId = Connection->AccountId();
            Plane.Identity = std::string(Connection->Identity());
            Plane.AccountLease = Connection->TakeAuthLease();
            if (Plane.DisplayIdentity.empty() && Plane.AccountLease)
            {
                Plane.DisplayIdentity = std::string(Plane.AccountLease.DisplayIdentity());
            }
            const bool UseMux = Input.Mux && Request.dst.Type == AddressType::Domain &&
                Prism::Mux::IsDestination(Request.dst.Host, Request.dst.Port);
            if (UseMux)
            {
                Plane.Root = Prism::Contract::MuxRootDataPlane{Connection, {}};
                const auto UseState = Input.Mux->GenerationUseState();
                if (!UseState)
                {
                    co_return co_await Input.Admission.Reject(std::move(Plane),
                        Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                }
                auto CreateRequest = Prism::Contract::MuxRootTicket::Prepare(
                    Input.Admission.RootCreateOwner(), UseState, std::move(Plane));
                if (!CreateRequest)
                {
                    if (Plane.HasTransport())
                    {
                        co_return co_await Input.Admission.Reject(std::move(Plane), CreateRequest.error());
                    }
                    co_return std::unexpected(CreateRequest.error());
                }
                auto CreatedRoot = Input.Mux->Create(std::move(*CreateRequest));
                if (!CreatedRoot)
                {
                    co_return std::unexpected(CreatedRoot.error());
                }
                Plane = std::move(CreatedRoot->Plane);
            }
            else
            {
                // 65,500 B 单块明文加密后为 65,534 B（<= 64 KiB 池块与 Windows 内核缓冲），
                // 消除 65,536 = 65,535 + 1 拆出的 1 字节碎块、68 字节溢出部分写与额外 128 KiB 堆分配。
                Plane.Root = Prism::Contract::StreamDataPlane{.Transport = std::move(Connection),
                    .RelayReadLimit = 65500U};
            }
            co_return co_await Input.Admission.Admit(std::move(Plane));
        }
        co_return co_await Input.Admission.Reject(Detail::FailureForWireError(Prism::Error::BadAuth));
    }

} // namespace Prism::Shadowsocks2022
