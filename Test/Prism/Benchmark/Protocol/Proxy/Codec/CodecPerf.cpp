/**
 * @file CodecPerf.cpp
 * @brief 测量七种代理协议的编码或加密路径。
 * @details 输出累计值为零时报告失败。
 */

#include <Prism/Protocols/Proxy/Hysteria2/Packet/Fragments.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Shadowsocks2022.hpp>
#include <Prism/Protocols/Proxy/Socks5/Socks5.hpp>
#include <Prism/Protocols/Proxy/Trojan/Trojan.hpp>
#include <Prism/Protocols/Proxy/Tuic/Wire.hpp>
#include <Prism/Protocols/Proxy/Vless/Vless.hpp>
#include <Prism/Protocols/Proxy/Vmess/Vmess.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{
    using Clock = std::chrono::steady_clock;

    [[nodiscard]] auto NowNs()
        -> std::int64_t
    {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count();
    }

    /**
     * @brief 重复运行操作并输出平均耗时和累计值。
     * @tparam Operation 可调用对象类型。
     * @param Name 输出中使用的阶段名称。
     * @param Iterations 重复次数，须大于零。
     * @param OperationValue 每次调用返回要累计的值。
     * @return 累计值非零时返回 true，否则返回 false。
     */
    template <typename Operation>
    [[nodiscard]] auto Bench(const char* Name, const int Iterations, Operation&& OperationValue)
        -> bool
    {
        std::size_t Sink = 0;
        const auto Start = NowNs();
        for (int Iteration = 0; Iteration < Iterations; ++Iteration)
        {
            Sink += OperationValue();
        }
        const auto End = NowNs();
        std::printf("%-28s %8d iters %10.2f ns/op (sink=%zu)\n", Name, Iterations,
            static_cast<double>(End - Start) / static_cast<double>(Iterations), Sink);
        if (Sink == 0)
        {
            std::printf("FAIL %s: 编码结果为空\n", Name);
            return false;
        }
        return true;
    }

    auto MakeDomainAddress(Prism::Socks5::Address& AddressValue)
        -> void
    {
        AddressValue.Type = Prism::Socks5::AddressType::Domain;
        AddressValue.Host = "example.com";
        AddressValue.Port = 443;
    }

    [[nodiscard]] auto RunSocks5Phase()
        -> bool
    {
        using Address = Prism::Socks5::Address;
        using Command = Prism::Socks5::Command;
        using Request = Prism::Socks5::Request;
        using Prism::Socks5::BuildRequest;
        using Prism::Socks5::EncodeAddress;

        Address AddressValue;
        MakeDomainAddress(AddressValue);
        Request RequestValue;
        RequestValue.Ver = Prism::Socks5::Version;
        RequestValue.Cmd = Command::Connect;
        RequestValue.Rsv = 0;
        RequestValue.Target = AddressValue;
        std::vector<std::uint8_t> Buffer;
        auto EncodeAddressOperation = [&]() -> std::size_t
        {
            Buffer.clear();
            EncodeAddress(AddressValue, Buffer);
            return Buffer.size();
        };
        auto BuildRequestOperation = [&]() -> std::size_t
        {
            Buffer.clear();
            BuildRequest(RequestValue, Buffer);
            return Buffer.size();
        };
        const auto EncodePassed = Bench("socks5 EncodeAddress", 200000, EncodeAddressOperation);
        const auto BuildPassed = Bench("socks5 BuildRequest", 200000, BuildRequestOperation);
        return EncodePassed && BuildPassed;
    }

    [[nodiscard]] auto RunTrojanPhase()
        -> bool
    {
        using Address = Prism::Trojan::Address;
        using AddressType = Prism::Trojan::AddressType;
        using Command = Prism::Trojan::Command;
        using RequestParameters = Prism::Trojan::RequestParameters;
        using Prism::Trojan::BuildRequest;

        Address AddressValue;
        AddressValue.Type = AddressType::Domain;
        AddressValue.Host = "example.com";
        AddressValue.Port = 443;
        const std::string Password(56, 'p');
        const RequestParameters Parameters{Password, Command::Connect, AddressValue};
        std::vector<std::uint8_t> Buffer;
        auto BuildRequestOperation = [&]() -> std::size_t
        {
            Buffer.clear();
            BuildRequest(Parameters, Buffer);
            return Buffer.size();
        };
        return Bench("trojan BuildRequest", 200000, BuildRequestOperation);
    }

    [[nodiscard]] auto RunVlessPhase()
        -> bool
    {
        using AddressType = Prism::Vless::AddressType;
        using Command = Prism::Vless::Command;
        using RequestHeader = Prism::Vless::RequestHeader;
        using Prism::Vless::BuildRequest;

        RequestHeader Header;
        Header.Version = Prism::Vless::ProtocolVersion;
        Header.Uuid.fill(0xAB);
        Header.Cmd = Command::Tcp;
        Header.Target.Type = AddressType::Domain;
        Header.Target.Host = "example.com";
        Header.Target.Port = 443;
        std::vector<std::uint8_t> Buffer;
        auto BuildRequestOperation = [&]() -> std::size_t
        {
            Buffer.clear();
            BuildRequest(Header, Buffer);
            return Buffer.size();
        };
        return Bench("vless BuildRequest", 200000, BuildRequestOperation);
    }

    [[nodiscard]] auto RunVmessPhase()
        -> bool
    {
        using ChunkEncryptor = Prism::Vmess::ChunkEncryptor;

        const auto Key = std::array<std::uint8_t, 16>{};
        const auto Nonce = std::array<std::uint8_t, 16>{};
        ChunkEncryptor Encryptor(Key, Nonce,
            static_cast<std::uint8_t>(Prism::Vmess::Option::AuthenticatedLength));
        std::vector<std::uint8_t> Plain(16384);
        for (std::size_t Index = 0; Index < Plain.size(); ++Index)
        {
            Plain[Index] = static_cast<std::uint8_t>(Index);
        }
        std::vector<std::uint8_t> Wire(Plain.size() + ChunkEncryptor::Overhead);
        auto SealOperation = [&]() -> std::size_t { return Encryptor.Seal(Plain, Wire); };
        return Bench("vmess chunk Seal 16KB", 10000, SealOperation);
    }

    [[nodiscard]] auto RunShadowsocksPhase()
        -> bool
    {
        using ChunkCodec = Prism::Shadowsocks2022::ChunkCodec;

        const auto Key = std::array<std::uint8_t, 16>{};
        ChunkCodec Codec(Key);
        std::vector<std::uint8_t> Plain(16384);
        for (std::size_t Index = 0; Index < Plain.size(); ++Index)
        {
            Plain[Index] = static_cast<std::uint8_t>(Index);
        }
        auto SealOperation = [&]() -> std::size_t
        {
            const auto Wire = Codec.Seal(Plain);
            return Wire.size();
        };
        return Bench("ss2022 chunk Seal 16KB", 10000, SealOperation);
    }

    [[nodiscard]] auto RunHysteria2Phase()
        -> bool
    {
        constexpr std::string_view Target{"example.com:443"};
        std::vector<std::uint8_t> Payload(128, 0xAB);
        const Prism::Hysteria2::Detail::ReferenceUdpBuildInput Input{1, 2, 0, 1, Target, Payload};
        std::vector<std::uint8_t> Buffer;
        auto BuildUdpOperation = [&]() -> std::size_t
        {
            if (!Prism::Hysteria2::Detail::BuildReferenceUdpFragment(Input, Buffer))
            {
                return 0;
            }
            return Buffer.size();
        };
        return Bench("hysteria2 UDPMessage encode", 100000, BuildUdpOperation);
    }

    [[nodiscard]] auto RunTuicPhase()
        -> bool
    {
        using AddressType = Prism::Tuic::AddressType;
        using Message = Prism::Tuic::Message;
        using Prism::Tuic::BuildInto;

        Message MessageValue;
        MessageValue.Cmd = Prism::Tuic::CmdPacket;
        MessageValue.AssocId = 1;
        MessageValue.PktId = 2;
        MessageValue.dst.Type = AddressType::Domain;
        MessageValue.dst.Host = "example.com";
        MessageValue.dst.Port = 443;
        MessageValue.payload.assign(128, static_cast<char>(0xCD));
        const auto Payload = std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(MessageValue.payload.data()), MessageValue.payload.size());
        std::vector<std::uint8_t> Buffer;
        auto BuildPacketOperation = [&]() -> std::size_t
        {
            Buffer.clear();
            BuildInto(MessageValue, Payload, Buffer);
            return Buffer.size();
        };
        return Bench("tuic Build packet", 100000, BuildPacketOperation);
    }
} // namespace

auto main()
    -> int
{
    bool AllPassed = true;
    AllPassed = RunSocks5Phase() && AllPassed;
    AllPassed = RunTrojanPhase() && AllPassed;
    AllPassed = RunVlessPhase() && AllPassed;
    AllPassed = RunVmessPhase() && AllPassed;
    AllPassed = RunShadowsocksPhase() && AllPassed;
    AllPassed = RunHysteria2Phase() && AllPassed;
    AllPassed = RunTuicPhase() && AllPassed;
    if (AllPassed)
    {
        return 0;
    }
    return 1;
}
