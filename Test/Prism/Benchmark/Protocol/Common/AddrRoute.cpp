/**
 * @file AddrRoute.cpp
 * @brief SOCKS5 与 Trojan UDP 回程 endpoint 地址编码机制探针。
 */

#include <Prism/Protocols/Socks5/MsgCodec.hpp>
#include <Prism/Protocols/Trojan/UdpCodec.hpp>

#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/udp.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory_resource>
#include <span>
#include <utility>
#include <vector>

#include <TestSupport/Benchmark/PerfAlloc.hpp>

namespace
{
    namespace Net = boost::asio;
    namespace Prism = ::Prism;
    namespace Socks5 = Prism::Socks5;
    namespace Trojan = Prism::Trojan;

    using Clock = std::chrono::steady_clock;
    using Endpoint = Net::ip::udp::endpoint;

    constexpr std::size_t WireCapacity{128U};
    constexpr std::size_t AllocationIterations{10'000U};
    constexpr std::size_t TimedIterations{100'000U};
    constexpr std::size_t TimedRounds{9U};

    /** @brief 保存编码字节、有效长度及校验值。 */
    struct WireValue final
    {
        std::array<std::uint8_t, WireCapacity> Bytes{};
        std::size_t Size{0};
        std::uint64_t Hash{1469598103934665603ULL};
    };

    /** @brief 保存地址编码的单次耗时和校验值。 */
    struct TimedSample final
    {
        double NanosecondsPerOperation{0.0};
        std::uint64_t Hash{0};
    };

    /** @brief 保存地址编码的分配统计和校验值。 */
    struct AllocationSample final
    {
        std::size_t Calls{0};
        std::size_t Bytes{0};
        std::uint64_t Hash{0};
    };

    /** @brief 描述地址编码基准的协议、地址族及输入。 */
    struct EncodeCase final
    {
        const char* Protocol{nullptr};
        const char* Family{nullptr};
        Endpoint Input;
    };

    [[nodiscard]] auto Payload()
        -> std::span<const std::uint8_t>
    {
        static const std::array<std::uint8_t, 64U> Bytes = []
        {
            std::array<std::uint8_t, 64U> Value{};
            for (std::size_t Index = 0; Index < Value.size(); ++Index)
            {
                Value[Index] = static_cast<std::uint8_t>(Index);
            }
            return Value;
        }();
        return Bytes;
    }

    [[nodiscard]] auto Type(const Endpoint& Input, const bool Socks)
        -> std::uint8_t
    {
        if (Socks)
        {
            if (Input.address().is_v4())
            {
                return static_cast<std::uint8_t>(Socks5::AddressType::Ipv4);
            }
            return static_cast<std::uint8_t>(Socks5::AddressType::Ipv6);
        }
        if (Input.address().is_v4())
        {
            return static_cast<std::uint8_t>(Trojan::AddressType::Ipv4);
        }
        return static_cast<std::uint8_t>(Trojan::AddressType::Ipv6);
    }

    auto Append(WireValue& Output, const std::uint8_t Value)
        -> void
    {
        Output.Bytes[Output.Size++] = Value;
        Output.Hash = (Output.Hash * 1099511628211ULL) ^ Value;
    }

    auto AppendAddress(WireValue& Output, const Endpoint& Input, const std::uint8_t AddressType)
        -> void
    {
        Append(Output, AddressType);
        if (Input.address().is_v4())
        {
            for (const auto Byte : Input.address().to_v4().to_bytes())
            {
                Append(Output, Byte);
            }
        }
        else
        {
            for (const auto Byte : Input.address().to_v6().to_bytes())
            {
                Append(Output, Byte);
            }
        }
        Append(Output, static_cast<std::uint8_t>((Input.port() >> 8U) & 0xFFU));
        Append(Output, static_cast<std::uint8_t>(Input.port() & 0xFFU));
    }

    auto AppendPayload(WireValue& Output)
        -> void
    {
        for (const auto Byte : Payload())
        {
            Append(Output, Byte);
        }
    }

    template <typename Encode>
    auto CopyPmr(const Encode& Bytes, WireValue& Output)
        -> void
    {
        Output.Size = Bytes.size();
        std::copy(Bytes.begin(), Bytes.end(), Output.Bytes.begin());
        for (const auto Byte : Bytes)
        {
            Output.Hash = (Output.Hash * 1099511628211ULL) ^ Byte;
        }
    }

    [[nodiscard]] auto SocksBaseline(const Endpoint& Input)
        -> WireValue
    {
        std::array<std::uint8_t, WireCapacity> Storage{};
        std::pmr::monotonic_buffer_resource Resource(Storage.data(), Storage.size(),
                                                     std::pmr::new_delete_resource());
        std::pmr::vector<std::uint8_t> Bytes(&Resource);
        Bytes.reserve(Storage.size());
        Socks5::AddressType TargetType = Socks5::AddressType::Ipv6;
        if (Input.address().is_v4())
        {
            TargetType = Socks5::AddressType::Ipv4;
        }
        const Socks5::Address Target{TargetType, Input.address().to_string(), Input.port()};
        Socks5::BuildUdpDatagram(Target, Payload(), Bytes);
        WireValue Output;
        CopyPmr(Bytes, Output);
        return Output;
    }

    [[nodiscard]] auto SocksDirect(const Endpoint& Input)
        -> WireValue
    {
        WireValue Output;
        Append(Output, 0x00);
        Append(Output, 0x00);
        Append(Output, 0x00);
        AppendAddress(Output, Input, Type(Input, true));
        AppendPayload(Output);
        return Output;
    }

    [[nodiscard]] auto TrojanBaseline(const Endpoint& Input)
        -> WireValue
    {
        std::array<std::uint8_t, WireCapacity> Storage{};
        std::pmr::monotonic_buffer_resource Resource(Storage.data(), Storage.size(),
                                                     std::pmr::new_delete_resource());
        std::pmr::vector<std::uint8_t> Bytes(&Resource);
        Bytes.reserve(Storage.size());
        Trojan::AddressType TargetType = Trojan::AddressType::Ipv6;
        if (Input.address().is_v4())
        {
            TargetType = Trojan::AddressType::Ipv4;
        }
        const Trojan::Address Target{TargetType, Input.address().to_string(), Input.port()};
        Trojan::BuildUdpPkt(Target, Payload(), Bytes);
        WireValue Output;
        CopyPmr(Bytes, Output);
        return Output;
    }

    [[nodiscard]] auto TrojanDirect(const Endpoint& Input)
        -> WireValue
    {
        WireValue Output;
        AppendAddress(Output, Input, Type(Input, false));
        const auto Length = static_cast<std::uint16_t>(Payload().size());
        Append(Output, static_cast<std::uint8_t>((Length >> 8U) & 0xFFU));
        Append(Output, static_cast<std::uint8_t>(Length & 0xFFU));
        Append(Output, '\r');
        Append(Output, '\n');
        AppendPayload(Output);
        return Output;
    }

    template <typename Encode>
    [[nodiscard]] auto TimeEncode(const Endpoint& Input, Encode EncodeValue)
        -> TimedSample
    {
        std::uint64_t Hash = 0;
        const auto Begin = Clock::now();
        for (std::size_t Index = 0; Index < TimedIterations; ++Index)
        {
            const auto Current = static_cast<std::uint16_t>(Input.port() + (Index & 0x3FFU));
            const Endpoint Variant{Input.address(), Current};
            Hash ^= EncodeValue(Variant).Hash + Index;
        }
        std::atomic_signal_fence(std::memory_order_seq_cst);
        const auto Elapsed = Clock::now() - Begin;
        return TimedSample{std::chrono::duration<double, std::nano>(Elapsed).count() /
                               static_cast<double>(TimedIterations),
                           Hash};
    }

    template <typename Encode>
    [[nodiscard]] auto Allocations(const Endpoint& Input, Encode EncodeValue)
        -> AllocationSample
    {
        std::uint64_t Hash = 0;
        {
            PrismMuxPerfAllocation::Scope Scope;
            for (std::size_t Index = 0; Index < AllocationIterations; ++Index)
            {
                Hash ^= EncodeValue(Input).Hash + Index;
            }
        }
        return AllocationSample{PrismMuxPerfAllocation::OrdinaryCalls.load(std::memory_order_relaxed),
                                PrismMuxPerfAllocation::OrdinaryBytes.load(std::memory_order_relaxed), Hash};
    }

    [[nodiscard]] auto Median(std::vector<double> Values)
        -> double
    {
        std::sort(Values.begin(), Values.end());
        return Values[Values.size() / 2U];
    }

    auto VerifyEqual(const WireValue& Baseline, const WireValue& Direct, const EncodeCase& CaseValue)
        -> void
    {
        ASSERT_EQ(Baseline.Size, Direct.Size) << CaseValue.Protocol << ' ' << CaseValue.Family;
        EXPECT_EQ(Baseline.Hash, Direct.Hash) << CaseValue.Protocol << ' ' << CaseValue.Family;
        EXPECT_TRUE(
            std::equal(Baseline.Bytes.begin(), Baseline.Bytes.begin() + Baseline.Size, Direct.Bytes.begin()));
    }

    template <typename BaselineEncode, typename DirectEncode>
    auto PrintPair(const EncodeCase& CaseValue, BaselineEncode Baseline, DirectEncode Direct)
        -> void
    {
        VerifyEqual(Baseline(CaseValue.Input), Direct(CaseValue.Input), CaseValue);
        const auto BaselineAllocations = Allocations(CaseValue.Input, Baseline);
        const auto DirectAllocations = Allocations(CaseValue.Input, Direct);
        EXPECT_EQ(BaselineAllocations.Hash, DirectAllocations.Hash);

        std::vector<double> BaselineSamples;
        std::vector<double> DirectSamples;
        BaselineSamples.reserve(TimedRounds);
        DirectSamples.reserve(TimedRounds);
        for (std::size_t Round = 0; Round < TimedRounds; ++Round)
        {
            if (Round % 2U == 0U)
            {
                const auto BaselineValue = TimeEncode(CaseValue.Input, Baseline);
                const auto DirectValue = TimeEncode(CaseValue.Input, Direct);
                EXPECT_EQ(BaselineValue.Hash, DirectValue.Hash);
                BaselineSamples.push_back(BaselineValue.NanosecondsPerOperation);
                DirectSamples.push_back(DirectValue.NanosecondsPerOperation);
            }
            else
            {
                const auto DirectValue = TimeEncode(CaseValue.Input, Direct);
                const auto BaselineValue = TimeEncode(CaseValue.Input, Baseline);
                EXPECT_EQ(BaselineValue.Hash, DirectValue.Hash);
                BaselineSamples.push_back(BaselineValue.NanosecondsPerOperation);
                DirectSamples.push_back(DirectValue.NanosecondsPerOperation);
            }
        }
        const auto BaselineMedian = Median(BaselineSamples);
        const auto DirectMedian = Median(DirectSamples);
        std::printf("UDP_REPLY_ENDPOINT protocol=%s family=%s baseline_ns=%.3f direct_ns=%.3f "
                    "baseline_alloc=%zu direct_alloc=%zu\n",
                    CaseValue.Protocol, CaseValue.Family, BaselineMedian, DirectMedian,
                    BaselineAllocations.Calls, DirectAllocations.Calls);
        EXPECT_GT(BaselineMedian, 0.0);
        EXPECT_GT(DirectMedian, 0.0);
    }

    TEST(UdpReplyEndpointRouteProbe, Socks5AndTrojanIpv4Ipv6WireAndCost)
    {
        const std::array<Endpoint, 2U> Endpoints{
            Endpoint{Net::ip::make_address("93.184.216.34"), 443U},
            Endpoint{Net::ip::make_address("2001:db8:1234:5678:9abc:def0:1357:2468"), 443U}};
        const std::array<const char*, 2U> Families{"ipv4", "ipv6"};
        for (std::size_t Index = 0; Index < Endpoints.size(); ++Index)
        {
            PrintPair({"socks5", Families[Index], Endpoints[Index]}, SocksBaseline, SocksDirect);
            PrintPair({"trojan", Families[Index], Endpoints[Index]}, TrojanBaseline, TrojanDirect);
        }
    }
} // namespace
