/**
 * @file PeerKeyProbe.cpp
 * @brief SS2022 UDP peer 文本键与 endpoint 键的机制探针。
 */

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
#include <string>
#include <unordered_map>
#include <vector>

#include "../../Mux/Performance/PerfAllocation.hpp"

namespace
{
    namespace Net = boost::asio;

    using Clock = std::chrono::steady_clock;
    using Endpoint = Net::ip::udp::endpoint;

    constexpr std::size_t AllocationIterations{10'000U};
    constexpr std::size_t TimedIterations{50'000U};
    constexpr std::size_t TimedRounds{7U};

    struct EndpointHash final
    {
        [[nodiscard]] auto operator()(const Endpoint& Input) const noexcept -> std::size_t
        {
            std::uint64_t Value = 1469598103934665603ULL;
            if (Input.address().is_v4())
            {
                for (const auto Byte : Input.address().to_v4().to_bytes())
                {
                    Value = (Value * 1099511628211ULL) ^ Byte;
                }
            }
            else
            {
                const auto Address = Input.address().to_v6();
                for (const auto Byte : Address.to_bytes())
                {
                    Value = (Value * 1099511628211ULL) ^ Byte;
                }
                for (std::size_t Index = 0; Index < sizeof(Address.scope_id()); ++Index)
                {
                    const auto Byte = static_cast<std::uint8_t>((Address.scope_id() >> (Index * 8U)) & 0xFFU);
                    Value = (Value * 1099511628211ULL) ^ Byte;
                }
            }
            Value = (Value * 1099511628211ULL) ^ Input.address().is_v4();
            Value = (Value * 1099511628211ULL) ^ (Input.port() >> 8U);
            Value = (Value * 1099511628211ULL) ^ (Input.port() & 0xFFU);
            return static_cast<std::size_t>(Value);
        }
    };

    using CurrentMap = std::unordered_map<std::string, std::uint64_t>;
    using DirectMap = std::unordered_map<Endpoint, std::uint64_t, EndpointHash>;

    struct ProbeMaps final
    {
        CurrentMap Current;
        DirectMap Direct;
    };

    struct AllocationResult final
    {
        std::size_t Calls{0};
        std::size_t Bytes{0};
        std::uint64_t Hash{0};
    };

    struct TimedResult final
    {
        double NanosecondsPerOperation{0.0};
        std::uint64_t Hash{0};
    };

    struct ProbeCase final
    {
        const char* Family{nullptr};
        Endpoint Input;
    };

    [[nodiscard]] auto CurrentKey(const Endpoint& Input) -> std::string
    {
        return Input.address().to_string() + ":" + std::to_string(Input.port());
    }

    [[nodiscard]] auto LookupCurrent(const ProbeMaps& Input, const Endpoint& Peer) -> std::uint64_t
    {
        const auto Found = Input.Current.find(CurrentKey(Peer));
        if (Found == Input.Current.end())
        {
            return 0;
        }
        return Found->second;
    }

    [[nodiscard]] auto LookupDirect(const ProbeMaps& Input, const Endpoint& Peer) -> std::uint64_t
    {
        const auto Found = Input.Direct.find(Peer);
        if (Found == Input.Direct.end())
        {
            return 0;
        }
        return Found->second;
    }

    [[nodiscard]] auto Allocations(const Endpoint& Input, const ProbeMaps& Maps, const bool CurrentArm)
        -> AllocationResult
    {
        std::uint64_t Hash = 0;
        {
            PrismMuxPerfAllocation::Scope Scope;
            for (std::size_t Index = 0; Index < AllocationIterations; ++Index)
            {
                Hash ^= (CurrentArm ? LookupCurrent(Maps, Input) : LookupDirect(Maps, Input)) + Index;
            }
        }
        return AllocationResult{PrismMuxPerfAllocation::OrdinaryCalls.load(std::memory_order_relaxed),
            PrismMuxPerfAllocation::OrdinaryBytes.load(std::memory_order_relaxed), Hash};
    }

    [[nodiscard]] auto Time(const Endpoint& Input, const ProbeMaps& Maps, const bool CurrentArm)
        -> TimedResult
    {
        std::uint64_t Hash = 0;
        const auto Begin = Clock::now();
        for (std::size_t Index = 0; Index < TimedIterations; ++Index)
        {
            Hash ^= (CurrentArm ? LookupCurrent(Maps, Input) : LookupDirect(Maps, Input)) + Index;
        }
        std::atomic_signal_fence(std::memory_order_seq_cst);
        const auto Elapsed = Clock::now() - Begin;
        return TimedResult{std::chrono::duration<double, std::nano>(Elapsed).count() /
                static_cast<double>(TimedIterations),
            Hash};
    }

    [[nodiscard]] auto Median(std::vector<double> Values) -> double
    {
        std::sort(Values.begin(), Values.end());
        return Values[Values.size() / 2U];
    }

    auto RunCase(const ProbeCase& CaseValue) -> void
    {
        ProbeMaps Maps;
        Maps.Current.emplace(CurrentKey(CaseValue.Input), 17U);
        Maps.Direct.emplace(CaseValue.Input, 17U);
        const auto PortVariant =
            Endpoint{CaseValue.Input.address(), static_cast<unsigned short>(CaseValue.Input.port() + 1U)};
        Maps.Current.emplace(CurrentKey(PortVariant), 31U);
        Maps.Direct.emplace(PortVariant, 31U);

        ASSERT_EQ(Maps.Current.size(), 2U) << CaseValue.Family;
        ASSERT_EQ(Maps.Direct.size(), 2U) << CaseValue.Family;
        ASSERT_EQ(LookupCurrent(Maps, CaseValue.Input), LookupDirect(Maps, CaseValue.Input))
            << CaseValue.Family;
        ASSERT_EQ(LookupCurrent(Maps, PortVariant), LookupDirect(Maps, PortVariant)) << CaseValue.Family;

        const auto CurrentAllocations = Allocations(CaseValue.Input, Maps, true);
        const auto DirectAllocations = Allocations(CaseValue.Input, Maps, false);
        EXPECT_EQ(CurrentAllocations.Hash, DirectAllocations.Hash);
        EXPECT_GE(CurrentAllocations.Calls, DirectAllocations.Calls);
        EXPECT_EQ(DirectAllocations.Calls, 0U);

        std::vector<double> CurrentSamples;
        std::vector<double> DirectSamples;
        CurrentSamples.reserve(TimedRounds);
        DirectSamples.reserve(TimedRounds);
        for (std::size_t Round = 0; Round < TimedRounds; ++Round)
        {
            TimedResult CurrentValue;
            TimedResult DirectValue;
            if (Round % 2U == 0U)
            {
                CurrentValue = Time(CaseValue.Input, Maps, true);
                DirectValue = Time(CaseValue.Input, Maps, false);
            }
            else
            {
                DirectValue = Time(CaseValue.Input, Maps, false);
                CurrentValue = Time(CaseValue.Input, Maps, true);
            }
            EXPECT_EQ(CurrentValue.Hash, DirectValue.Hash);
            CurrentSamples.push_back(CurrentValue.NanosecondsPerOperation);
            DirectSamples.push_back(DirectValue.NanosecondsPerOperation);
        }
        const auto CurrentMedian = Median(CurrentSamples);
        const auto DirectMedian = Median(DirectSamples);
        EXPECT_LE(DirectMedian, CurrentMedian * 0.5) << CaseValue.Family;
        std::printf("SS2022_UDP_PEER_KEY family=%s current_ns=%.3f direct_ns=%.3f "
                    "current_alloc=%zu direct_alloc=%zu\n",
            CaseValue.Family, CurrentMedian, DirectMedian, CurrentAllocations.Calls, DirectAllocations.Calls);
    }

    TEST(Ss2022PeerKeyProbe, EndpointIdentityMatchesCurrentFormattedKey)
    {
        auto Scoped = Net::ip::make_address_v6("fe80::1");
        Scoped.scope_id(7U);
        const std::array Cases{ProbeCase{"ipv4", Endpoint{Net::ip::make_address("127.0.0.1"), 21000U}},
            ProbeCase{"ipv6", Endpoint{Net::ip::make_address("2001:db8::7"), 21001U}},
            ProbeCase{"ipv6-scope", Endpoint{Scoped, 21002U}}};
        for (const auto& CaseValue : Cases)
        {
            RunCase(CaseValue);
        }
    }

    TEST(Ss2022PeerKeyProbe, DirectHashPreservesScopeAndPortIdentity)
    {
        using DirectIdentityMap = std::unordered_map<Endpoint, std::uint64_t, EndpointHash>;
        auto FirstAddress = Net::ip::make_address_v6("fe80::1");
        FirstAddress.scope_id(7U);
        auto SecondAddress = Net::ip::make_address_v6("fe80::1");
        SecondAddress.scope_id(7U);
        auto DifferentScope = Net::ip::make_address_v6("fe80::1");
        DifferentScope.scope_id(8U);
        const std::array Peers{Endpoint{FirstAddress, 21000U}, Endpoint{SecondAddress, 21000U},
            Endpoint{DifferentScope, 21000U}, Endpoint{FirstAddress, 21001U},
            Endpoint{Net::ip::make_address("127.0.0.1"), 21000U}};
        DirectIdentityMap Values;
        for (std::size_t Index = 0; Index < Peers.size(); ++Index)
        {
            Values.emplace(Peers[Index], Index);
        }
        EXPECT_EQ(Values.size(), 4U);
        EXPECT_EQ(Values.at(Peers[0]), 0U);
        EXPECT_EQ(Values.at(Peers[1]), 0U);
        EXPECT_EQ(Values.at(Peers[2]), 2U);
        EXPECT_EQ(Values.at(Peers[3]), 3U);
        EXPECT_EQ(Values.at(Peers[4]), 4U);
    }
} // namespace
