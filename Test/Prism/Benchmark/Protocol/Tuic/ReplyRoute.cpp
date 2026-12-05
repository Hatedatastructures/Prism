/**
 * @file ReplyRoute.cpp
 * @brief TUIC UDP reply endpoint-to-wire mechanism discriminator.
 */

#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Tuic/Codec.hpp>
#include <Prism/Protocols/Tuic/Datagram/Packets.hpp>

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
    namespace Tuic = Prism::Tuic;

    using Address = Tuic::Address;
    using Clock = std::chrono::steady_clock;
    using Endpoint = Net::ip::udp::endpoint;

    constexpr std::size_t AddressCapacity{Tuic::Detail::MaxAddressWireSize};
    constexpr std::size_t AllocationIterations{10'000U};
    constexpr std::size_t TimedIterations{200'000U};
    constexpr std::size_t TimedRounds{9U};

    /** @brief 保存编码后的地址字节、长度和校验值。 */
    struct WireAddress final
    {
        std::array<std::uint8_t, AddressCapacity> Bytes{};
        std::size_t Size{0};
        std::uint64_t Hash{0};
    };

    /** @brief 保存回复地址编码的单次耗时和校验值。 */
    struct TimedSample final
    {
        double NanosecondsPerOperation{0.0};
        std::uint64_t Hash{0};
    };

    /** @brief 保存回复地址编码的分配统计和校验值。 */
    struct AllocationSample final
    {
        std::size_t Calls{0};
        std::size_t Bytes{0};
        std::uint64_t Hash{0};
    };

    [[nodiscard]] auto MakeAddress(const std::uint8_t Type, const Endpoint& Input)
        -> Address
    {
        return Address{static_cast<Tuic::AddressType>(Type), Input.address().to_string(), Input.port()};
    }

    [[nodiscard]] auto BaselineEncode(const std::uint8_t Type, const Endpoint& Input)
        -> WireAddress
    {
        std::array<std::uint8_t, AddressCapacity> Storage{};
        std::pmr::monotonic_buffer_resource Resource(Storage.data(), Storage.size(),
                                                     std::pmr::new_delete_resource());
        std::pmr::vector<std::uint8_t> Encoded(&Resource);
        Encoded.reserve(Storage.size());
        const auto Value = MakeAddress(Type, Input);
        if (!Tuic::EncodeAddress(Value, Encoded))
        {
            return {};
        }

        WireAddress Output;
        Output.Size = Encoded.size();
        std::copy(Encoded.begin(), Encoded.end(), Output.Bytes.begin());
        for (const auto Byte : Encoded)
        {
            Output.Hash = (Output.Hash * 1099511628211ULL) ^ Byte;
        }
        return Output;
    }

    [[nodiscard]] auto DirectEncode(const std::uint8_t Type, const Endpoint& Input)
        -> WireAddress
    {
        WireAddress Output;
        auto Append = [&Output](const std::uint8_t Value)
        {
            Output.Bytes[Output.Size++] = Value;
            Output.Hash = (Output.Hash * 1099511628211ULL) ^ Value;
        };
        Append(Type);
        if (Input.address().is_v4())
        {
            const auto Bytes = Input.address().to_v4().to_bytes();
            for (const auto Byte : Bytes)
            {
                Append(Byte);
            }
        }
        else
        {
            const auto Bytes = Input.address().to_v6().to_bytes();
            for (const auto Byte : Bytes)
            {
                Append(Byte);
            }
        }
        Append(static_cast<std::uint8_t>((Input.port() >> 8U) & 0xFFU));
        Append(static_cast<std::uint8_t>(Input.port() & 0xFFU));
        return Output;
    }

    template <typename Encoder>
    [[nodiscard]] auto TimeEncode(const std::uint8_t Type, const Endpoint& Input, Encoder Encode)
        -> TimedSample
    {
        std::uint64_t Hash = 0;
        const auto Begin = Clock::now();
        for (std::size_t Index = 0; Index < TimedIterations; ++Index)
        {
            const auto Current = static_cast<std::uint16_t>(Input.port() + (Index & 0x3FFU));
            const Endpoint Variant{Input.address(), Current};
            Hash ^= Encode(Type, Variant).Hash + Index;
        }
        std::atomic_signal_fence(std::memory_order_seq_cst);
        const auto Elapsed = Clock::now() - Begin;
        const auto Nanoseconds =
            std::chrono::duration<double, std::nano>(Elapsed).count() / static_cast<double>(TimedIterations);
        return TimedSample{Nanoseconds, Hash};
    }

    template <typename Encoder>
    [[nodiscard]] auto MeasureAllocations(const std::uint8_t Type, const Endpoint& Input, Encoder Encode)
        -> AllocationSample
    {
        std::uint64_t Hash = 0;
        {
            PrismMuxPerfAllocation::Scope Scope;
            for (std::size_t Index = 0; Index < AllocationIterations; ++Index)
            {
                Hash ^= Encode(Type, Input).Hash + Index;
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

    [[nodiscard]] auto AddressType(const Endpoint& Input)
        -> std::uint8_t
    {
        if (Input.address().is_v4())
        {
            return static_cast<std::uint8_t>(Tuic::AddressType::Ipv4);
        }
        return static_cast<std::uint8_t>(Tuic::AddressType::Ipv6);
    }

    auto VerifyWire(const Endpoint& Input)
        -> void
    {
        const auto Type = AddressType(Input);
        const auto Baseline = BaselineEncode(Type, Input);
        const auto Direct = DirectEncode(Type, Input);
        EXPECT_EQ(Baseline.Size, Direct.Size);
        EXPECT_EQ(Baseline.Hash, Direct.Hash);
        EXPECT_TRUE(
            std::equal(Baseline.Bytes.begin(), Baseline.Bytes.begin() + Baseline.Size, Direct.Bytes.begin()));
    }

    auto PrintPair(const char* AddressFamily, const Endpoint& Input)
        -> void
    {
        VerifyWire(Input);
        const auto Type = AddressType(Input);
        const auto BaselineAllocation = MeasureAllocations(Type, Input, BaselineEncode);
        const auto DirectAllocation = MeasureAllocations(Type, Input, DirectEncode);
        EXPECT_EQ(BaselineAllocation.Hash, DirectAllocation.Hash);

        std::vector<double> BaselineSamples;
        std::vector<double> DirectSamples;
        BaselineSamples.reserve(TimedRounds);
        DirectSamples.reserve(TimedRounds);
        for (std::size_t Round = 0; Round < TimedRounds; ++Round)
        {
            if (Round % 2U == 0U)
            {
                const auto Baseline = TimeEncode(Type, Input, BaselineEncode);
                const auto Direct = TimeEncode(Type, Input, DirectEncode);
                EXPECT_EQ(Baseline.Hash, Direct.Hash);
                BaselineSamples.push_back(Baseline.NanosecondsPerOperation);
                DirectSamples.push_back(Direct.NanosecondsPerOperation);
            }
            else
            {
                const auto Direct = TimeEncode(Type, Input, DirectEncode);
                const auto Baseline = TimeEncode(Type, Input, BaselineEncode);
                EXPECT_EQ(Baseline.Hash, Direct.Hash);
                BaselineSamples.push_back(Baseline.NanosecondsPerOperation);
                DirectSamples.push_back(Direct.NanosecondsPerOperation);
            }
        }

        const auto BaselineMedian = Median(BaselineSamples);
        const auto DirectMedian = Median(DirectSamples);
        std::printf("TUIC_REPLY_ENDPOINT family=%s baseline_ns=%.3f direct_ns=%.3f "
                    "baseline_alloc=%zu direct_alloc=%zu\n",
                    AddressFamily, BaselineMedian, DirectMedian, BaselineAllocation.Calls,
                    DirectAllocation.Calls);
        EXPECT_GT(BaselineMedian, 0.0);
        EXPECT_GT(DirectMedian, 0.0);
    }

    TEST(TuicReplyEndpointRouteProbe, Ipv4AndIpv6WireAndCost)
    {
        PrintPair("ipv4", Endpoint{Net::ip::make_address("93.184.216.34"), 443U});
        PrintPair("ipv6", Endpoint{Net::ip::make_address("2001:db8:1234:5678:9abc:def0:1357:2468"), 443U});
    }
} // namespace
