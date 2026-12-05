/**
 * @file ReplyStage.cpp
 * @brief SS2022 UDP 回包临时 Wire 与直接输出构造的机制探针。
 */

#include <Prism/Protocols/Shadowsocks2022/RespCodec.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <vector>

#include <TestSupport/Benchmark/PerfAlloc.hpp>

namespace
{
    namespace Ss = ::Prism::Shadowsocks2022;

    using Clock = std::chrono::steady_clock;

    constexpr std::size_t TimedRounds{7U};
    constexpr std::size_t OrdinaryIterations{512U};
    constexpr std::size_t MaximumPayloadIterations{64U};
    constexpr std::uint64_t FixedTimestamp{1'700'000'000ULL};

    /** @brief 描述回复暂存测试的地址族、载荷及迭代次数。 */
    struct ProbeCase final
    {
        const char* Family{nullptr};
        Ss::Address Target;
        std::size_t PayloadBytes{0};
        std::size_t Iterations{0};
    };

    /** @brief 借用编码密钥与载荷并保存回复目标和会话标识。 */
    struct EncodeInput final
    {
        std::span<const std::uint8_t> Key;
        Ss::Address Target;
        std::span<const std::uint8_t> Payload;
        std::span<const std::uint8_t> SessionId;
        std::span<const std::uint8_t> RemoteSessionId;
    };

    /** @brief 保存回复暂存路径的分配、复制及校验结果。 */
    struct AllocationResult final
    {
        std::size_t Calls{0};
        std::size_t Bytes{0};
        std::size_t Copies{0};
        std::uint64_t Hash{0};
    };

    /** @brief 保存回复暂存路径的耗时、复制次数及校验值。 */
    struct TimedResult final
    {
        double NanosecondsPerOperation{0.0};
        std::size_t Copies{0};
        std::uint64_t Hash{0};
    };

    [[nodiscard]] auto Key()
        -> std::span<const std::uint8_t>
    {
        static const std::array<std::uint8_t, Ss::AeadKeyLen> Bytes = []
        {
            std::array<std::uint8_t, Ss::AeadKeyLen> Value{};
            for (std::size_t Index = 0; Index < Value.size(); ++Index)
            {
                Value[Index] = static_cast<std::uint8_t>(Index + 1U);
            }
            return Value;
        }();
        return Bytes;
    }

    [[nodiscard]] auto SessionId()
        -> std::span<const std::uint8_t>
    {
        static const std::array<std::uint8_t, Ss::SessionIdLen> Bytes{0x10U, 0x21U, 0x32U, 0x43U,
                                                                      0x54U, 0x65U, 0x76U, 0x87U};
        return Bytes;
    }

    [[nodiscard]] auto RemoteSessionId()
        -> std::span<const std::uint8_t>
    {
        static const std::array<std::uint8_t, Ss::SessionIdLen> Bytes{0x98U, 0xA9U, 0xBAU, 0xCBU,
                                                                      0xDCU, 0xEDU, 0xFEU, 0x0FU};
        return Bytes;
    }

    [[nodiscard]] auto Payload(const std::size_t Size)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Value(Size);
        for (std::size_t Index = 0; Index < Value.size(); ++Index)
        {
            Value[Index] = static_cast<std::uint8_t>((Index * 131U + 17U) & 0xFFU);
        }
        return Value;
    }

    [[nodiscard]] auto Hash(const std::span<const std::uint8_t> Bytes)
        -> std::uint64_t
    {
        std::uint64_t Value = 1469598103934665603ULL;
        for (const auto Byte : Bytes)
        {
            Value = (Value * 1099511628211ULL) ^ Byte;
        }
        return Value;
    }

    [[nodiscard]] auto BuildInput(const EncodeInput& Input)
        -> Ss::UdpBuildInput
    {
        return Ss::UdpBuildInput{.SessionKey = Input.Key,
                                 .PacketId = 17U,
                                 .Target = &Input.Target,
                                 .Payload = Input.Payload,
                                 .SessionId = Input.SessionId,
                                 .Timestamp = FixedTimestamp,
                                 .RemoteSessionId = Input.RemoteSessionId,
                                 .HeaderType = Ss::HeaderTypeServer};
    }

    [[nodiscard]] auto EncodeCurrent(const EncodeInput& Input, std::size_t& Copies)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Wire;
        if (!Ss::BuildUdpPacket(BuildInput(Input), Wire))
        {
            return {};
        }
        std::vector<std::uint8_t> Output;
        Output.resize(Wire.size());
        std::memcpy(Output.data(), Wire.data(), Wire.size());
        ++Copies;
        return Output;
    }

    [[nodiscard]] auto EncodeDirect(const EncodeInput& Input, std::size_t&)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Output;
        if (!Ss::BuildUdpPacket(BuildInput(Input), Output))
        {
            return {};
        }
        return Output;
    }

    template <typename Encode>
    [[nodiscard]] auto Allocations(const EncodeInput& Input, std::size_t Iterations, Encode EncodeValue)
        -> AllocationResult
    {
        std::size_t Copies{0};
        std::uint64_t ValueHash{0};
        {
            PrismMuxPerfAllocation::Scope Scope;
            for (std::size_t Index = 0; Index < Iterations; ++Index)
            {
                ValueHash ^= Hash(EncodeValue(Input, Copies)) + Index;
            }
        }
        return AllocationResult{PrismMuxPerfAllocation::OrdinaryCalls.load(std::memory_order_relaxed),
                                PrismMuxPerfAllocation::OrdinaryBytes.load(std::memory_order_relaxed), Copies,
                                ValueHash};
    }

    template <typename Encode>
    [[nodiscard]] auto Time(const EncodeInput& Input, std::size_t Iterations, Encode EncodeValue)
        -> TimedResult
    {
        std::size_t Copies{0};
        std::uint64_t ValueHash{0};
        const auto Begin = Clock::now();
        for (std::size_t Index = 0; Index < Iterations; ++Index)
        {
            ValueHash ^= Hash(EncodeValue(Input, Copies)) + Index;
        }
        std::atomic_signal_fence(std::memory_order_seq_cst);
        const auto Elapsed = Clock::now() - Begin;
        return TimedResult{std::chrono::duration<double, std::nano>(Elapsed).count() /
                               static_cast<double>(Iterations),
                           Copies, ValueHash};
    }

    [[nodiscard]] auto Median(std::vector<double> Values)
        -> double
    {
        std::sort(Values.begin(), Values.end());
        return Values[Values.size() / 2U];
    }

    auto RunCase(const ProbeCase& CaseValue)
        -> void
    {
        const auto PayloadBytes = Payload(CaseValue.PayloadBytes);
        const EncodeInput Input{Key(), CaseValue.Target, PayloadBytes, SessionId(), RemoteSessionId()};
        std::size_t VerificationCopies{0};
        const auto Current = EncodeCurrent(Input, VerificationCopies);
        const auto Direct = EncodeDirect(Input, VerificationCopies);
        ASSERT_EQ(Current.size(), Direct.size()) << CaseValue.Family;
        ASSERT_EQ(Hash(Current), Hash(Direct)) << CaseValue.Family;
        ASSERT_TRUE(std::equal(Current.begin(), Current.end(), Direct.begin())) << CaseValue.Family;
        ASSERT_EQ(VerificationCopies, 1U);

        const auto CurrentAllocations = Allocations(Input, CaseValue.Iterations, EncodeCurrent);
        const auto DirectAllocations = Allocations(Input, CaseValue.Iterations, EncodeDirect);
        EXPECT_EQ(CurrentAllocations.Hash, DirectAllocations.Hash);
        EXPECT_EQ(CurrentAllocations.Copies, CaseValue.Iterations);
        EXPECT_EQ(DirectAllocations.Copies, 0U);
        EXPECT_GT(CurrentAllocations.Calls, DirectAllocations.Calls);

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
                CurrentValue = Time(Input, CaseValue.Iterations, EncodeCurrent);
                DirectValue = Time(Input, CaseValue.Iterations, EncodeDirect);
            }
            else
            {
                DirectValue = Time(Input, CaseValue.Iterations, EncodeDirect);
                CurrentValue = Time(Input, CaseValue.Iterations, EncodeCurrent);
            }
            EXPECT_EQ(CurrentValue.Hash, DirectValue.Hash);
            EXPECT_EQ(CurrentValue.Copies, CaseValue.Iterations);
            EXPECT_EQ(DirectValue.Copies, 0U);
            CurrentSamples.push_back(CurrentValue.NanosecondsPerOperation);
            DirectSamples.push_back(DirectValue.NanosecondsPerOperation);
        }
        std::printf("SS2022_UDP_REPLY_STAGING family=%s payload=%zu current_ns=%.3f direct_ns=%.3f "
                    "current_alloc=%zu direct_alloc=%zu copies=%zu/%zu\n",
                    CaseValue.Family, CaseValue.PayloadBytes, Median(CurrentSamples), Median(DirectSamples),
                    CurrentAllocations.Calls, DirectAllocations.Calls, CurrentAllocations.Copies,
                    DirectAllocations.Copies);
    }

    TEST(Ss2022UdpReplyStagingProbe, CurrentTemporaryWireVersusDirectOutput)
    {
        const std::array Cases{
            ProbeCase{"ipv4-empty", Ss::Address{Ss::AddressType::Ipv4, "203.0.113.7", 53U}, 0U,
                      OrdinaryIterations},
            ProbeCase{"ipv4-ordinary", Ss::Address{Ss::AddressType::Ipv4, "203.0.113.7", 443U}, 1'400U,
                      OrdinaryIterations},
            ProbeCase{"ipv6-ordinary", Ss::Address{Ss::AddressType::Ipv6, "2001:db8::7", 443U}, 1'400U,
                      OrdinaryIterations},
            ProbeCase{"ipv6-maximum", Ss::Address{Ss::AddressType::Ipv6, "2001:db8::7", 443U},
                      Ss::MaxUdpPayload, MaximumPayloadIterations}};
        for (const auto& CaseValue : Cases)
        {
            RunCase(CaseValue);
        }
    }
} // namespace
