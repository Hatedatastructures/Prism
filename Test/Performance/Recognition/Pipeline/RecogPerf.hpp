/**
 * @file RecogPerf.hpp
 * @brief RecognitionPerf 的 allocation、配置 pipeline 与 owner compare 共享契约。
 */

#pragma once

#include <Prism/Runtime/Recognition/Candidate/Pipeline.hpp>
#include <Prism/Runtime/Recognition/Profile/Profile.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <numeric>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace Prism::Recognition::Perf
{
    /**
     * @brief 检查普通和对齐分配的统计并释放测试内存。
     * @return 次数、字节数和对齐均正确时返回 true，否则返回 false。
     * @details 调用方须串行执行。
     */
    [[nodiscard]] auto ValidateAllocationInstrumentation()
        -> bool;

    /**
     * @brief 用固定输入对照 CID、SNI 和账户查询，运行五轮。
     * @return 所有场景通过时返回 0，准备或运行失败时返回非零。
     * @details 调用方须串行执行，返回前等待工作线程退出。
     */
    [[nodiscard]] auto RunOwnerCompare()
        -> int;

    /**
     * @brief 按指定次数运行配置识别对照场景。
     * @param Warmup 每个场景预先执行的次数。
     * @param Samples 每个场景的采样轮数。
     * @param Trials 每轮采样执行的次数。
     * @return 所有识别结果正确时返回 0，准备或运行失败时返回非零。
     * @details 调用方须串行执行。
     */
    [[nodiscard]] auto RunConfiguredCompare(std::size_t Warmup, std::size_t Samples, std::size_t Trials)
        -> int;

    /** @brief 保存分配钩子分别读取的普通和对齐分配统计。 */
    struct AllocationSnapshot final
    {
        /** @brief 普通分配次数。 */
        std::size_t Count{0};
        /** @brief 普通分配请求的字节数。 */
        std::size_t Bytes{0};
        /** @brief 对齐分配次数。 */
        std::size_t AlignedCount{0};
        /** @brief 对齐分配请求的字节数。 */
        std::size_t AlignedBytes{0};
    };

    /** @brief 保存一次识别执行的耗时、读取次数和识别结果。 */
    struct Measurement final
    {
        /** @brief 执行窗口耗时，单位为纳秒。 */
        std::uint64_t ElapsedNanoseconds{0};
        /** @brief 测量适配器记录的读取次数。 */
        std::size_t ReadCalls{0};
        /** @brief 执行后读取的分配计数。 */
        AllocationSnapshot Allocations;
        /** @brief 实际选中的候选标识。 */
        Prism::Recognition::CandidateId Candidate{Prism::Recognition::InvalidCandidate};
        /** @brief 实际密码学尝试次数。 */
        std::uint16_t CryptoTrials{0};
        /** @brief 识别是否成功。 */
        bool Success{false};
    };

    /** @brief 保存识别场景；名称视图的来源须在场景使用期间有效。 */
    struct Scenario final
    {
        /** @brief 构造场景使用的识别模式。 */
        Prism::Recognition::RecognitionMode Mode{Prism::Recognition::RecognitionMode::Configured};
        /** @brief 报告中使用的模式名称借用视图。 */
        std::string_view ModeName;
        /** @brief 报告和场景构造使用的协议名称借用视图。 */
        std::string_view Protocol;
        /** @brief 场景配置的候选数量。 */
        std::size_t CandidateCount{0};
        /** @brief 输入识别管线的测试字节。 */
        std::vector<std::byte> Wire;
        /** @brief 场景使用的共享识别配置。 */
        Prism::Recognition::SharedProfile Profile;
        /** @brief 正确性检查期望的候选标识。 */
        Prism::Recognition::CandidateId ExpectedCandidate{Prism::Recognition::InvalidCandidate};
    };

    /** @brief 保存识别测量的预热次数和每轮执行次数。 */
    struct MetricContext final
    {
        /** @brief 每个场景执行的预热次数。 */
        std::size_t Warmup{0};
        /** @brief 每轮采样执行识别的次数。 */
        std::size_t TrialsPerSample{0};
    };

    inline constexpr std::array<std::uint8_t, 16> FixedUuid{0x1FU, 0x20U, 0x21U, 0x22U, 0x23U, 0x24U, 0x25U,
        0x26U, 0x27U, 0x28U, 0x29U, 0x2AU, 0x2BU, 0x2CU, 0x2DU, 0x2EU};
    inline constexpr std::string_view FixedUuidText = "1f202122-2324-2526-2728-292a2b2c2d2e";
    inline constexpr std::string_view OwnerInputContract =
        "cid=11223344;overlap_cid=1122;other_cid=55667788;alias_cid=91929394;"
        "sni=EDGE.EXAMPLE.COM.|client.api.example.com|client.deep.api.example.com|"
        "b.a.deep.api.example.com|unknown.example.com|<empty>;"
        "account=owner-password/wrong-password;uuid=1f202122-2324-2526-2728-292a2b2c2d2e";
    inline constexpr std::array<std::size_t, 3> OwnerCidScales{8U, 64U, 1024U};
    inline constexpr std::array<std::size_t, 3> OwnerConcurrencies{1U, 2U, 4U};
    inline constexpr std::size_t OwnerRoundCount = 5U;
    inline constexpr std::uint64_t OwnerTraceId = 0x7B6D'1A2C'44E9'9031ULL;
    inline constexpr std::string_view OwnerCompareVersion = "preview-owner-compare-v4-fixed-input-preflight";
    inline constexpr std::string_view OwnerVariantA = "production_component_owner_path";
    inline constexpr std::string_view OwnerVariantB = "candidate_lower_bound_not_equivalent";
    inline constexpr std::string_view OwnerProductionEntryGap =
        "Session/Configuration owner is not safely reachable from this Performance leaf; "
        "A measures production owner components and Perf_Recognition measures the production Pipeline";
    inline constexpr std::uint64_t OwnerPlatformSampleIntervalMs = 1U;
    inline constexpr std::size_t OwnerRepeatCycles = 10000U;

    /** @brief 拥有 CID、SNI 和账户对照测试的固定输入及校验值。 */
    struct OwnerTrace final
    {
        /** @brief 对照输入使用的固定 UUID。 */
        std::array<std::uint8_t, 16> Uuid{FixedUuid};
        /** @brief 注册和分类使用的主 CID。 */
        std::vector<std::byte> Cid;
        /** @brief 与主 CID 前缀重叠的 CID。 */
        std::vector<std::byte> OverlapCid;
        /** @brief 用于未知及独立注册对照的 CID。 */
        std::vector<std::byte> OtherCid;
        /** @brief 用于别名注册和移除对照的 CID。 */
        std::vector<std::byte> AliasCid;
        /** @brief 按规模生成并预先注册的其他 CID。 */
        std::vector<std::vector<std::byte>> AdditionalCids;
        /** @brief 按对照操作顺序选用的长头、短头和畸形包。 */
        std::vector<std::vector<std::byte>> CidPackets;
        /** @brief 路由对照使用的 SNI 名称。 */
        std::vector<std::string> Sni;
        /** @brief 各 SNI 输入对应的预期候选标识。 */
        std::vector<Prism::Recognition::CandidateId> SniExpected;
        /** @brief 路由模式及其候选标识。 */
        std::vector<std::pair<std::string, Prism::Recognition::CandidateId>> SniRoutes;
        /** @brief 生成其他 CID 和扩充 SNI 路由时使用的规模参数。 */
        std::size_t Capacity{0};
        /** @brief 报告和输入哈希使用的别名数量。 */
        std::size_t AliasCount{1};
        /** @brief 账户对照使用的正确和错误凭据。 */
        std::vector<std::string> Credentials;
        /** @brief 输入和对照版本计算出的校验哈希。 */
        std::uint64_t Hash{0};
    };

    /**
     * @brief 计算 owner 对照输入与版本的哈希。
     * @param Trace 同步借用的输入轨迹；不读取其中已保存的 Hash。
     * @return 由固定输入、版本和操作约定生成的哈希值。
     */
    [[nodiscard]] auto HashOwnerTrace(const OwnerTrace& Trace) noexcept
        -> std::uint64_t;
    /**
     * @brief 检查轨迹保存的哈希是否与当前输入一致。
     * @param Trace 同步借用的输入轨迹。
     * @return 保存值非零且等于重新计算的哈希时为 true，否则为 false。
     */
    [[nodiscard]] auto ValidateOwnerTraceHash(const OwnerTrace& Trace) noexcept
        -> bool;

    /** @brief 保存一次进程 CPU 和内存指标采样。 */
    struct PlatformSample final
    {
        /** @brief 进程用户与内核 CPU 时间之和，单位为 100 纳秒；不可用时为空。 */
        std::optional<std::uint64_t> Cpu100ns;
        /** @brief 当前工作集字节数；不可用时为空。 */
        std::optional<std::uint64_t> CurrentRssBytes;
        /** @brief 当前私有提交量字节数；不可用时为空。 */
        std::optional<std::uint64_t> CurrentCommitBytes;
        /** @brief 进程生命周期峰值工作集字节数；不可用时为空。 */
        std::optional<std::uint64_t> LifetimePeakRssBytes;
    };

    /** @brief 汇总 owner 对照的耗时、分配、平台采样和预检结果。 */
    struct OwnerMeasurement final
    {
        /** @brief 各工作项耗时样本，单位纳秒。 */
        std::vector<std::uint64_t> Timings;
        /** @brief 工作项错误和工作器清理失败次数之和。 */
        std::size_t Errors{0};
        /** @brief 已收集的工作项计时样本数。 */
        std::size_t Operations{0};
        /** @brief 测量窗口的分配计数快照。 */
        AllocationSnapshot Allocations;
        /** @brief 测量窗口前的进程采样。 */
        PlatformSample Before;
        /** @brief 测量窗口后的进程采样。 */
        PlatformSample After;
        /** @brief 窗口内及首尾采样的最大工作集字节数；不是连续峰值。 */
        std::optional<std::uint64_t> RoundPeakRssBytes;
        /** @brief 窗口内及首尾采样的最大私有提交量字节数；不是连续峰值。 */
        std::optional<std::uint64_t> RoundPeakCommitBytes;
        /** @brief 读取到的进程生命周期峰值工作集字节数。 */
        std::optional<std::uint64_t> LifetimePeakRssBytes;
        /** @brief 窗口内采样线程执行采样的次数。 */
        std::size_t PlatformSamples{0};
        /** @brief 工作线程运行窗口的墙钟纳秒数，不含后续线程回收。 */
        std::uint64_t WallNanoseconds{0};
        /** @brief 工作器准备及平台采样前置检查是否通过。 */
        bool PreflightOk{true};
        /** @brief 前置检查失败的说明。 */
        std::string PreflightError;
    };

    /** @brief 保存单个 owner 和变体的正确性结果。 */
    struct OwnerCaseResult final
    {
        /** @brief 被测 owner 名称。 */
        std::string Owner;
        /** @brief 被测变体名称。 */
        std::string Variant;
        /** @brief 该场景报告的正确性结果。 */
        bool Correct{false};
    };

    /** @brief 保存输入哈希、正确性和清理预检结果。 */
    struct OwnerPreflight final
    {
        /** @brief 固定输入哈希是否有效。 */
        bool HashValid{false};
        /** @brief 预检操作结果是否全部正确。 */
        bool CorrectnessValid{false};
        /** @brief 预检工作器清理是否成功。 */
        bool CleanupValid{false};
        /** @brief 预检累计的错误数量。 */
        std::size_t Errors{0};
        /** @brief 首个记录的预检错误文本。 */
        std::string Error;
    };

    /** @brief 借用输入与预检结果提供报告，借用对象须在报告期间有效。 */
    struct OwnerPreflightReport final
    {
        /** @brief 报告中的变体名称借用视图。 */
        std::string_view Variant;
        /** @brief 报告中的语义模型名称借用视图。 */
        std::string_view SemanticModel;
        /** @brief 同步借用的对照输入轨迹。 */
        const OwnerTrace& Trace;
        /** @brief 同步借用的预检结果。 */
        const OwnerPreflight& Preflight;
    };

    /**
     * @brief 输出 owner 对照预检报告。
     * @param Report 同步借用的报告及其输入、预检结果。
     * @return 哈希、正确性和清理均有效且错误数为零时为 true，否则为 false。
     */
    [[nodiscard]] auto PrintOwnerPreflight(const OwnerPreflightReport& Report)
        -> bool;
    inline std::atomic<std::size_t> AllocationCount{0};
    inline std::atomic<std::size_t> AllocationBytes{0};
    inline std::atomic<std::size_t> AlignedAllocationCount{0};
    inline std::atomic<std::size_t> AlignedAllocationBytes{0};
    inline std::atomic<bool> AllocationMeasurementEnabled{true};

    /** @brief 清零普通和对齐分配计数，不改变采样开关。 */
    inline auto ResetAllocationCounters()
        -> void
    {
        AllocationCount.store(0, std::memory_order_relaxed);
        AllocationBytes.store(0, std::memory_order_relaxed);
        AlignedAllocationCount.store(0, std::memory_order_relaxed);
        AlignedAllocationBytes.store(0, std::memory_order_relaxed);
    }

    /**
     * @brief 分别读取各分配计数器。
     * @return 当前计数值；并发分配时不是整体原子快照。
     */
    [[nodiscard]] inline auto ReadAllocationCounters()
        -> AllocationSnapshot
    {
        return {AllocationCount.load(std::memory_order_relaxed),
            AllocationBytes.load(std::memory_order_relaxed),
            AlignedAllocationCount.load(std::memory_order_relaxed),
            AlignedAllocationBytes.load(std::memory_order_relaxed)};
    }
} // namespace Prism::Recognition::Perf
