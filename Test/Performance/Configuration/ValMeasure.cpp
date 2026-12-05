/**
 * @file ValMeasure.cpp
 * @brief 配置校验对照工具的逐轮测量实现。
 */

#include "ValMeasure.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace Prism::Application::Configuration::Perf
{
    namespace Allocation
    {
        /**
         * @brief 分配并按跟踪状态统计普通内存。
         * @param Size 请求的字节数；零字节请求实际分配至少一字节。
         * @return 新分配的内存；失败时抛出 std::bad_alloc。
         */
        auto Allocate(std::size_t Size)
            -> void *;
        /**
         * @brief 分配并按跟踪状态统计对齐内存。
         * @param Size 请求的字节数；零字节请求实际分配至少一字节。
         * @param Alignment 分配使用的对齐字节数。
         * @return 新分配的对齐内存；失败时抛出 std::bad_alloc。
         */
        auto AllocateAligned(std::size_t Size, std::size_t Alignment)
            -> void *;
        /**
         * @brief 释放对齐分配的内存。
         * @param Memory 待释放的对齐分配地址，可以为空。
         */
        auto ReleaseAligned(void *Memory) noexcept
            -> void;
    }
    namespace Report
    {
        /**
         * @brief 输出单轮配置校验测量。
         * @param Settings 提供变体、种子及轮数的选项。
         * @param Measurement 要输出的测量结果。
         */
        auto PrintRound(const Options &Settings, const Measure::RoundMeasurement &Measurement)
            -> void;
        /**
         * @brief 输出场景各轮测量的汇总。
         * @param Settings 提供变体和种子的选项。
         * @param Kind 场景类型。
         * @param Measurements 至少包含一轮的测量结果。
         */
        auto PrintSummary(const Options &Settings, ScenarioKind Kind,
                          const std::vector<Measure::RoundMeasurement> &Measurements)
            -> void;
    }
}

#if defined(_WIN32)
#    if !defined(NOMINMAX)
#        define NOMINMAX
#    endif
#    include <windows.h>
#    include <psapi.h>
#elif defined(__linux__)
#    include <unistd.h>
#endif

namespace Prism::Application::Configuration::Perf::Measure
{

    namespace
    {

        /** @brief 测量轮次耗时所使用的单调时钟。 */
        using Clock = std::chrono::steady_clock;

        /**
         * @brief 读取当前进程的常驻内存或工作集。
         * @return 成功时返回字节数；平台不支持或读取失败时为空。
         */
        auto CurrentRssBytes()
            -> std::optional<std::uint64_t>
        {
#if defined(_WIN32)
            PROCESS_MEMORY_COUNTERS Counters{};
            if (GetProcessMemoryInfo(GetCurrentProcess(), &Counters, sizeof(Counters)) != 0)
            {
                return static_cast<std::uint64_t>(Counters.WorkingSetSize);
            }
#elif defined(__linux__)
            std::FILE *File = std::fopen("/proc/self/statm", "r");
            if (File == nullptr)
            {
                return std::nullopt;
            }
            unsigned long long TotalPages = 0;
            unsigned long long ResidentPages = 0;
            const auto Read = std::fscanf(File, "%llu %llu", &TotalPages, &ResidentPages);
            std::fclose(File);
            if (Read == 2)
            {
                const auto PageSize = sysconf(_SC_PAGESIZE);
                if (PageSize > 0)
                {
                    return static_cast<std::uint64_t>(ResidentPages) *
                           static_cast<std::uint64_t>(PageSize);
                }
            }
#endif
            return std::nullopt;
        }

        /**
         * @brief 标记测量结果无效并保留首个失败原因。
         * @param[in,out] Measurement 待更新的轮次结果。
         * @param Reason 首次发现问题时复制的原因。
         */
        auto MarkInvalid(RoundMeasurement &Measurement, const std::string_view Reason)
            -> void
        {
            if (!Measurement.CorrectnessInvalid)
            {
                Measurement.InvalidReason = Reason;
            }
            Measurement.CorrectnessInvalid = true;
        }

        /**
         * @brief 测量一轮场景构造、解析和校验并比对首错。
         * @param Request 借用的计划及轮次，调用期间须保持有效。
         * @return 包含耗时、分配、内存及正确性状态的轮次结果。
         * @note 构造场景或解析、校验期间的异常向调用方传播。
         */
        auto RunRound(const RoundRequest &Request)
            -> RoundMeasurement
        {
            RoundMeasurement Measurement;
            Measurement.Round = Request.Round;
            Measurement.Kind = Request.Plan.Kind;
            Measurement.Expected = Scenario::MakeExpectedError(Request.Plan.Kind);
            Measurement.RssBefore = CurrentRssBytes();

            std::optional<Scenario::Scenario> Generated;
            const Scenario::Scenario *Active = nullptr;
            {
                Allocation::Window Window;
                const auto Started = Clock::now();
                if (Request.Plan.Input != nullptr)
                {
                    Active = Request.Plan.Input;
                }
                else
                {
                    Generated.emplace(Scenario::MakeScenario(
                        Scenario::ScenarioSpec{Request.Plan.Settings.Nodes,
                                               Request.Plan.Settings.Seed,
                                               Request.Plan.Kind}));
                    Active = &*Generated;
                }
                const auto Finished = Clock::now();
                if (Request.Plan.Input != nullptr)
                {
                    Measurement.ConstructionNanoseconds = 0;
                }
                else
                {
                    Measurement.ConstructionNanoseconds = static_cast<std::uint64_t>(
                        std::max<std::int64_t>(1, std::chrono::duration_cast<std::chrono::nanoseconds>(
                            Finished - Started).count()));
                }
                Measurement.ConstructionAllocations = Window.Stop();
            }

            if (Active == nullptr)
            {
                throw std::invalid_argument("scenario was not constructed");
            }
            Measurement.Nodes = Active->Nodes;
            Measurement.TraceHash = Active->TraceHash;
            Measurement.Expected = Active->Expected;

            {
                Allocation::Window Window;
                const auto Started = Clock::now();
                const auto Parsed = Scenario::ConfigurationParser::Parse(
                    {.Json = Active->Json,
                     .Options = Scenario::MakeValidationOptions(Request.Plan.Builtins)});
                const auto Finished = Clock::now();
                Measurement.ParserNanoseconds = static_cast<std::uint64_t>(
                    std::max<std::int64_t>(
                        1,
                        std::chrono::duration_cast<std::chrono::nanoseconds>(Finished - Started)
                            .count()));
                Measurement.ParserAllocations = Window.Stop();
                Measurement.ParserError = Scenario::CaptureError(Parsed);
            }

            {
                Allocation::Window Window;
                const auto Started = Clock::now();
                const auto Validated = Scenario::ConfigurationValidator::Validate(
                    Scenario::ValidationRequest{
                        Active->Configuration,
                        Scenario::MakeValidationOptions(Request.Plan.Builtins)});
                const auto Finished = Clock::now();
                Measurement.ValidatorNanoseconds = static_cast<std::uint64_t>(
                    std::max<std::int64_t>(
                        1,
                        std::chrono::duration_cast<std::chrono::nanoseconds>(Finished - Started)
                            .count()));
                Measurement.ValidatorAllocations = Window.Stop();
                Measurement.ValidatorError = Scenario::CaptureError(Validated);
            }

            Measurement.RssAfter = CurrentRssBytes();
            if (!Scenario::MatchesExpected(Measurement.ParserError, Measurement.Expected))
            {
                MarkInvalid(Measurement, "parser_expected_first_error");
            }
            if (!Scenario::MatchesExpected(Measurement.ValidatorError, Measurement.Expected))
            {
                MarkInvalid(Measurement, "validator_expected_first_error");
            }
            if (!Scenario::SameError(Measurement.ParserError, Measurement.ValidatorError))
            {
                MarkInvalid(Measurement, "parser_validator_first_error_mismatch");
            }
            return Measurement;
        }

    } // namespace

    /**
     * @brief 检查输入或生成场景的解析与校验语义。
     * @param Settings 包含输入路径、节点数、场景与种子的选项。
     * @param Builtins 同步借用的内建快照句柄。
     * @return 全部所选场景均符合预期返回零，否则返回一。
     * @note 加载和构造场景时抛出的异常向调用方传播。
     */
    auto RunValidationOnly(const Options &Settings,
                           const Scenario::SnapshotPointer &Builtins)
        -> int
    {
        const std::array<std::size_t, 2> NodeCounts{64U, 1024U};
        const std::array<ScenarioKind, 2> Scenarios{
            ScenarioKind::Valid, ScenarioKind::CarrierRouteConflict};
        bool Valid = true;
        if (!Settings.InputPath.empty())
        {
            const auto Input = Scenario::LoadScenario(Settings, Builtins);
            Valid = Scenario::ValidateScenario(Input, Builtins);
            std::printf("semantic_case=input scenario=%s nodes=%zu valid=%d\n",
                        Scenario::ScenarioName(Input.Kind), Input.Nodes, static_cast<int>(Valid));
        }
        else
        {
            const auto RequestedNodes = [&]() -> std::array<std::size_t, 2>
            {
                if (Settings.Scenario == ScenarioKind::All)
                {
                    return NodeCounts;
                }
                return {Settings.Nodes, Settings.Nodes};
            }();
            std::size_t ScenarioCount = 1;
            if (Settings.Scenario == ScenarioKind::All)
            {
                ScenarioCount = Scenarios.size();
            }
            for (std::size_t NodeIndex = 0; NodeIndex < 2U; ++NodeIndex)
            {
                if (Settings.Scenario != ScenarioKind::All && NodeIndex > 0U)
                {
                    break;
                }
                for (std::size_t ScenarioIndex = 0; ScenarioIndex < ScenarioCount;
                     ++ScenarioIndex)
                {
                    auto Kind = Settings.Scenario;
                    if (Kind == ScenarioKind::All)
                    {
                        Kind = Scenarios[ScenarioIndex];
                    }
                    const auto ScenarioValue = Scenario::MakeScenario(
                        Scenario::ScenarioSpec{RequestedNodes[NodeIndex], Settings.Seed, Kind});
                    const auto CaseValid = Scenario::ValidateScenario(ScenarioValue, Builtins);
                    Valid = Valid && CaseValid;
                    std::printf(
                        "semantic_case=scenario:%s nodes=%zu valid=%d trace_hash=%016llx\n",
                        Scenario::ScenarioName(Kind), ScenarioValue.Nodes, static_cast<int>(CaseValid),
                        static_cast<unsigned long long>(ScenarioValue.TraceHash));
                }
            }
        }
        if (Valid)
        {
            std::puts("semantic_preflight=pass");
            return 0;
        }
        std::puts("semantic_preflight=fail");
        return 1;
    }

    /**
     * @brief 逐轮测量一个场景并输出各轮与汇总。
     * @param Plan 借用的运行计划，其引用和可选输入在调用期间须有效。
     * @return 任一轮正确性无效时返回一，其他情况返回零。
     * @note 输出汇总要求计划至少有一轮；异常向调用方传播。
     */
    auto RunScenarioPlan(const RunPlan &Plan)
        -> int
    {
        std::vector<RoundMeasurement> Measurements;
        Measurements.reserve(Plan.Settings.Rounds);
        bool Invalid = false;
        for (std::size_t Round = 1; Round <= Plan.Settings.Rounds; ++Round)
        {
            auto Measurement = RunRound(RoundRequest{Plan, Round});
            Invalid = Invalid || Measurement.CorrectnessInvalid;
            Report::PrintRound(Plan.Settings, Measurement);
            Measurements.push_back(std::move(Measurement));
        }
        Report::PrintSummary(Plan.Settings, Plan.Kind, Measurements);
        return static_cast<int>(Invalid);
    }

} // namespace Prism::Application::Configuration::Perf::Measure
