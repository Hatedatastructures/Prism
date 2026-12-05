/**
 * @file ValCompare.cpp
 * @brief 为配置解析与校验记录基线。
 * @details 用固定输入测量构图、解析和完整校验。
 */

#include "ValCompare.hpp"

#include "ValMeasure.hpp"
#include "ValCase.hpp"

#include <boost/asio/ip/address.hpp>

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <string_view>

namespace Prism::Application::Configuration::Perf
{
    /**
     * @brief 执行配置对照工具选择的场景或语义校验。
     * @param Settings 同步借用的运行选项。
     * @return 所选测量或语义检查均有效时返回零，否则返回非零。
     * @note 初始化、文件和场景处理异常向调用方传播。
     */
    auto Run(const Options &Settings)
        -> int;
    /** @brief 向标准输出打印命令行选项和对照方法。 */
    auto PrintUsage()
        -> void;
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
    namespace Scenario
    {
        void GenerateScenario(Scenario &Workload);
        auto AddressForVersion(const Scenario &Workload, std::uint32_t Version)
            -> boost::asio::ip::address;
        void ValidateFastSemantics();
        void ValidateSemantics();
    }
    namespace Measure
    {
        /**
         * @brief 检查输入或生成场景的解析与校验语义。
         * @param Settings 包含输入路径、节点数、场景与种子的选项。
         * @param Builtins 同步借用的内建快照句柄。
         * @return 全部所选场景均符合预期返回零，否则返回一。
         * @note 加载和构造场景时抛出的异常向调用方传播。
         */
        auto RunValidationOnly(const Options &Settings, const Scenario::SnapshotPointer &Builtins)
            -> int;
        /**
         * @brief 逐轮测量一个场景并输出各轮与汇总。
         * @param Plan 借用的运行计划，其引用和可选输入在调用期间须有效。
         * @return 任一轮正确性无效时返回一，其他情况返回零。
         * @note 输出汇总要求计划至少有一轮；异常向调用方传播。
         */
        auto RunScenarioPlan(const RunPlan &Plan)
            -> int;
    }
    namespace Report
    {
        /**
         * @brief 查询报告中的变体名称。
         * @param Kind 待查询的变体。
         * @return A 返回静态字符串 A，其他值返回静态字符串 B。
         */
        auto VariantName(VariantKind Kind)
            -> const char *;
        /**
         * @brief 查询配置错误码的报告名称。
         * @param Code 待查询的配置错误码。
         * @return 对应的静态名称；未识别时为 Unknown。
         */
        auto ErrorCodeName(Scenario::ConfigurationErrorCode Code)
            -> const char *;
        /** @brief 输出构图、解析、校验、分配与正确性的测量边界。 */
        auto PrintBoundaries()
            -> void;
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

namespace Prism::Application::Configuration::Perf
{

    namespace
    {

        /**
         * @brief 在条件不成立时报告无效输入。
         * @param Condition 待检查的条件。
         * @param Message 失败时复制到异常中的描述。
         */
        auto Require(const bool Condition, const std::string_view Message)
            -> void
        {
            if (!Condition)
            {
                throw std::invalid_argument(std::string{Message});
            }
        }

        /**
         * @brief 解析完整的无符号十进制文本。
         * @param Text 同步借用的数字文本。
         * @return 解析出的无符号整数；无效、溢出或含剩余字符时抛出异常。
         */
        auto ParseUnsigned(const std::string_view Text)
            -> std::uint64_t
        {
            std::uint64_t Value = 0;
            const auto Result = std::from_chars(Text.data(), Text.data() + Text.size(), Value);
            Require(Result.ec == std::errc{} && Result.ptr == Text.data() + Text.size(),
                    "invalid unsigned integer");
            return Value;
        }

        /**
         * @brief 解析命令行场景选项。
         * @param Text 同步借用的场景名称。
         * @return 对应场景枚举；名称不支持时抛出异常。
         */
        auto ParseScenario(const std::string_view Text)
            -> ScenarioKind
        {
            if (Text == "valid")
            {
                return ScenarioKind::Valid;
            }
            if (Text == "carrier-conflict" || Text == "carrier-route-conflict")
            {
                return ScenarioKind::CarrierRouteConflict;
            }
            if (Text == "all")
            {
                return ScenarioKind::All;
            }
            throw std::invalid_argument(
                "scenario must be valid, carrier-route-conflict, or all");
        }

        /**
         * @brief 解析命令行对照变体。
         * @param Text 同步借用的 A 或 B 名称，大小写均可。
         * @return 对应变体；其他输入抛出异常。
         */
        auto ParseVariant(const std::string_view Text)
            -> VariantKind
        {
            if (Text == "A" || Text == "a")
            {
                return VariantKind::A;
            }
            if (Text == "B" || Text == "b")
            {
                return VariantKind::B;
            }
            throw std::invalid_argument("variant must be A or B");
        }

        /**
         * @brief 读取命令行选项并检查可运行配置。
         * @param Argc 参数个数。
         * @param Argv 包含可执行文件名的参数数组，调用期间保持有效。
         * @param[in,out] Settings 按选项更新的运行配置。
         * @return 请求帮助时返回 false；配置通过检查时返回 true，无效输入抛出异常。
         * @note 即使请求帮助，之前解析到的设置也可能已写入。
         */
        auto ParseOptions(const int Argc, char **Argv, Options &Settings)
            -> bool
        {
            bool Help = false;
            for (int Index = 1; Index < Argc; ++Index)
            {
                const std::string_view Argument{Argv[Index]};
                if (Argument == "--help" || Argument == "-h")
                {
                    Help = true;
                    continue;
                }
                if (Argument == "--validate-only")
                {
                    Settings.ValidateOnly = true;
                    continue;
                }
                Require(Index + 1 < Argc, "option is missing its value");
                const std::string_view Value{Argv[++Index]};
                if (Argument == "--nodes")
                {
                    Settings.Nodes = static_cast<std::size_t>(ParseUnsigned(Value));
                }
                else if (Argument == "--rounds")
                {
                    Settings.Rounds = static_cast<std::size_t>(ParseUnsigned(Value));
                }
                else if (Argument == "--seed")
                {
                    Settings.Seed = ParseUnsigned(Value);
                }
                else if (Argument == "--scenario")
                {
                    Settings.Scenario = ParseScenario(Value);
                }
                else if (Argument == "--variant")
                {
                    Settings.Variant = ParseVariant(Value);
                }
                else if (Argument == "--input")
                {
                    Settings.InputPath = std::filesystem::path{std::string(Value)};
                }
                else if (Argument == "--emit-input")
                {
                    Settings.EmitInputPath = std::filesystem::path{std::string(Value)};
                }
                else
                {
                    throw std::invalid_argument("unknown option");
                }
            }
            if (Help)
            {
                return false;
            }
            Require(Settings.Nodes == 64U || Settings.Nodes == 1024U,
                    "nodes must be 64 or 1024");
            Require(Settings.Rounds >= 1U && Settings.Rounds <= 100U,
                    "rounds must be between 1 and 100");
            Require(Settings.InputPath.empty() || Settings.EmitInputPath.empty(),
                    "input and emit-input cannot be combined");
            Require(Settings.Scenario != ScenarioKind::All ||
                        (Settings.InputPath.empty() && Settings.EmitInputPath.empty()),
                    "all cannot be combined with input or emit-input");
            Require(Settings.InputPath.empty() || Settings.Scenario != ScenarioKind::All,
                    "input requires an explicit scenario");
            Require(Settings.EmitInputPath.empty() || Settings.Scenario != ScenarioKind::All,
                    "emit-input requires an explicit scenario");
            return true;
        }

    } // namespace

    auto PrintUsage()
        -> void
    {
        std::puts("ValidationCompare --nodes 64|1024");
        std::puts("  --scenario valid|carrier-route-conflict|all");
        std::puts("  [--rounds N (1..100)] [--seed N] [--variant A|B]");
        std::puts("  [--input path.json | --emit-input path.json]");
        std::puts("ValidationCompare --validate-only");
        std::puts("default: --nodes 64 --scenario all --rounds 5 --seed 3239730925");
        std::puts("A/B method: generate one input, then run both executables with the same");
        std::puts("--input, --nodes, --scenario, --seed and --rounds settings.");
        std::puts("External A/B runner: execute at least five alternating A/B or B/A rounds;");
        std::puts("--rounds 1 is allowed for one externally scheduled round.");
    }

    auto Run(const Options &Settings)
        -> int
    {
        const auto Builtins = Scenario::MakeStaticBuiltinSnapshot();
        Require(Builtins != nullptr, "cannot freeze static builtin snapshot");

        if (!Settings.EmitInputPath.empty())
        {
            const auto ScenarioValue = Scenario::MakeScenario(
                Scenario::ScenarioSpec{Settings.Nodes, Settings.Seed, Settings.Scenario});
            Scenario::WriteFile(Settings.EmitInputPath, ScenarioValue.Json);
            std::printf("input_written=%s scenario=%s nodes=%zu trace_hash=%016llx\n",
                        Settings.EmitInputPath.string().c_str(),
                        Scenario::ScenarioName(Settings.Scenario), ScenarioValue.Nodes,
                        static_cast<unsigned long long>(ScenarioValue.TraceHash));
        }

        if (Settings.ValidateOnly)
        {
            return Measure::RunValidationOnly(Settings, Builtins);
        }

        Report::PrintBoundaries();

        if (!Settings.InputPath.empty())
        {
            const auto Input = Scenario::LoadScenario(Settings, Builtins);
            return Measure::RunScenarioPlan(
                Measure::RunPlan{Settings, Builtins, Settings.Scenario, &Input});
        }

        if (Settings.Scenario == ScenarioKind::All)
        {
            const auto ValidResult = Measure::RunScenarioPlan(
                Measure::RunPlan{Settings, Builtins, ScenarioKind::Valid, nullptr});
            const auto ConflictResult = Measure::RunScenarioPlan(
                Measure::RunPlan{Settings, Builtins, ScenarioKind::CarrierRouteConflict, nullptr});
            if (ValidResult == 0)
            {
                if (ConflictResult == 0)
                {
                    return 0;
                }
            }
            return 1;
        }
        return Measure::RunScenarioPlan(
            Measure::RunPlan{Settings, Builtins, Settings.Scenario, nullptr});
    }

} // namespace Prism::Application::Configuration::Perf

/**
 * @brief 运行配置校验对照命令行工具。
 * @param Argc 参数个数。
 * @param Argv 调用期间有效的命令行参数数组。
 * @return 请求帮助或执行成功时为零，测量无效时为一，捕获标准异常时为二。
 */
auto main(const int Argc, char **Argv)
    -> int
{
    try
    {
        Prism::Application::Configuration::Perf::Options Settings;
        if (!Prism::Application::Configuration::Perf::ParseOptions(Argc, Argv, Settings))
        {
            Prism::Application::Configuration::Perf::PrintUsage();
            return 0;
        }
        return Prism::Application::Configuration::Perf::Run(Settings);
    }
    catch (const std::exception &Error)
    {
        std::fprintf(stderr, "[FAIL] %s\n", Error.what());
        Prism::Application::Configuration::Perf::PrintUsage();
        return 2;
    }
}
