/**
 * @file ValCase.hpp
 * @brief 配置校验对照工具的固定场景和 Parser 语义入口。
 */
#pragma once

#include "ValCompare.hpp"

#include <Prism/Application/Configuration/Config.hpp>
#include <Prism/Composition/Builtin/BuiltSnap.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>

namespace Prism::Application::Configuration::Perf::Scenario
{

    /** @brief 配置解析和校验共用的错误码。 */
    using ConfigurationErrorCode =
        Prism::Application::Configuration::ConfigurationErrorCode;
    /** @brief 被测的配置解析器。 */
    using ConfigurationParser = Prism::Application::Configuration::CfgParser;
    /** @brief 被测的配置校验器。 */
    using ConfigurationValidator = Prism::Application::Configuration::CfgValid;
    /** @brief 配置校验使用的选项。 */
    using ValidationOptions =
        Prism::Application::Configuration::ValidationOptions;
    /** @brief 传给配置校验器的请求。 */
    using ValidationRequest =
        Prism::Application::Configuration::ValidationRequest;
    /** @brief 已冻结的内建能力快照。 */
    using BuiltSnap = Prism::Composition::Builtin::BuiltSnap;
    /** @brief 已冻结内建能力快照的共享所有权。 */
    using SnapshotPointer = std::shared_ptr<const BuiltSnap>;

    /** @brief 场景指纹计算使用的初始值。 */
    inline constexpr std::uint64_t FnvOffset = 14695981039346656037ull;

    /**
     * @brief 保存场景预期的首个错误。
     * @note 使用期间须保持 Path 借用的文本有效。
     */
    struct ExpectedError final
    {
        /** @brief 是否预期出现错误。 */
        bool Invalid{false};
        /** @brief 预期错误码。 */
        ConfigurationErrorCode Code{ConfigurationErrorCode::InvalidConfiguration};
        /** @brief 借用的预期错误路径。 */
        std::string_view Path{};
    };

    /** @brief 描述要生成的配置场景。 */
    struct ScenarioSpec final
    {
        /** @brief 要生成的节点数。 */
        std::size_t Nodes{64};
        /** @brief 计算输入指纹时混入的种子。 */
        std::uint64_t Seed{0};
        /** @brief 要生成的场景类型。 */
        ScenarioKind Kind{ScenarioKind::Valid};
    };

    /** @brief 保存配置场景及其序列化输入和预期结果。 */
    struct Scenario final
    {
        /** @brief 供校验器使用的配置对象。 */
        PrismCfg Configuration{};
        /** @brief 供解析器使用的 JSON 输入。 */
        std::string Json;
        /** @brief 场景中的节点数。 */
        std::size_t Nodes{0};
        /** @brief JSON 输入与种子计算得到的指纹。 */
        std::uint64_t TraceHash{FnvOffset};
        /** @brief 场景类型。 */
        ScenarioKind Kind{ScenarioKind::Valid};
        /** @brief 场景预期的校验结果。 */
        ExpectedError Expected{};
    };

    /** @brief 保存一次解析或校验的首个错误副本。 */
    struct ErrorView final
    {
        /** @brief 是否存在错误。 */
        bool Present{false};
        /** @brief 发生错误时的错误码。 */
        ConfigurationErrorCode Code{ConfigurationErrorCode::InvalidConfiguration};
        /** @brief 发生错误时的路径副本。 */
        std::string Path;
    };

    /**
     * @brief 按场景类型构造解析和校验的预期错误。
     * @param Kind 场景类型。
     * @return 冲突场景的错误预期；其他场景返回无错误预期。
     */
    [[nodiscard]] auto MakeExpectedError(ScenarioKind Kind)
        -> ExpectedError;

    /**
     * @brief 查询场景在命令行和报告中使用的名称。
     * @param Kind 场景类型。
     * @return 静态名称字符串；未识别类型返回 unknown。
     */
    [[nodiscard]] auto ScenarioName(ScenarioKind Kind)
        -> const char*;

    /**
     * @brief 构造并序列化指定的配置场景。
     * @param Spec 节点数、场景类型和指纹种子。
     * @return 包含配置、JSON 和预期结果的场景。
     */
    [[nodiscard]] auto MakeScenario(const ScenarioSpec& Spec)
        -> Scenario;

    /**
     * @brief 加载外部 JSON 并检查其是否符合选定场景。
     * @param Settings 包含输入路径、场景类型和指纹种子的选项。
     * @param Builtins 校验时使用的内建快照。
     * @return 包含输入和预期结果的场景。
     * @note 路径、解码或场景校验失败时抛出异常。
     */
    [[nodiscard]] auto LoadScenario(const Options& Settings, const SnapshotPointer& Builtins)
        -> Scenario;

    /**
     * @brief 创建解析器和校验器共用的选项。
     * @param Builtins 要共享的内建快照。
     * @return 含快照和校验开关的选项。
     */
    [[nodiscard]] auto MakeValidationOptions(const SnapshotPointer& Builtins)
        -> ValidationOptions;

    /**
     * @brief 注册静态内建项并冻结快照。
     * @return 成功时返回快照；注册或冻结失败时返回空指针。
     */
    [[nodiscard]] auto MakeStaticBuiltinSnapshot()
        -> SnapshotPointer;

    /**
     * @brief 将场景 JSON 写入指定路径。
     * @param Path 输出文件路径。
     * @param Contents 要写入的字节。
     * @note 打开或写入失败时抛出异常。
     */
    auto WriteFile(const std::filesystem::path& Path, std::string_view Contents)
        -> void;

    /**
     * @brief 比较同一场景的解析和校验结果。
     * @param ScenarioValue 包含输入及预期错误的场景。
     * @param Builtins 校验时使用的内建快照。
     * @return 两者均符合预期且首错一致时返回 true，否则返回 false。
     */
    [[nodiscard]] auto ValidateScenario(const Scenario& ScenarioValue, const SnapshotPointer& Builtins)
        -> bool;

    /**
     * @brief 从结果中复制首个错误的信息。
     * @tparam ResultType 带值或配置错误的结果类型。
     * @param Result 解析或校验结果。
     * @return 成功时返回无错误的视图，失败时复制错误码和路径。
     */
    template <typename ResultType>
    auto CaptureError(const ResultType& Result)
        -> ErrorView
    {
        if (Result.has_value())
        {
            return {};
        }
        return {true, Result.error().Code, Result.error().Path};
    }

    /**
     * @brief 比较实际错误与场景预期。
     * @param Actual 实际错误。
     * @param Expected 预期错误。
     * @return 均无错误，或均有错误且错误码与路径一致时返回 true；否则返回 false。
     */
    inline auto MatchesExpected(const ErrorView& Actual, const ExpectedError& Expected)
        -> bool
    {
        return Actual.Present == Expected.Invalid &&
               (!Expected.Invalid ||
                (Actual.Code == Expected.Code && Actual.Path == Expected.Path));
    }

    /**
     * @brief 比较两个结果的首个错误。
     * @param Left 第一个错误。
     * @param Right 第二个错误。
     * @return 均无错误，或均有错误且错误码与路径一致时返回 true；否则返回 false。
     */
    inline auto SameError(const ErrorView& Left, const ErrorView& Right)
        -> bool
    {
        return Left.Present == Right.Present &&
               (!Left.Present || (Left.Code == Right.Code && Left.Path == Right.Path));
    }

} // namespace Prism::Application::Configuration::Perf::Scenario
