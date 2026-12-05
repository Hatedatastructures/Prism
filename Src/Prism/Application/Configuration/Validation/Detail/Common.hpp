/**
 * @file Common.hpp
 * @brief 配置校验共享的错误、标识符和文本规则。
 */
#pragma once

#include <Prism/Application/Configuration/CfgError.hpp>
#include <Prism/Application/Configuration/Validation/ValTypes.hpp>

#include <string>
#include <string_view>
#include <vector>
#include <unordered_set>
#include <utility>

namespace Prism::Application::Configuration::Validation
{

    /** @brief 配置校验的成功或配置错误。 */
    using Result = Prism::Application::Configuration::ValidationResult;

    /**
     * @brief 生成配置校验失败结果。
     * @param Code 配置错误分类。
     * @param Path 按值接收的配置路径。
     * @param Message 按值接收的错误说明。
     * @return 包含分类、路径和说明的失败结果。
     */
    [[nodiscard]] inline auto Failure(const ConfigurationErrorCode Code, std::string Path,
                                      std::string Message)
        -> Result
    {
        return std::unexpected(MakeConfigurationError(Code, std::move(Path), std::move(Message)));
    }

    /**
     * @brief 检查必填文本是否非空。
     * @param Value 同步借用的待检查文本。
     * @param Path 同步借用的配置路径。
     * @param Message 同步借用的缺失说明。
     * @return 非空时成功；空文本返回 MissingField。
     */
    [[nodiscard]] inline auto RequireText(const std::string& Value, const std::string& Path,
                                          const std::string_view Message)
        -> Result
    {
        if (Value.empty())
        {
            return Failure(ConfigurationErrorCode::MissingField, Path, std::string(Message));
        }
        return {};
    }

    /**
     * @brief 将非空且未重复的标识加入集合。
     * @param[in,out] Ids 同步借用并在成功时更新的标识集合。
     * @param Id 同步借用的待登记标识。
     * @param Path 同步借用的配置路径。
     * @return 登记成功时无值；空标识返回 InvalidValue，重复返回 DuplicateId。
     */
    [[nodiscard]] inline auto AddId(std::unordered_set<std::string>& Ids, const std::string& Id,
                                    const std::string& Path)
        -> Result
    {
        if (Id.empty())
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Path, "Id is required");
        }
        if (!Ids.insert(Id).second)
        {
            return Failure(ConfigurationErrorCode::DuplicateId, Path, "duplicate configuration Id");
        }
        return {};
    }

} // namespace Prism::Application::Configuration::Validation
