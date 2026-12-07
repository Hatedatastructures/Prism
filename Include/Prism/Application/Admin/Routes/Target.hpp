/**
 * @file Target.hpp
 * @brief 管理 HTTP 目标的借用解析视图和路由值。
 */
#pragma once

#include <Prism/Application/Admin/Model/QueryPage.hpp>
#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Application/Admin/Routes/RequestParser.hpp>

#include <array>
#include <cstddef>
#include <optional>
#include <string_view>
#include <variant>

namespace Prism::Operations::RouteDispatch
{
    /** @brief 借用请求目标中一个查询参数的名称和值。 */
    struct QueryParameter final
    {
        /** @brief 参数名称。 */
        std::string_view Name{};
        /** @brief 参数值。 */
        std::string_view Value{};
    };

    /** @brief 固定容量 target 视图；所有 string_view 借用同一请求缓冲区。 */
    struct TargetParts final
    {
        /** @brief 借用的路径片段。 */
        std::array<std::string_view, 10> Segments{};
        /** @brief 已解析的路径片段数。 */
        std::size_t SegmentCount{0};
        /** @brief 借用的查询参数。 */
        std::array<QueryParameter, 16> Parameters{};
        /** @brief 已解析的查询参数数目。 */
        std::size_t ParameterCount{0};
    };

    /** @brief 管理路由解析失败时返回的状态和消息。 */
    struct RouteFailure final
    {
        /** @brief HTTP 状态码。 */
        int Status{400};
        /** @brief 借用的错误消息。 */
        std::string_view Message{"bad_request"};
    };

    /** @brief 查询操作状态的目标和请求关联标识。 */
    struct OperationStatusRoute final
    {
        /** @brief 要查询的操作标识。 */
        OperationId Operation{};
        /** @brief 本次请求的关联标识。 */
        Prism::RequestId Correlation{};
    };

    /** @brief 解析后的查询、命令或操作状态路由。 */
    using RouteValue = std::variant<Query, Command, OperationStatusRoute>;

    /**
     * @brief 查找首个同名查询参数。
     * @param Parts 已解析的目标视图；ParameterCount 不得超过参数数组容量。
     * @param Name 要查找的参数名称。
     * @return 参数值视图；未找到时返回空值，视图借用参数所指向的文本。
     */
    [[nodiscard]] auto FindParameter(const TargetParts& Parts, const std::string_view Name)
        -> std::optional<std::string_view>;

    /**
     * @brief 解析请求目标的路径和查询参数。
     * @param Target 原始目标文本，使用输出视图期间须保持有效且不变。
     * @param[out] Parts 接收解析后的视图；失败时可能保留部分结果。
     * @return 格式和容量均有效时返回 true，否则返回 false。
     */
    [[nodiscard]] auto ParseTarget(const std::string_view Target, TargetParts& Parts)
        -> bool;

    /**
     * @brief 解析查询参数中的布尔值。
     * @param Text 待解析文本，接受 true、false、1 或 0。
     * @param[out] Result 接收解析值；失败时不变。
     * @return 文本有效时返回 true，否则返回 false。
     */
    [[nodiscard]] auto ParseBoolean(const std::string_view Text, bool& Result)
        -> bool;

    /** @brief 同一 target 的无分配数值读取器；引用只在同步 route 构造期间有效。 */
    class TargetParameterReader final
    {
    public:
        /**
         * @brief 借用已解析的目标视图。
         * @param Parts 目标视图及其引用的文本，须在读取器使用期间保持有效。
         */
        explicit TargetParameterReader(const TargetParts& Parts);

        /**
         * @brief 读取十进制无符号参数，缺失时使用默认值。
         * @tparam Value 接收数值的类型。
         * @param Name 参数名称。
         * @param Default 参数缺失时使用的值。
         * @param[out] Result 接收解析值或默认值；解析失败时不变。
         * @return 读取成功或参数缺失时返回 true，格式或范围无效时返回 false。
         */
        template <typename Value>
        [[nodiscard]] auto Unsigned(const std::string_view Name, const Value Default, Value& Result) const
            -> bool
        {
            const auto Parameter = FindParameter(Parts_, Name);
            if (!Parameter)
            {
                Result = Default;
                return true;
            }
            return RequestParserDetail::ParseUnsigned(*Parameter, Result);
        }

        /**
         * @brief 读取布尔参数，缺失时使用默认值。
         * @param Name 参数名称。
         * @param Default 参数缺失时使用的值。
         * @param[out] Result 接收解析值或默认值；解析失败时不变。
         * @return 读取成功或参数缺失时返回 true，格式无效时返回 false。
         */
        [[nodiscard]] auto Boolean(const std::string_view Name, const bool Default, bool& Result) const
            -> bool;

    private:
        /** @brief 读取器借用的目标视图。 */
        const TargetParts& Parts_;
    };

    /**
     * @brief 从查询参数读取分页请求。
     * @param Parts 已解析的目标视图。
     * @param[out] Page 接收游标和上限；失败时不变。
     * @return 参数有效时返回 true，否则返回 false。
     * @details 缺省游标为 0，上限为 50。
     */
    [[nodiscard]] auto MakePage(const TargetParts& Parts, PageRequest& Page)
        -> bool;
} // namespace Prism::Operations::RouteDispatch
