/** @file FlowHelp.hpp @brief Operations JSON owner 共用的私有 ID 编码辅助。 */
#pragma once

#include <Prism/Operations/Http/JsonWriter.hpp>

namespace Prism::Operations::HttpDetail
{
    /**
     * @brief 将强类型 ID 按 JSON decimal-string 合同编码。
     * @tparam Id 提供 Value() 数值的标识类型。
     * @param[in,out] Writer 接收编码结果的写入器。
     * @param Value 按值接收的标识。
     * @return 写入完成为 true；转换或预算失败为 false，可能留下部分片段。
     */
    template <typename Id>
    [[nodiscard]] inline auto AppendId(JsonWriter& Writer, const Id Value)
        -> bool
    {
        return Writer.Decimal(Value.Value());
    }
}
