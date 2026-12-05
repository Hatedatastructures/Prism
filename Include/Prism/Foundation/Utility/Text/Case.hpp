/** @file Case.hpp
 * @brief 受控标识的一次 ASCII PascalCase 转换，输出能力由调用方提供。
 */
#pragma once
#include <string_view>

namespace Prism::Text
{
    /**
     * @brief 转换受控标识，不改写用户身份、地址或原生错误。
     * @tparam Writer 接收单个字符的输出器类型。
     * @param Input 调用期间借用的标识；下划线和连字符作为分隔符移除。
     * @param Output 按顺序接收转换后的字符；每段首字符为 ASCII 小写字母时转为大写。
     */
    template <typename Writer>
    inline auto TransformPascalCase(const std::string_view Input,
                                    Writer&& Output) noexcept(noexcept(Output(' ')))
        -> void
    {
        bool Capitalize = true;
        for (const auto Raw : Input)
        {
            auto Character = static_cast<unsigned char>(Raw);
            if (Character == '_' || Character == '-')
            {
                Capitalize = true;
                continue;
            }
            if (Capitalize && Character >= 'a' && Character <= 'z')
            {
                Character -= 'a' - 'A';
            }
            Output(static_cast<char>(Character));
            Capitalize = false;
        }
    }
}
