/**
 * @file Operation.hpp
 * @brief 密码学原生失败与临时秘密清理。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Utility/Crypto/SecretWipe.hpp>
#include <string>
#include <system_error>

namespace Prism::Crypto::Detail
{
    /** @brief 保留 BoringSSL 错误编号的进程生命周期分类。 */
    class NativeCategory final : public std::error_category
    {
    public:
        /**
         * @brief 标准库分类接口；返回静态名称。
         * @return 存活到程序结束的错误类别名称。
         */
        [[nodiscard]] auto name() const noexcept
            -> const char* override
        {
            return "Prism.Crypto.BoringSSL";
        }

        /**
         * @brief 仅显式诊断时格式化原生错误；密码学热路径不调用。
         * @param Value 待格式化的原生错误编号。
         * @return 原生错误的说明文本。
         */
        [[nodiscard]] auto message(int Value) const
            -> std::string override;
    };

    /**
     * @brief 获取原生错误队列中的最后一个错误并清空队列；须紧接失败的原生调用使用。
     * @param Code 要保留的 Prism 故障码。
     * @return 包含故障码和原生错误码的失败；队列为空时原生错误码为零。
     */
    [[nodiscard]] auto NativeFailure(Fault::Code Code) noexcept
        -> Fault::Failure;

}
