/**
 * @file Operation.hpp
 * @brief 密码学原生失败与临时秘密清理。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <cstdint>
#include <span>
#include <string>
#include <system_error>

namespace Prism::Crypto
{
    /**
     * @brief 借用秘密缓冲并在析构时擦除，不拥有内存且不可复制或转移。
     * @details 输入须存活至本对象析构。
     * @note 其他位置的秘密副本不由本对象擦除。
     */
    class SecretWipe final
    {
    public:
        /**
         * @brief 借用待擦除的秘密字节。
         * @param Bytes 调用方持有的可写缓冲，须存活至本对象析构。
         */
        explicit SecretWipe(const std::span<std::uint8_t> Bytes) noexcept : Bytes_(Bytes)
        {
        }

        /**
         * @brief 禁止复制擦除责任。
         * @param 1 被禁止复制的作用域。
         */
        SecretWipe(const SecretWipe&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的作用域。
         * @return 此操作已禁用。
         */
        auto operator=(const SecretWipe&) -> SecretWipe& = delete;

        /** @brief 使用 OPENSSL_cleanse 擦除借用的字节。 */
        ~SecretWipe();

    private:
        /** @brief 调用方持有的秘密字节。 */
        std::span<std::uint8_t> Bytes_;
    };
} // namespace Prism::Crypto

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

} // namespace Prism::Crypto::Detail
