/**
 * @file SecretBuffer.hpp
 * @brief 账户秘密材料的受控字节存储。
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace Prism::Account
{

    /** @brief 独占持有秘密字节，并在替换或销毁时清理当前内容。 */
    class SecretBuffer final
    {
    public:
        /** @brief 构造空的秘密存储。 */
        SecretBuffer() = default;

        /**
         * @brief 复制文本字节到秘密存储。
         * @param Value 要复制的文本。
         */
        explicit SecretBuffer(std::string_view Value);

        /**
         * @brief 复制字节到秘密存储。
         * @param Value 要复制的字节。
         */
        explicit SecretBuffer(std::span<const std::byte> Value);

        /** @brief 清理本对象当前持有的秘密字节。 */
        ~SecretBuffer();

        /**
         * @brief 禁止复制秘密存储。
         * @param 1 被禁止复制的秘密存储。
         */
        SecretBuffer(const SecretBuffer&) = delete;

        /**
         * @brief 禁止通过复制替换秘密存储。
         * @param 1 被禁止复制的秘密存储。
         * @return 此操作已禁用。
         */
        auto operator=(const SecretBuffer&) -> SecretBuffer& = delete;

        /**
         * @brief 移交秘密存储。
         * @param Other 移出字节的对象。
         */
        SecretBuffer(SecretBuffer&& Other) noexcept;

        /**
         * @brief 清理当前内容并接管另一对象的存储。
         * @param Other 移出字节的对象；自赋值时无操作。
         * @return 当前对象。
         */
        auto operator=(SecretBuffer&& Other) noexcept -> SecretBuffer&;

        /**
         * @brief 借用持有的秘密字节。
         * @return 字节视图；在存储被移动、替换或销毁前有效。
         */
        [[nodiscard]] auto View() const noexcept
            -> std::span<const std::byte>
        {
            return Bytes_;
        }

        /**
         * @brief 查询秘密材料的长度。
         * @return 当前持有的字节数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            return Bytes_.size();
        }

        /**
         * @brief 获取脱敏描述。
         * @return 指向静态字符串的脱敏视图，生命周期覆盖程序运行，不含秘密材料。
         */
        [[nodiscard]] auto Redacted() const noexcept
            -> std::string_view
        {
            return "[redacted]";
        }

    private:
        /** @brief 清理当前字节并清空存储。 */
        auto Clear() noexcept
            -> void;

        /** @brief 本对象独占的秘密字节。 */
        std::vector<std::byte> Bytes_;
    };

} // namespace Prism::Account
