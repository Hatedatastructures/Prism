/**
 * @file UuidPicker.hpp
 * @brief 标准 provider 的冷凭据材料投影。
 */
#pragma once

#include <Prism/Account/Binding.hpp>
#include <Prism/Account/Material.hpp>
#include <Prism/Account/Usage/Index.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string_view>

namespace Prism::Protocols::Common
{
    /** @brief 将首个长度为 16 字节的凭据复制到调用方结果。 */
    class UuidPicker final
    {
    public:
        /**
         * @brief 创建借用结果位置的收集器。
         * @param[out] Result 接收凭据的结果，须在收集器使用期间保持有效。
         */
        explicit UuidPicker(std::optional<std::array<std::uint8_t, 16>>& Result);

        /**
         * @brief 在结果为空时复制首个长度匹配的凭据。
         * @param 1 凭据所属的账户绑定，此收集器不使用该参数。
         * @param Material 待检查的凭据材料。
         */
        auto operator()(const std::shared_ptr<const Prism::Account::AccountBinding>&,
            const Prism::Account::CredentialMaterial& Material) const
            -> void;

    private:
        /** @brief 借用的调用方结果位置。 */
        std::optional<std::array<std::uint8_t, 16>>& Result_;
    };

    /**
     * @brief 从凭据索引中选择首个长度有效的 UUID 凭据。
     * @param Credentials 待枚举的凭据索引。
     * @return 返回复制的 UUID 字节；枚举失败或没有合适凭据时返回空值。
     */
    [[nodiscard]] auto FirstUuidCredential(const Prism::Account::CredentialIndexView& Credentials)
        -> std::optional<std::array<std::uint8_t, 16>>;

    /**
     * @brief 解析标准 36 字符 UUID 文本为 16 字节。
     * @param Text 含四个固定位置连字符的 36 字符文本。
     * @return 格式有效时返回 16 字节 UUID，否则返回空值。
     */
    [[nodiscard]] auto ParseUuid(std::string_view Text) noexcept
        -> std::optional<std::array<std::uint8_t, 16>>;
} // namespace Prism::Protocols::Common
