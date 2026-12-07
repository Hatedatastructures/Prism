/**
 * @file Parser.hpp
 * @brief Trojan 请求增量解析器。
 */

#pragma once

#include <Prism/Protocols/Proxy/Trojan/Types.hpp>

#include <boost/asio/buffer.hpp>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace Prism::Trojan
{

    /**
     * @brief 增量解析 Trojan 请求头。
     */
    class Parser
    {
    public:
        /**
         * @brief 构造解析器。
         * @param Password 派生预期 SHA-224 凭据时读取的密码视图；仅在构造期间使用。
         * @param ValidateCredential 是否校验请求中的凭据。
         */
        explicit Parser(std::string_view Password, const bool ValidateCredential = true);

        /**
         * @brief 设置派生凭据并重置解析状态。
         * @param CredentialValue 供凭据比较的文本，调用时复制进解析器。
         * @param ValidateCredential 是否在解析时校验凭据。
         */
        auto SetCredential(std::string_view CredentialValue, const bool ValidateCredential)
            -> void;

        /**
         * @brief 借用请求中携带的凭据文本。
         * @return 解析完成时返回输入副本中的凭据视图，否则为空；禁用内置校验时内容尚未认证。
         * @note 重置、移动或销毁解析器后视图失效。
         */
        [[nodiscard]] auto CredentialValue() const noexcept
            -> std::string_view;

        /**
         * @brief 向解析器追加输入并尝试解析请求头。
         * @param Buffer 调用期间复制的输入数据。
         * @param[out] ErrorCode 本次调用先清空；数据不足时为 NeedMore，失败时为对应解析或认证错误。
         * @return 成功时返回本次输入中属于请求头的字节数；未完成、失败或已完成时为 0。
         * @note 数据不足时输入已缓存，即使返回值为 0 也不应重复提交。
         */
        auto Put(boost::asio::const_buffer Buffer, std::error_code& ErrorCode)
            -> std::size_t;

        /**
         * @brief 查询请求头是否解析完成。
         * @return 完成时为 true，否则为 false。
         */
        [[nodiscard]] auto IsDone() const
            -> bool
        {
            return Done_;
        }

        /**
         * @brief 获取解析结果。
         * @return IsDone() 为 true 时返回请求头，未完成时返回默认值；Reset 后清空，移动或销毁后原结果不再保证有效。
         */
        [[nodiscard]] auto Get() const
            -> const RequestHeader&
        {
            return Msg_;
        }

        /**
         * @brief 清空输入与解析结果，保留凭据校验配置。
         */
        auto Reset()
            -> void;

    private:
        /** @brief 预期的请求凭据。 */
        std::string Cred_;
        /** @brief 已接收的请求数据。 */
        std::vector<std::uint8_t> Buf_;
        /** @brief 当前解析结果。 */
        RequestHeader Msg_{};
        /** @brief 是否检查请求凭据。 */
        bool ValidateCredential_{true};
        /** @brief 是否已完成解析。 */
        bool Done_{false};
    };

} // namespace Prism::Trojan
