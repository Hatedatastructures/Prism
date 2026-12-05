/**
 * @file Parser.hpp
 * @brief VLESS 增量请求解析器。
 */

#pragma once

#include <boost/asio/buffer.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <system_error>
#include <vector>

#include <Prism/Protocols/Vless/Types.hpp>

namespace Prism::Vless
{

    namespace Net = boost::asio;

    /**
     * @brief VLESS 增量解析器保存的消息结果。
     */
    struct Message
    {
        /** @brief 用户 UUID（16 字节）。 */
        std::array<std::uint8_t, UuidLen> uuid{};
        /** @brief 请求命令。 */
        std::uint8_t cmd{CmdTcp};
        /** @brief 目标地址。 */
        Address dst;
        /** @brief 解析是否成功。 */
        bool valid{false};
    };

    /**
     * @brief VLESS 帧解析器（wire 到对象，Beast 风格）
     * @details Put 可跨多次调用接收半帧；完成后保留解析结果。
     */
    class Parser
    {
    public:
        /**
         * @brief 构造解析器
         * @param Uuid 期望的用户 UUID（校验用）
         * @param ValidateUuid 是否校验 wire UUID
         */
        explicit Parser(
            const std::array<std::uint8_t, UuidLen>& Uuid,
            const bool ValidateUuid = true);

        /**
         * @brief 增量喂入
         * @param Buffer 本次输入；调用期间借用。
         * @param[out] ErrorCode 数据不足或解析失败时接收错误，否则清空。
         * @return 成功时返回本次输入中属于请求头的字节数；未完成、失败或已完成时返回零。
         */
        auto Put(
            Net::const_buffer Buffer,
            std::error_code& ErrorCode)
            -> std::size_t;

        /**
         * @brief 检查请求头是否解析完成。
         * @return 已完成时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsDone() const
            -> bool
        {
            return Done_;
        }

        /**
         * @brief 获取解析结果
         * @return 内部消息引用；应在解析完成后读取，并在重置或销毁前使用。
         */
        [[nodiscard]] auto Get() const
            -> const Message&
        {
            return Msg_;
        }

        /**
         * @brief 重置解析器
         * @details 清空内部缓冲与解析状态，可复用同一解析器。
         */
        auto Reset()
            -> void;

    private:
        /** @brief 启用 UUID 校验时使用的预期值。 */
        std::array<std::uint8_t, UuidLen> Uuid_;
        /** @brief 自上次重置以来累积的输入字节。 */
        std::vector<std::uint8_t> Buf_;
        /** @brief 保存的解析结果。 */
        Message Msg_{};
        /** @brief 是否校验请求头中的 UUID。 */
        bool ValidateUuid_{true};
        /** @brief 是否已成功解析请求头。 */
        bool Done_{false};
    };

} // namespace Prism::Vless
