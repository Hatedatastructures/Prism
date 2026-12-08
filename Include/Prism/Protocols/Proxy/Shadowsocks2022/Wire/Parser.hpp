/**
 * @file Parser.hpp
 * @brief Shadowsocks 2022 请求增量解析状态机。
 */

#pragma once

#include <Prism/Protocols/Proxy/Shadowsocks2022/Types.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Chunk.hpp>

#include <boost/asio/buffer.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <system_error>
#include <vector>

namespace Prism::Shadowsocks2022
{

    /**
     * @brief SS2022 握手消息
     */
    struct Message
    {
        /** @brief 请求目标地址。 */
        Address dst;
        /** @brief 握手中携带的初始载荷。 */
        std::string InitialPayload;
    };

    /**
     * @brief SS2022 握手解析器
     */
    class Parser
    {
    public:
        /**
         * @brief 构造解析器
         * @param Psk 预共享密钥（16 字节）
         */
        explicit Parser(const std::array<std::uint8_t, 16>& Psk);

        /** @brief 销毁解析器并清除预共享密钥及会话密钥。 */
        ~Parser();

        /**
         * @brief 增量喂入
         * @param Buffer 本次输入；调用期间借用。
         * @param[out] ErrorCode 接收 NeedMore 或解析错误；成功时清空。
         * @return 成功时返回累积字节数（含尾随数据）；未完成、失败或已完成时返回零。
         */
        auto Put(boost::asio::const_buffer Buffer, std::error_code& ErrorCode)
            -> std::size_t;

        /**
         * @brief 查询距当前认证阶段结束还需的字节数。
         * @return 所需字节数；完成、失败或已达到边界时返回零。
         */
        [[nodiscard]] auto NextInputSize() const noexcept
            -> std::size_t;

        /**
         * @brief 是否解析完成
         * @return true = 解析完成
         */
        [[nodiscard]] auto IsDone() const
            -> bool
        {
            return Done_;
        }

        /**
         * @brief 解析结果
         * @return 内部消息引用；应在解析完成后读取，并在重置或销毁前使用。
         */
        [[nodiscard]] auto Get() const
            -> const Message&
        {
            return Msg_;
        }

        /**
         * @brief 获取握手固定头时间戳
         * @return 客户端握手时间戳（UTC 秒）
         */
        [[nodiscard]] auto TimeSec() const noexcept
            -> std::uint64_t
        {
            return TimeSec_;
        }

        /**
         * @brief 校验握手时间戳是否在允许窗口内
         * @param TimeWindow 允许的绝对误差（秒），超过 30 秒时按 30 秒核验。
         * @return 时间戳与当前时间的绝对差不超过有效窗口时为 true，否则为 false。
         */
        [[nodiscard]] auto IsTimestampFresh(std::uint64_t TimeWindow) const noexcept
            -> bool;

        /**
         * @brief 重置解析状态
         */
        auto Reset()
            -> void;

        /**
         * @brief 移出握手阶段已初始化且 nonce 已推进至数据面起点的分块解码器。
         * @return 握手完成且尚未移出时返回解码器，否则返回空值。
         */
        [[nodiscard]] auto TakeCodec() noexcept
            -> std::optional<ChunkCodec>;

    private:
        /**
         * @brief 解密固定头并更新时间戳和可变头边界。
         * @param[out] ErrorCode 失败时接收认证或格式错误。
         * @return 固定头通过校验返回 true，否则返回 false。
         */
        [[nodiscard]] auto ParseFixed(std::error_code& ErrorCode)
            -> bool;

        /**
         * @brief 解密可变头并解析目标及初始载荷。
         * @param[out] ErrorCode 失败时接收认证或格式错误。
         * @return 可变头解析成功返回 true，否则返回 false。
         */
        [[nodiscard]] auto ParseVariable(std::error_code& ErrorCode)
            -> bool;

        /**
         * @brief 保存解析失败并清除当前会话密钥。
         * @param[out] ErrorCode 接收失败原因。
         * @param Cause 要保存和交付的错误。
         * @return 始终返回 false。
         */
        [[nodiscard]] auto Fail(std::error_code& ErrorCode, std::error_code Cause) noexcept
            -> bool;

        /** @brief 握手使用的预共享密钥。 */
        std::array<std::uint8_t, 16> Psk_;
        /** @brief 由 salt 和预共享密钥派生的当前会话密钥。 */
        std::array<std::uint8_t, 16> SessionKey_{};
        /** @brief 由会话密钥构造并复用的 AEAD 分块解码器。 */
        std::optional<ChunkCodec> Codec_{};
        /** @brief 累计接收的握手字节及可能的尾随数据。 */
        std::vector<std::uint8_t> Buf_;
        /** @brief 解析出的目标和初始载荷。 */
        Message Msg_{};
        /** @brief 本轮解析保存的失败原因。 */
        std::error_code Failure_{};
        /** @brief 当前认证阶段所需的累计输入字节数。 */
        std::size_t ExpectedSize_{16U + FixedHdrSize};
        /** @brief 从固定头解析出的 UTC 秒时间戳。 */
        std::uint64_t TimeSec_{0};
        /** @brief 是否已成功验证并解析固定头。 */
        bool HasFixedHeader_{false};
        /** @brief 是否已成功解析完整握手。 */
        bool Done_{false};
    };

} // namespace Prism::Shadowsocks2022
