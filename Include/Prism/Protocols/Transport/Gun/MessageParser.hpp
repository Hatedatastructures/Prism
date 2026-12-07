/**
 * @file MessageParser.hpp
 * @brief 未压缩 gRPC 消息的增量解析器。
 */
#pragma once

#include <Prism/Protocols/Transport/Gun/GrpcApi.hpp>
#include <Prism/Protocols/Transport/Gun/Wire.hpp>

#include <array>
#include <cstddef>
#include <span>
#include <vector>

namespace Prism::Gun::Grpc
{

    /** @brief 增量解析未压缩的 gRPC 消息，保留未完成的帧。 */
    class MsgDecoder final
    {
    public:
        /**
         * @brief 创建消息解析器。
         * @param MaxMessageBytes 单条消息允许的最大载荷字节数。
         */
        explicit MsgDecoder(const std::size_t MaxMessageBytes = DefaultMaxMessageBytes)
            : MaxMessageBytes_(MaxMessageBytes)
        {
        }

        /**
         * @brief 喂入字节并提取完整消息。
         * @param Data 待解析的字节，调用期间保持有效。
         * @param[in,out] Messages 追加完整载荷；失败前已追加的消息仍保留。
         * @return 输入可接受时返回 true；压缩标志非零或消息超限时返回 false。
         * @note 返回 false 后不会重置当前帧状态；继续解析须使用新的解析器。
         */
        [[nodiscard]] auto Feed(std::span<const std::byte> Data,
            std::vector<std::vector<std::byte>>& Messages)
            -> bool;

        /**
         * @brief 查询是否没有未完成的消息。
         * @return 无待解析帧时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Empty() const noexcept
            -> bool
        {
            return HeaderBytes_ == 0U && !HasExpectedLength_ && Payload_.empty();
        }

    private:
        /** @brief 单条消息允许的最大载荷字节数。 */
        std::size_t MaxMessageBytes_;

        /** @brief 正在解析的五字节 gRPC 消息头。 */
        std::array<std::byte, 5> Header_{};
        /** @brief 已收到的消息头字节数。 */
        std::size_t HeaderBytes_{0};
        /** @brief 当前消息声明的载荷字节数。 */
        std::size_t ExpectedLength_{0};
        /** @brief 是否已读出当前消息的载荷长度。 */
        bool HasExpectedLength_{false};
        /** @brief 当前消息已收到的载荷。 */
        std::vector<std::byte> Payload_;
    };

} // namespace Prism::Gun::Grpc
