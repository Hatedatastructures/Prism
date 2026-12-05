/**
 * @file ReqCodec.hpp
 * @brief VMess 请求头和请求握手状态机
 */

#pragma once

#include <Prism/Foundation/Error.hpp>
#include <Prism/Contract/Ingress/StrmFact.hpp>
#include <Prism/Protocols/Vmess/Types.hpp>

#include <boost/asio/buffer.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Vmess
{

    namespace Net = boost::asio;

    /**
     * @brief 请求头附加元数据（IV + Key + V + Padding）
     */
    struct RequestMeta
    {
        /** @brief 借用的 16 字节请求 IV。 */
        std::span<const std::uint8_t, 16> iv;
        /** @brief 借用的 16 字节请求密钥。 */
        std::span<const std::uint8_t, 16> key;
        /** @brief 响应头校验字节。 */
        std::uint8_t v{0};
        /** @brief 要写入的填充字节数。 */
        std::uint8_t p{0};
    };

    /**
     * @brief 编码请求头明文
     * @param Header 请求头
     * @param Metadata 附加元数据；其 IV 和密钥在调用期间须有效。
     * @return 含 FNV1a 校验的明文；地址无效或长度溢出时返回空数组。
     */
    [[nodiscard]] auto BuildRequestHeader(const RequestHeader& Header, const RequestMeta& Metadata)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 解析出的请求头元数据
     */
    struct RequestMetaOut
    {
        /** @brief 请求 IV。 */
        std::array<std::uint8_t, 16> iv{};
        /** @brief 请求密钥。 */
        std::array<std::uint8_t, 16> key{};
        /** @brief 响应头校验字节。 */
        std::uint8_t v{0};
    };

    /**
     * @brief 解析请求头明文并校验 FNV1a
     * @param Data 明文
     * @param[out] Header 输出请求头；失败时可能已部分写入。
     * @param[out] Metadata 输出元数据；失败时可能已部分写入。
     * @return 成功返回 None；数据不足、格式或校验错误时返回对应错误。
     */
    [[nodiscard]] auto ParseRequestHeader(std::span<const std::uint8_t> Data, RequestHeader& Header,
                                          RequestMetaOut& Metadata)
        -> Error;

    /**
     * @brief VMess 握手消息
     */
    struct Message
    {
        /** @brief 用于请求认证的 UUID。 */
        std::array<std::uint8_t, 16> uuid{};
        /** @brief 请求数据层 nonce。 */
        std::array<std::uint8_t, 16> RequestNonce{};
        /** @brief 请求数据层密钥。 */
        std::array<std::uint8_t, 16> RequestKey{};
        /** @brief 请求命令。 */
        std::uint8_t Cmd{static_cast<std::uint8_t>(Command::Tcp)};
        /** @brief 请求目标地址。 */
        Address dst;
        /** @brief 响应头校验字节。 */
        std::uint8_t RespHeader{0};
        /** @brief 已验证的加密 AuthID。 */
        std::array<std::uint8_t, AuthHeaderLen> AuthId{};
        /** @brief 请求头 option 位。 */
        std::uint8_t Option{0};
    };

    /** @brief 单次识别的拥有型结果；只允许原 binding 的接入消费。 */
    struct PreparedRequest final : Prism::Contract::PreparedIngress
    {
        /**
         * @brief 保存识别出的请求、握手字节及其绑定。
         * @param Value 按值接收的已解析请求。
         * @param Header 按值接收的握手字节。
         * @param Owner 产生此结果的共享绑定。
         */
        PreparedRequest(Message Value, std::vector<std::uint8_t> Header, std::shared_ptr<const void> Owner)
            : Request(std::move(Value)), Wire(std::move(Header)), Consumed(Wire.size()),
              Binding(std::move(Owner))
        {
        }

        /** @brief 已解析的请求。 */
        Message Request;
        /** @brief 识别阶段保存的握手字节。 */
        std::vector<std::uint8_t> Wire;
        /** @brief 保存的握手字节数。 */
        std::size_t Consumed{0};
        /** @brief 产生该结果的 binding。 */
        std::shared_ptr<const void> Binding;
        /** @brief 是否已经领取该结果。 */
        mutable std::atomic_bool ConsumedOnce{false};

        /**
         * @brief 尝试领取识别结果。
         * @return 首次领取返回 true，后续调用返回 false。
         */
        [[nodiscard]] auto TryConsume() const noexcept
            -> bool
        {
            return !ConsumedOnce.exchange(true, std::memory_order_acq_rel);
        }
    };

    /**
     * @brief VMess 握手解析器
     */
    class Parser
    {
    public:
        /**
         * @brief 构造
         * @param Uuid 客户端 UUID
         */
        explicit Parser(const std::array<std::uint8_t, 16>& Uuid);

        /**
         * @brief 增量喂入
         * @param Buffer 输入缓冲区
         * @param[out] Ec 接收 NeedMore 或解析错误；成功时清空。
         * @return 成功时返回累积字节数（含尾随数据）；未完成或失败时返回零。
         */
        auto Put(Net::const_buffer Buffer, std::error_code& Ec)
            -> std::size_t;

        /**
         * @brief 查询到下一解析边界还需的字节数。
         * @return 所需字节数；已完成或当前已达到边界时为零。
         */
        [[nodiscard]] auto Needed() const noexcept
            -> std::size_t
        {
            if (Done_ || Buf_.size() >= Required_)
            {
                return 0;
            }
            return Required_ - Buf_.size();
        }

        /**
         * @brief 查询下一解析边界的总长度。
         * @return 等待更多字节时返回边界，否则返回空值。
         */
        [[nodiscard]] auto Required() const noexcept
            -> std::optional<std::size_t>
        {
            if (!WaitingForBytes_)
            {
                return std::nullopt;
            }
            return Required_;
        }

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
         * @brief 查询已认证握手头的长度。
         * @return 成功时返回握手头字节数，不含尾随数据；完成前返回零。
         */
        [[nodiscard]] auto Consumed() const noexcept
            -> std::size_t
        {
            if (Done_)
            {
                return Required_;
            }
            return 0U;
        }

        /**
         * @brief 解析结果
         * @return 内部消息引用；重新 Reset 或销毁解析器后不应继续使用。
         */
        [[nodiscard]] auto Get() const
            -> const Message&
        {
            return Msg_;
        }

        /**
         * @brief 重置解析状态
         */
        auto Reset()
            -> void;

    private:
        /** @brief 握手认证使用的客户端 UUID。 */
        std::array<std::uint8_t, 16> Uuid_;
        /** @brief 累计接收的握手字节及可能的尾随数据。 */
        std::vector<std::uint8_t> Buf_;
        /** @brief 解析出的 VMess 握手请求。 */
        Message Msg_{};
        /** @brief 当前解析边界所需的累计输入字节数。 */
        std::size_t Required_{16U + 18U + 8U + 18U};
        /** @brief 是否已从认证长度头确定完整请求边界。 */
        bool LengthKnown_{false};
        /** @brief 是否已成功解析完整握手。 */
        bool Done_{false};
        /** @brief 当前是否因输入不足等待下一解析边界。 */
        bool WaitingForBytes_{false};
    };

} // namespace Prism::Vmess
