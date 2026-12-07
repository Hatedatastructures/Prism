/**
 * @file ResponseFraming.hpp
 * @brief HTTP/1.1 源站响应消息定界状态机。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Http/ResponseFields.hpp>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Http11
{

    /**
     * @enum ForwardResponseMethod
     * @brief 请求方法对响应正文规则的影响
     */
    enum class ForwardResponseMethod : std::uint8_t
    {
        /** @brief 按普通请求的方法判断响应正文。 */
        Other,
        /** @brief 按 HEAD 请求处理无正文响应。 */
        Head,
    };

    /**
     * @struct ForwardResponseFramingOptions
     * @brief 响应定界策略
     */
    struct ForwardResponseFramingOptions final
    {
        /** @brief 用于确定响应正文规则的请求方法。 */
        ForwardResponseMethod RequestMethod{ForwardResponseMethod::Other};
        /** @brief 是否允许 101 响应进入隧道状态。 */
        bool AllowUpgrade{false};
        /** @brief 是否复制解析正文及隧道字节；为 false 时只计算边界。 */
        bool CaptureBody{false};
        /** @brief 状态行与响应字段的累计字节上限。 */
        std::size_t MaxHeaderBytes{std::numeric_limits<std::size_t>::max()};
        /** @brief 启用捕获时，解析正文及隧道字节的累计上限。 */
        std::size_t MaxDecodedBodyBytes{65536U};
        /** @brief chunk 和 trailer 定界信息的累计字节上限。 */
        std::size_t MaxFramingBytes{std::numeric_limits<std::size_t>::max()};
    };

    /**
     * @struct ForwardResponseConsumeResult
     * @brief 一次增量输入的消费结果。
     */
    struct ForwardResponseConsumeResult final
    {
        /** @brief 本次可原样转发的输入前缀字节数。 */
        std::size_t Accepted{0};
        /** @brief 消息错误；非 None 时调用方先处理 Accepted 前缀再结束传输。 */
        Error ErrorCode{Error::None};
        /** @brief 本次结果是否报告消息已完成；与错误同时出现时当前状态可能已转为失败。 */
        bool Complete{false};
    };

    /**
     * @class ResponseFraming
     * @brief 解析响应状态行、字段、正文和 Upgrade 的消息边界。
     */
    class ResponseFraming final
    {
    public:
        /**
         * @brief 根据请求方法和限制初始化定界状态机。
         * @param Options 按值接收的响应定界策略。
         */
        explicit ResponseFraming(ForwardResponseFramingOptions Options);

        /**
         * @brief 定界状态机不可复制构造。
         * @param 1 源状态机。
         */
        ResponseFraming(const ResponseFraming&) = delete;

        /**
         * @brief 定界状态机不可复制赋值。
         * @param 1 源状态机。
         * @return 已删除操作不产生结果。
         */
        auto operator=(const ResponseFraming&) -> ResponseFraming& = delete;

        /**
         * @brief 增量消费源站响应 wire 字节
         * @param Buffer 调用期间借用的源站输入。
         * @return 已接受的前缀、消息错误和完成状态；错误时仍可能有可转发前缀。
         * @note 触发定界错误的字节也可能计入前缀；前缀不代表语法全部有效。
         */
        [[nodiscard]] auto Consume(std::span<const std::byte> Buffer)
            -> ForwardResponseConsumeResult;

        /**
         * @brief 通知源站 clean EOF
         * @return 已完成、close-delimited 或 tunnel 结束时为 None；失败保留原错误，其余返回截断错误。
         */
        [[nodiscard]] auto EndOfInput() noexcept
            -> Error;

        /**
         * @brief 查询消息是否已完成。
         * @return 当前阶段为完成时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsComplete() const noexcept
            -> bool
        {
            return State_ == State::Complete;
        }

        /**
         * @brief 查询是否处于 Upgrade 隧道阶段。
         * @return 当前处于隧道阶段时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsTunnel() const noexcept
            -> bool
        {
            return State_ == State::Tunnel;
        }

        /**
         * @brief 查询定界是否失败。
         * @return 当前阶段为失败时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsFailed() const noexcept
            -> bool
        {
            return State_ == State::Failed;
        }

        /**
         * @brief 查询最终响应头是否已经解析。
         * @return 最终响应头已解析时为 true，否则为 false；101 响应也视为最终响应。
         */
        [[nodiscard]] auto HasFinalResponseHeaders() const noexcept
            -> bool
        {
            return FinalResponseHeadersReady_;
        }

        /**
         * @brief 查询已解析的最终响应状态码。
         * @return 最终状态码；仅在 HasFinalResponseHeaders() 为 true 后有效。
         */
        [[nodiscard]] auto StatusCode() const noexcept
            -> int
        {
            return StatusCode_;
        }

        /**
         * @brief 借用已解析的最终响应字段。
         * @return 字段引用，有效期不超过本对象；仅在 HasFinalResponseHeaders() 为 true 后读取。
         */
        [[nodiscard]] auto ResponseFields() const noexcept
            -> const Prism::Http11::ResponseFields&
        {
            return ResponseFields_;
        }

        /**
         * @brief 转移已捕获的解析正文所有权。
         * @return 与本状态机解耦的字节数组；未捕获时为空。
         */
        [[nodiscard]] auto TakeDecodedBody() noexcept
            -> std::vector<std::uint8_t>
        {
            return std::move(DecodedBody_);
        }

    private:
        /** @brief HTTP 响应报文解析的阶段。 */
        enum class State : std::uint8_t
        {
            /** @brief 读取状态行和响应字段。 */
            Header,
            /** @brief 读取指定长度的正文。 */
            ContentLength,
            /** @brief 读取下一个 chunk 的长度行。 */
            ChunkSize,
            /** @brief 读取当前 chunk 的数据。 */
            ChunkData,
            /** @brief 读取当前 chunk 数据后的 CRLF。 */
            ChunkDataCrlf,
            /** @brief 读取末尾 chunk 的 trailer 字段。 */
            ChunkTrailer,
            /** @brief 正文由源站关闭界定。 */
            CloseDelimited,
            /** @brief Upgrade 成功后的隧道字节。 */
            Tunnel,
            /** @brief 当前消息已完成。 */
            Complete,
            /** @brief 已记录定界错误。 */
            Failed,
        };

        /**
         * @brief 消费一个响应头字节，完成后解析响应头。
         * @param Byte 待消费的字节。
         * @return 成功为 None，否则为定界或长度错误。
         */
        [[nodiscard]] auto ConsumeHeaderByte(std::byte Byte)
            -> Error;

        /**
         * @brief 消费一个 chunk 长度行字节。
         * @param Byte 待消费的字节。
         * @return 成功为 None，否则为定界或长度错误。
         */
        [[nodiscard]] auto ConsumeChunkSizeByte(std::byte Byte)
            -> Error;

        /**
         * @brief 消费并验证 chunk 数据后的一个 CRLF 字节。
         * @param Byte 待消费的字节。
         * @return 成功为 None，否则为定界或长度错误。
         */
        [[nodiscard]] auto ConsumeChunkDataCrlfByte(std::byte Byte)
            -> Error;

        /**
         * @brief 消费一个 trailer 行字节。
         * @param Byte 待消费的字节。
         * @return 成功为 None，否则为定界或长度错误。
         */
        [[nodiscard]] auto ConsumeTrailerByte(std::byte Byte)
            -> Error;

        /**
         * @brief 解析已收齐的响应头并选择后续定界阶段。
         * @return 成功为 None，否则为响应头或定界错误。
         */
        [[nodiscard]] auto ProcessHeader()
            -> Error;

        /**
         * @brief 解析已收齐的 chunk 长度行并推进阶段。
         * @return 成功为 None，否则为格式或长度错误。
         */
        [[nodiscard]] auto ProcessChunkSizeLine()
            -> Error;

        /**
         * @brief 处理一行 trailer，遇到结束空行时完成消息。
         * @return 成功为 None，否则为 trailer 或长度错误。
         */
        [[nodiscard]] auto ProcessTrailerLine()
            -> Error;

        /**
         * @brief 解析当前 chunk 长度行和扩展。
         * @param[out] Size 接收解析出的 chunk 字节数；失败时不得使用。
         * @return 长度及扩展有效时为 true，否则为 false。
         */
        [[nodiscard]] auto ParseChunkSizeLine(std::uint64_t& Size) const noexcept
            -> bool;

        /**
         * @brief 检查 chunk 扩展的名称和值。
         * @param Extensions 待检查的扩展文本。
         * @return 扩展格式有效时为 true，否则为 false。
         */
        [[nodiscard]] auto ParseChunkExtensions(std::string_view Extensions) const noexcept
            -> bool;

        /**
         * @brief 在启用捕获时追加解析正文。
         * @param Bytes 待追加的正文或隧道字节。
         * @return 成功或未启用捕获时为 None，超过上限时为 BadLength。
         */
        [[nodiscard]] auto AppendDecodedBody(std::span<const std::byte> Bytes)
            -> Error;

        /**
         * @brief 捕获正文并在失败时更新本次消费结果。
         * @param Bytes 待捕获的字节。
         * @param[in,out] Result 接收捕获失败的错误码。
         * @return 捕获成功或未启用捕获时为 true，否则为 false。
         */
        [[nodiscard]] auto CaptureDecodedBody(std::span<const std::byte> Bytes,
            ForwardResponseConsumeResult& Result)
            -> bool;

        /**
         * @brief 记录一个 chunk 定界字节。
         * @return 未超出上限时为 None，否则为 BadLength。
         */
        [[nodiscard]] auto ConsumeFramingByte() noexcept
            -> Error;

        /**
         * @brief 保存定界错误并进入失败阶段。
         * @param ErrorCode 需要保存的错误。
         * @return 保存的错误码；传入 None 时返回 ProtocolError。
         */
        [[nodiscard]] auto Fail(Error ErrorCode) noexcept
            -> Error;

        /** @brief 清空当前响应头并准备读取下一组响应头。 */
        auto ResetHeader()
            -> void;

        /** @brief 影响响应正文规则的请求方法。 */
        ForwardResponseMethod RequestMethod_;
        /** @brief 是否允许 101 响应进入隧道。 */
        bool AllowUpgrade_;
        /** @brief 是否捕获解析后的正文与隧道字节。 */
        bool CaptureBody_;
        /** @brief 响应头累计字节上限。 */
        std::size_t MaxHeaderBytes_;
        /** @brief 捕获正文与隧道字节的上限。 */
        std::size_t MaxDecodedBodyBytes_;
        /** @brief chunk 和 trailer 定界字节上限。 */
        std::size_t MaxFramingBytes_;
        /** @brief 当前响应解析阶段。 */
        State State_{State::Header};
        /** @brief 累计消费的响应头字节数。 */
        std::size_t HeaderBytes_{0};
        /** @brief 定长正文尚需消费的字节数。 */
        std::uint64_t Remaining_{0};
        /** @brief 当前 chunk 尚需消费的数据字节数。 */
        std::uint64_t ChunkRemaining_{0};
        /** @brief 当前 chunk 数据后已验证的 CRLF 字节数。 */
        std::uint8_t ChunkCrlfProgress_{0};
        /** @brief 累计消费的 chunk 和 trailer 定界字节数。 */
        std::size_t FramingBytes_{0};
        /** @brief 当前响应的状态行与字段缓冲。 */
        std::string Header_;
        /** @brief 正在收集的 chunk 长度行或 trailer 行。 */
        std::string Line_;
        /** @brief 已收集的 trailer 字段缓冲。 */
        std::string Trailer_;
        /** @brief 最终响应状态码。 */
        int StatusCode_{0};
        /** @brief 最终响应头是否已经解析。 */
        bool FinalResponseHeadersReady_{false};
        /** @brief 已解析的最终响应字段。 */
        Prism::Http11::ResponseFields ResponseFields_{};
        /** @brief 已捕获的解析正文和隧道字节。 */
        std::vector<std::uint8_t> DecodedBody_;
        /** @brief 解析失败时保存的错误码。 */
        Error Failure_{Error::None};
    };

} // namespace Prism::Http11
