/**
 * @file Session.hpp
 * @brief HTTP/3 帧会话内部状态与处理入口。
 * @details 输入、输出和生命周期由实现文件处理。
 */

#pragma once

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Protocols/Http3/Auth.hpp>
#include <Prism/Protocols/Http3/Session.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <limits>
#include <memory>
#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace Prism::Http3::Detail
{
    /** @brief 本私有会话模块使用的 HTTP/3 输出包类型。 */
    using OutPacket = Prism::Http3::OutPacket;

    /**
     * @class Session
     * @brief 单条 HTTP/3 连接的帧与 QPACK 状态机。
     * @details nghttp3 调用须由上层串行安排。
     * @note 生成通用事件，不处理协议认证或应用策略。
     */
    class Session final
    {
    public:
        /**
         * @brief 创建尚未初始化的 HTTP/3 服务端帧会话。
         * @param Resource 借用的内存资源；为空时使用默认资源。
         * @details 非空资源须活到会话销毁。
         */
        explicit Session(Prism::Memory::ResourcePointer Resource = nullptr);

        /** @brief 关闭并释放帧引擎、队列和响应暂存。 */
        ~Session() noexcept;

        /**
         * @brief 禁止复制帧会话及其 nghttp3 回调状态。
         * @param 1 不可复制的会话。
         */
        Session(const Session&) = delete;

        /**
         * @brief 禁止复制赋值帧会话。
         * @param 1 不可复制的会话。
         * @return 该赋值操作被禁用。
         */
        auto operator=(const Session&)
            -> Session& = delete;

        /**
         * @brief 创建服务端帧引擎并绑定三条控制流。
         * @param OpenUniStream 仅在初始化期间借用的单向流编号回调。
         * @return 已初始化或本次初始化成功时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Init(std::function<std::int64_t()> OpenUniStream)
            -> bool;

        /**
         * @brief 接收一段借用数据并同步送入帧引擎。
         * @param StreamId 数据所属的流编号。
         * @param Data 调用期间保持有效的待解析字节。
         * @param Fin 是否同时通知该流输入结束。
         * @return 解析成功返回 Success，未初始化或解析失败返回 ProtocolError。
         */
        [[nodiscard]] auto Feed(std::int64_t StreamId, std::span<const std::byte> Data, bool Fin)
            -> Fault::Code;

        /**
         * @brief 接收一段移交数据并同步送入帧引擎。
         * @param StreamId 数据所属的流编号。
         * @param Data 按值移交的字节；回调可将其所有权转入事件。
         * @param Fin 是否同时通知该流输入结束。
         * @return 解析成功返回 Success，未初始化或解析失败返回 ProtocolError。
         */
        [[nodiscard]] auto Feed(std::int64_t StreamId, std::vector<std::byte> Data, bool Fin)
            -> Fault::Code;

        /**
         * @brief 移出队首拥有型事件并释放其队列字节预算。
         * @return 有事件时移交事件，队列为空时返回空值。
         */
        [[nodiscard]] auto TakeEvent()
            -> std::optional<ServerEvent>;

        /**
         * @brief 提取至多一个拥有型输出包。
         * @param[in,out] Output 追加输出包的调用方容器，已有内容保留。
         * @return 会话可用且本次生成正常时返回 true，可能没有新输出；引擎不可用或生成失败返回 false。
         * @details 上次输出未确认时不追加新包。
         */
        [[nodiscard]] auto PumpOutput(std::vector<OutPacket>& Output)
            -> bool;

        /**
         * @brief 按实际写入量确认当前待输出包。
         * @param StreamId 待确认输出所属的流编号。
         * @param Written 本次成功写入的字节数。
         * @details 流不匹配或超过剩余量时不更新。
         */
        auto AddWriteOffset(std::int64_t StreamId, std::size_t Written)
            -> void;

        /**
         * @brief 提交一条响应头并登记其流模式。
         * @param Response 按值移交的响应头、流编号和 FIN 语义。
         * @return 提交成功返回 Success，参数无效或 nghttp3 提交失败返回相应错误。
         */
        [[nodiscard]] auto SubmitResponse(ResponseHead Response)
            -> Fault::Code;

        /** @brief 清理帧引擎、输入头、事件、响应和待确认输出状态。 */
        auto Close() noexcept
            -> void;

        /**
         * @brief 查询帧引擎是否处于打开状态。
         * @return 初始化成功且 Close 尚未执行时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const noexcept
            -> bool
        {
            return OpenAtomic_.load(std::memory_order_acquire);
        }

        /**
         * @brief 借用原生 nghttp3 连接。
         * @return 当前连接指针；尚未初始化或 Close 后为空，Close 或销毁后旧指针失效。
         */
        [[nodiscard]] auto Native() const noexcept
            -> nghttp3_conn*
        {
            return Conn_;
        }

    private:
        /**
         * @brief 计算会话事件变体值拥有的数据字节数。
         * @tparam EventValue 请求或数据事件的具体类型。
         * @param Value 要检查拥有型头字段或数据的事件值。
         * @return 头字段已预留字节数或数据字节数；两者都无对应字段时返回零。
         */
        template <class EventValue>
        [[nodiscard]] static auto OwnedBytes(const EventValue& Value) noexcept
            -> std::size_t
        {
            if constexpr (requires { Value.Head.Headers.ReservedBytes(); })
            {
                return Value.Head.Headers.ByteSize();
            }
            else if constexpr (requires { Value.Data.size(); })
            {
                return Value.Data.size();
            }
            return 0;
        }

        /**
         * @brief 计算变体形式事件包含的拥有型数据字节数。
         * @param Event 要检查的请求、数据、重置或原始流事件。
         * @return 事件拥有的头字段或数据字节数。
         */
        [[nodiscard]] static auto OwnedEventBytes(const ServerEvent& Event) noexcept
            -> std::size_t;

        /**
         * @brief 检查事件是否仍能进入有界队列。
         * @param Bytes 新事件将增加的拥有型字节数。
         * @return 事件数和字节预算都允许时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CanQueueEvent(const std::size_t Bytes) const noexcept
            -> bool;

        /**
         * @brief 在容量允许时移入一个事件。
         * @param Event 按值移交的服务端事件。
         * @return 事件入队成功时返回 true；容量不足或分配异常返回 false。
         */
        [[nodiscard]] auto TryQueueEvent(ServerEvent Event) noexcept
            -> bool;

        /** @brief 保存等待提交的响应头和结束标志。 */
        struct PendingResponse final
        {
            /** @brief 等待 nghttp3 消费的拥有型响应头。 */
            HeaderBlock Headers;

            /** @brief 响应头后是否结束响应流写入。 */
            bool Fin{false};

            /**
             * @brief 保存一条待提交响应。
             * @param HeadersValue 按值移交的响应头。
             * @param FinValue 响应是否在头部后结束。
             */
            PendingResponse(HeaderBlock HeadersValue, bool FinValue)
                : Headers(std::move(HeadersValue)), Fin(FinValue)
            {
            }

            /**
             * @brief 禁止复制拥有型待提交响应。
             * @param 1 不可复制的待提交响应。
             */
            PendingResponse(const PendingResponse&) = delete;

            /**
             * @brief 禁止复制赋值拥有型待提交响应。
             * @param 1 不可复制的待提交响应。
             * @return 该赋值操作被禁用。
             */
            auto operator=(const PendingResponse&)
                -> PendingResponse& = delete;

            /**
             * @brief 移交响应头所有权。
             * @param 1 待移动的待提交响应。
             */
            PendingResponse(PendingResponse&&) noexcept = default;

            /**
             * @brief 禁止移动赋值拥有型待提交响应。
             * @param 1 不可移动赋值的待提交响应。
             * @return 该赋值操作被禁用。
             */
            auto operator=(PendingResponse&&) noexcept
                -> PendingResponse& = delete;
        };

        /**
         * @brief 为一条入站流创建并登记头字段暂存。
         * @param 1 nghttp3 连接；当前回调不使用。
         * @param StreamId 开始接收头字段的流编号。
         * @param UserData 指向帧会话的 nghttp3 用户数据。
         * @param 4 nghttp3 流用户数据；当前回调不使用。
         * @return 暂存创建成功时返回零，否则返回回调失败。
         */
        static auto CbBeginHeaders(nghttp3_conn*, std::int64_t StreamId, void* UserData, void*)
            -> int;

        /**
         * @brief 复制一个入站头字段到对应流的头块。
         * @param 1 nghttp3 连接；当前回调不使用。
         * @param StreamId 头字段所属的流编号。
         * @param 3 QPACK 静态表令牌；当前回调不使用。
         * @param Name 借用的字段名；仅在回调期间有效。
         * @param Value 借用的字段值；仅在回调期间有效。
         * @param 6 字段标志；当前回调不使用。
         * @param UserData 指向帧会话的 nghttp3 用户数据。
         * @param 8 nghttp3 流用户数据；当前回调不使用。
         * @return 复制成功时返回零，否则返回回调失败。
         */
        static auto CbRecvHeader(nghttp3_conn*, std::int64_t StreamId, std::int32_t, nghttp3_rcbuf* Name,
            nghttp3_rcbuf* Value, std::uint8_t, void* UserData, void*)
            -> int;

        /**
         * @brief 结束头字段复制并排队请求事件。
         * @param 1 nghttp3 连接；当前回调不使用。
         * @param StreamId 头字段所属的流编号。
         * @param Fin 头字段后是否同时结束请求流。
         * @param UserData 指向帧会话的 nghttp3 用户数据。
         * @param 5 nghttp3 流用户数据；当前回调不使用。
         * @return 请求事件入队成功时返回零，否则返回回调失败。
         */
        static auto CbEndHeaders(nghttp3_conn*, std::int64_t StreamId, int Fin, void* UserData, void*)
            -> int;

        /**
         * @brief 复制入站流数据并排队数据事件。
         * @param 1 nghttp3 连接；当前回调不使用。
         * @param StreamId 数据所属的流编号。
         * @param Data 借用的输入数据；长度非零时为非空。
         * @param Length 输入数据字节数。
         * @param UserData 指向帧会话的 nghttp3 用户数据。
         * @param 6 nghttp3 流用户数据；当前回调不使用。
         * @return 数据事件入队成功时返回零，否则返回回调失败。
         */
        static auto CbRecvData(nghttp3_conn*, std::int64_t StreamId, const std::uint8_t* Data,
            std::size_t Length, void* UserData, void*)
            -> int;

        /**
         * @brief 将对端停止发送通知转为重置事件。
         * @param 1 nghttp3 连接；当前回调不使用。
         * @param StreamId 被停止发送的流编号。
         * @param 3 对端提供的错误码；当前回调不使用。
         * @param UserData 指向帧会话的 nghttp3 用户数据。
         * @param 5 nghttp3 流用户数据；当前回调不使用。
         * @return 重置事件入队成功时返回零，否则返回回调失败。
         */
        static auto CbStopSending(nghttp3_conn*, std::int64_t StreamId, std::uint64_t, void* UserData, void*)
            -> int;

        /**
         * @brief 在非头部 FIN 时排队空数据结束事件。
         * @param 1 nghttp3 连接；当前回调不使用。
         * @param StreamId 已结束的流编号。
         * @param UserData 指向帧会话的 nghttp3 用户数据。
         * @param 4 nghttp3 流用户数据；当前回调不使用。
         * @return 结束事件入队成功或无需入队时返回零，否则返回回调失败。
         */
        static auto CbEndStream(nghttp3_conn*, std::int64_t StreamId, void* UserData, void*)
            -> int;

        /**
         * @brief 为 nghttp3 填写指定长度的随机字节。
         * @param Destination 接收随机字节的调用方缓冲。
         * @param Length 待填写字节数。
         * @details 失败时清零并记录初始化失败。
         */
        static auto CbRand(std::uint8_t* Destination, std::size_t Length)
            -> void;

        /**
         * @brief 为响应体读取回调提供空数据。
         * @param 1 nghttp3 连接；当前回调不使用。
         * @param 2 响应所属流编号；当前回调不使用。
         * @param 3 输出向量；当前回调不填写。
         * @param 4 向量容量；当前回调不使用。
         * @param Flags 可选的读取标志输出；存在时写零。
         * @param 6 nghttp3 会话用户数据；当前回调不使用。
         * @param 7 nghttp3 流用户数据；当前回调不使用。
         * @return 始终返回 WouldBlock，表示当前没有响应体数据。
         */
        static auto ReadResponseBody(nghttp3_conn*, std::int64_t, nghttp3_vec*, std::size_t,
            std::uint32_t* Flags, void*, void*)
            -> nghttp3_ssize;

        /**
         * @brief 获取单调时钟时间戳。
         * @return 单调时钟起点以来的微秒数。
         */
        [[nodiscard]] static auto NowTstamp()
            -> std::uint64_t;

        /**
         * @brief 借用 nghttp3 缓冲的字符视图。
         * @param Buffer 待查看的缓冲；可为空。
         * @return 空指针对应空视图；否则返回借用视图，有效期不超过缓冲。
         */
        [[nodiscard]] static auto RcbufView(nghttp3_rcbuf* Buffer)
            -> std::string_view;

        /**
         * @brief 提交响应头并选择响应体读取模式。
         * @param StreamId 响应头所属的流编号。
         * @param Status 三位 HTTP 状态码。
         * @param Response 调用期间保持有效的待提交响应。
         * @return nghttp3 接受响应头时返回 Success，否则返回协议错误。
         */
        [[nodiscard]] auto SubmitResponseHeaders(std::int64_t StreamId, std::uint16_t Status,
            const PendingResponse& Response)
            -> Fault::Code;
        /** @brief 由本会话创建并释放的 nghttp3 服务端引擎。 */
        nghttp3_conn* Conn_{nullptr};

        /** @brief 可供任意线程查询并用 release/acquire 发布的打开状态。 */
        std::atomic<bool> OpenAtomic_{false};

        /** @brief 为输出包和事件分配选择的有效内存资源。 */
        Prism::Memory::ResourcePointer Resource_{};

        /** @brief 初始化时绑定的控制流编号。 */
        std::int64_t ControlStream_{-1};

        /** @brief 初始化时绑定的 QPACK 编码流编号。 */
        std::int64_t EncoderStream_{-1};

        /** @brief 初始化时绑定的 QPACK 解码流编号。 */
        std::int64_t DecoderStream_{-1};

        /** @brief 按流编号暂存尚未结束的头字段块。 */
        std::unordered_map<std::int64_t, HeaderBlock> IncomingHeaders_;

        /** @brief 记录头字段本身已携带 FIN 的流编号。 */
        std::unordered_set<std::int64_t> HeaderFinStreams_;

        /** @brief 等待调用方取走的拥有型服务端事件。 */
        std::deque<ServerEvent> Events_;

        /** @brief 事件队列当前占用的拥有型字节预算。 */
        std::size_t PendingEventBytes_{0};

        /** @brief 按流编号暂存已提交但尚未完成写入的响应。 */
        std::unordered_map<std::int64_t, PendingResponse> Responses_;

        /** @brief 是否已有输出包等待 AddWriteOffset 确认。 */
        bool PendingOutput_{false};

        /** @brief 当前待确认输出包的流编号。 */
        std::int64_t PendingStream_{-1};

        /** @brief 当前待确认输出包尚未确认的字节数。 */
        std::size_t PendingBytes_{0};

        /** @brief 当前待确认输出包写完数据后是否结束写入方向。 */
        bool PendingFin_{false};

        /** @brief 当前初始化期间是否发生随机源失败。 */
        bool RandomFailed_{false};

        /** @brief 初始化期间供随机数回调借用的当前线程会话。 */
        inline static thread_local Session* ActiveRandomOwner_{nullptr};

        /** @brief 移交式 Feed 在回调期间暂存的拥有型数据。 */
        std::vector<std::byte> ActiveData_;

        /** @brief ActiveData_ 在回调期间的数据起点；转移给事件后清空。 */
        const std::byte* ActiveDataPointer_{nullptr};
    };

} // namespace Prism::Http3::Detail
