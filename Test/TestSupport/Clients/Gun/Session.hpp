/**
 * @file Session.hpp
 * @brief gRPC HTTP/2 客户端和服务端会话 owner。
 */
#pragma once

#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Gun/GrpcApi.hpp>
#include <Prism/Protocols/Gun/MessageParser.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/unordered/unordered_flat_map.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <span>
#include <system_error>
#include <unordered_map>
#include <vector>

namespace Prism::Gun::Grpc::Detail
{

    /**
     * @brief 处理 gRPC 服务端 HTTP/2 消息及响应。
     * @note HTTP/2 回调同步借用本会话；Run 结束前须保活本对象。
     */
    class ServerSession final : public std::enable_shared_from_this<ServerSession>
    {
    public:
        /**
         * @brief 创建服务端消息会话。
         * @param Transport 非空的底层载体，共享持有。
         * @param ConfigValue 路径及消息大小配置。
         * @param Handler 消息处理回调，输入视图仅在回调期间有效；为空时原样返回消息载荷。
         */
        ServerSession(Prism::SharedIoTransport Transport, Config ConfigValue = {},
            MessageHandler Handler = {});

        /**
         * @brief 驱动请求读取和响应写入。
         * @return 等待读取循环结束；正常退出时成功，异常 EOF、HTTP/2 或写入失败时返回原因。
         * @note 调用方须保持会话存活，并负责载体的最终关闭和排空。
         */
        [[nodiscard]] auto Run()
            -> Net::awaitable<Prism::Fault::Failure>;

    private:
        /** @brief 保存等待发送的 gRPC 消息前缀和负载。 */
        struct PendingResponse final
        {
            /** @brief gRPC 消息标志和载荷长度前缀。 */
            std::array<std::byte, 5> Prefix{};
            /** @brief 待发送响应载荷的拥有型字节。 */
            std::vector<std::byte> Payload;
        };

        /** @brief 保存 gRPC 流的接纳、响应和消息解析状态。 */
        struct StreamState final
        {
            /** @brief 请求是否通过路径与 gRPC 头校验。 */
            bool Accepted{false};
            /** @brief 是否已排入响应初始头，防止重复头块。 */
            bool ResponseStarted{false};
            /** @brief 对端结束输入后是否等待发送响应 trailers。 */
            bool TrailersPending{false};
            /** @brief 等待提交到 HTTP/2 数据帧的响应队列。 */
            std::deque<PendingResponse> PendingResponses;
            /** @brief 队首响应已提交的字节数。 */
            std::size_t PendingOffset{0};
            /** @brief 该流在途 gRPC 消息的解析器。 */
            MsgDecoder Decoder;

            /**
             * @brief 创建指定消息上限的流状态。
             * @param MaxMessageBytes 单条入站消息允许的最大载荷字节数。
             */
            explicit StreamState(const std::size_t MaxMessageBytes) : Decoder(MaxMessageBytes)
            {
            }
        };

        /**
         * @brief 继续提交排队响应并结束已排空输入的流。
         * @return 无协议错误时返回 Success；无效帧或 trailers 提交失败时返回对应错误。
         * @note HTTP/2 流背压时保留队首，本次返回不视为失败。
         */
        [[nodiscard]] auto RetryPendingResponses()
            -> Prism::Fault::Code;

        /**
         * @brief 收集并写出 HTTP/2 会话当前输出。
         * @return 无输出或输出全部写出时返回 true；写入失败、零进度或越界时返回 false。
         * @note Collect 失败目前在实现中也被折叠为 true。
         */
        [[nodiscard]] auto Flush()
            -> Net::awaitable<bool>;

        /**
         * @brief 处理远端初始头并开始或拒绝服务端流。
         * @param StreamId 远端 HTTP/2 流标识。
         * @param Headers 同步回调期间有效的请求头。
         * @param EndStream 请求头是否同时结束客户端发送方向。
         */
        auto OnHeaders(const std::int32_t StreamId, const H2::HeaderList& Headers, const bool EndStream)
            -> void;

        /**
         * @brief 解析一条流的 DATA 并生成拥有型响应。
         * @param StreamId 数据所属 HTTP/2 流标识。
         * @param Data 同步回调期间有效的 DATA 载荷。
         * @note 未接纳、未知或帧无效的流不会按普通消息处理。
         */
        auto OnData(const std::int32_t StreamId, const std::span<const std::byte> Data)
            -> void;

        /**
         * @brief 处理远端 END_STREAM 或 RST_STREAM。
         * @param Closure 同步回调期间有效的流关闭事件快照。
         */
        auto OnStreamClose(const H2::StreamReceiveClosure& Closure)
            -> void;

        /**
         * @brief 记录首个 HTTP/2 控制命令失败。
         * @param Failure 要保留的候选失败；已有失败时忽略。
         */
        auto RecordControlFailure(const Prism::Fault::Failure Failure)
            -> void;

        /** @brief 共享持有的底层载体，并为其 HTTP/2 会话提供执行域。 */
        Prism::SharedIoTransport Transport_;
        /** @brief 服务端路径和消息大小上限。 */
        Config Config_;
        /** @brief 同步消息处理器；为空时把输入载荷作为响应。 */
        MessageHandler Handler_;
        /** @brief 拥有 HTTP/2 帧状态并同步借用本会话回调。 */
        std::shared_ptr<H2::Session> Session_;
        /** @brief 按流标识保存接纳、解析和待发送响应状态。 */
        boost::unordered_flat_map<std::int32_t, StreamState> Streams_;
        /** @brief 复用的 HTTP/2 出站线缆缓冲，消除每次冲刷的堆分配。 */
        std::vector<std::byte> WriteBuffer_;
        /** @brief 首个 HTTP/2 控制命令失败。 */
        Prism::Fault::Failure ControlFailure_{};
        /** @brief 是否已为至少一个已排空流提交成功 trailers。 */
        bool Completed_{false};
    };

    /**
     * @brief 发送一个 gRPC 客户端请求并收集响应。
     * @note HTTP/2 回调同步借用本会话；Run 结束前须保活本对象。
     */
    class ClientSession final : public std::enable_shared_from_this<ClientSession>
    {
    public:
        /**
         * @brief 创建客户端消息会话。
         * @param Transport 非空的底层载体，共享持有。
         * @param ConfigValue 路径及消息大小配置。
         */
        ClientSession(Prism::SharedIoTransport Transport, Config ConfigValue = {});

        /**
         * @brief 发送 unary 请求并返回唯一 typed 响应或完整传输失败。
         * @param Payload 请求载荷，须保持有效且不变至协程返回。
         * @return 已完整解析的响应与请求/读取终态分开表达；Close 和 Drain 失败各自保留。
         * @details 请求以 END_STREAM 结束。
         * @note 调用方须使本会话存活至协程结束。
         * @note 返回前请求关闭并等待传输活动排空，收尾失败单独交付。
         */
        [[nodiscard]] auto Run(std::span<const std::byte> Payload)
            -> Net::awaitable<ClientOutcome>;

    private:
        /**
         * @brief 接收目标流的初始头或 trailers。
         * @param StreamId 事件所属 HTTP/2 流标识。
         * @param Headers 同步回调期间有效的头字段。
         * @param EndStream 该头块是否结束响应接收方向。
         */
        auto HandleHeaders(const std::int32_t StreamId, const H2::HeaderList& Headers, const bool EndStream)
            -> void
        {
            if (StreamId != StreamId_)
            {
                return;
            }
            if (ResponseHeaders_.empty())
            {
                ResponseHeaders_ = Headers;
            }
            else
            {
                Trailers_ = Headers;
            }
            if (EndStream)
            {
                Done_ = true;
            }
        }

        /**
         * @brief 解析目标流的 DATA 并拼接 unary 响应。
         * @param StreamId 数据所属 HTTP/2 流标识。
         * @param Data 同步回调期间有效的 DATA 载荷。
         */
        auto HandleData(const std::int32_t StreamId, const std::span<const std::byte> Data)
            -> void
        {
            if (StreamId != StreamId_)
            {
                return;
            }
            std::vector<std::vector<std::byte>> Messages;
            if (!Decoder_.Feed(Data, Messages))
            {
                Failed_ = true;
                return;
            }
            for (auto& Message : Messages)
            {
                if (Payload_.empty())
                {
                    Payload_ = std::move(Message);
                }
                else
                {
                    Payload_.insert(Payload_.end(), Message.begin(), Message.end());
                }
            }
        }

        /**
         * @brief 记录目标流收到 END_STREAM 或重置。
         * @param Closure 同步回调期间有效的流关闭事件快照。
         */
        auto HandleStreamClose(const H2::StreamReceiveClosure& Closure)
            -> void
        {
            if (Closure.StreamId == StreamId_)
            {
                Done_ = Closure.Kind == H2::StreamReceiveClosureKind::EndStream;
                Failed_ = Closure.Kind == H2::StreamReceiveClosureKind::Reset;
            }
        }

        /**
         * @brief 同步排入 unary 请求的设置与初始头。
         * @return 成功表示请求 stream 和头帧已入会话队列；失败保留完整 HTTP/2 Failure。
         * @details 初始头不结束发送方向。
         * @note 在传输执行域串行调用；后续 I/O 与关闭由 Run 处理。
         */
        [[nodiscard]] auto PrepareRequest()
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 构建并用 DATA 分块发送 unary 请求。
         * @param Payload 请求载荷，须保持有效且不变至等待结束。
         * @return 等待全部 DATA 入队并冲刷结束；构建、背压推进、关闭或写入失败时返回错误。
         */
        [[nodiscard]] auto SubmitRequest(std::span<const std::byte> Payload)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            constexpr auto MaxLength = static_cast<std::size_t>((std::numeric_limits<std::uint32_t>::max)());
            if (Payload.size() > MaxLength)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::OversizedMsg});
            }
            const auto Length = static_cast<std::uint32_t>(Payload.size());
            const std::array<std::byte, 5> Prefix{std::byte{0},
                static_cast<std::byte>((Length >> 24U) & 0xFFU),
                static_cast<std::byte>((Length >> 16U) & 0xFFU),
                static_cast<std::byte>((Length >> 8U) & 0xFFU), static_cast<std::byte>(Length & 0xFFU)};
            constexpr std::size_t ChunkBytes = H2::WideDataFrameBytes;
            constexpr std::size_t FlushThreshold = 96U * 1024U;
            const auto TotalBytes = Prefix.size() + Payload.size();
            std::size_t Offset = 0;
            while (Offset < TotalBytes)
            {
                const auto Count = (std::min)(ChunkBytes, TotalBytes - Offset);
                const auto Last = Offset + Count == TotalBytes;
                std::span<const std::byte> FirstPart;
                std::span<const std::byte> SecondPart;
                if (Offset < Prefix.size())
                {
                    const auto PrefixTake = (std::min)(Count, Prefix.size() - Offset);
                    FirstPart = std::span<const std::byte>(Prefix).subspan(Offset, PrefixTake);
                    SecondPart = Payload.first(Count - PrefixTake);
                }
                else
                {
                    FirstPart = Payload.subspan(Offset - Prefix.size(), Count);
                }
                auto Status = Session_->SubmitDataParts(StreamId_, {FirstPart, SecondPart}, Last);
                while (Status == H2::SubmitDataStatus::Blocked)
                {
                    if (Session_->PendingOutputBytes() != 0U)
                    {
                        const auto Flushed = co_await Flush();
                        if (!Flushed)
                        {
                            co_return std::unexpected(Flushed.error());
                        }
                    }
                    const auto Pumped = co_await PumpResponseFrame();
                    if (!Pumped)
                    {
                        co_return std::unexpected(Pumped.error());
                    }
                    Status = Session_->SubmitDataParts(StreamId_, {FirstPart, SecondPart}, Last);
                }
                if (Status == H2::SubmitDataStatus::Closed)
                {
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted});
                }
                if (Status == H2::SubmitDataStatus::Invalid)
                {
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                }
                Offset += Count;
                if (Last || Session_->PendingOutputBytes() >= FlushThreshold)
                {
                    const auto Flushed = co_await Flush();
                    if (!Flushed)
                    {
                        co_return std::unexpected(Flushed.error());
                    }
                }
            }
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 读取并处理一段最多 64 KiB 的远端输入。
         * @return 等待一次有界读取、HTTP/2 处理和必要输出完成；读取或处理失败时返回错误。
         * @note 保留首个读取终态和首个处理失败供最终结果重建。
         */
        [[nodiscard]] auto PumpResponseFrame()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 等待响应完成、失败或传输关闭，并构建客户端结果。
         * @return 等待接收循环结束；响应可完整时保留，同时以 Terminal 交付首因。
         */
        [[nodiscard]] auto ReadResponse()
            -> Net::awaitable<ClientOutcome>;

        /**
         * @brief 从已结束且解析完整的响应状态构建结果。
         * @return 响应满足完成条件时返回拥有型响应；失败或残留未解析字节时返回空值。
         */
        [[nodiscard]] auto BuildResponse()
            -> std::optional<ClientResponse>;

        /**
         * @brief 收集并写出客户端 HTTP/2 会话当前输出。
         * @return 等待所有输出写出；无输出或全部写出时成功，写入失败、零进度或越界时返回错误。
         */
        [[nodiscard]] auto Flush()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            constexpr std::size_t MaxRetainedWireBytes = 256U * 1024U;
            WriteBuffer_.clear();
            if (!Session_->CollectReusable(WriteBuffer_, MaxRetainedWireBytes) || WriteBuffer_.empty())
            {
                co_return std::expected<void, Prism::Fault::Failure>{};
            }
            std::size_t Offset = 0;
            while (Offset < WriteBuffer_.size())
            {
                const auto Part =
                    co_await Transport_->WriteSome(std::span<const std::byte>(WriteBuffer_).subspan(Offset));
                if (Part.Failure.Failed())
                {
                    WriteBuffer_.clear();
                    co_return std::unexpected(Part.Failure);
                }
                const auto Written = Part.Bytes;
                if (Written == 0U)
                {
                    WriteBuffer_.clear();
                    co_return std::unexpected(
                        Prism::Fault::FromNative(std::make_error_code(std::errc::broken_pipe)));
                }
                if (Written > WriteBuffer_.size() - Offset)
                {
                    WriteBuffer_.clear();
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
                }
                Offset += Written;
            }
            WriteBuffer_.clear();
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /** @brief 复用的入站读取缓冲。 */
        std::vector<std::byte> ReadBuffer_;
        /** @brief 复用的出站线缆缓冲。 */
        std::vector<std::byte> WriteBuffer_;

        /** @brief 共享持有的底层载体，并为其 HTTP/2 会话提供执行域。 */
        Prism::SharedIoTransport Transport_;
        /** @brief 客户端路径、目标名称和消息大小上限。 */
        Config Config_;
        /** @brief 拥有 HTTP/2 帧状态并同步借用本会话回调。 */
        std::shared_ptr<H2::Session> Session_;
        /** @brief 按配置上限解析入站 gRPC 消息。 */
        MsgDecoder Decoder_;
        /** @brief 当前 unary 请求的 HTTP/2 流标识；负值表示尚未打开。 */
        std::int32_t StreamId_{-1};
        /** @brief 目标流是否收到成功 END_STREAM。 */
        bool Done_{false};
        /** @brief 目标流是否重置或消息解析失败。 */
        bool Failed_{false};
        /** @brief HTTP/2 处理或响应发送记录的首个失败。 */
        Prism::Fault::Failure ProcessingFailure_{};
        /** @brief 底层读取记录的首个终态。 */
        Prism::Fault::Failure ReadTerminal_{};
        /** @brief 目标流的首个响应头块。 */
        H2::HeaderList ResponseHeaders_;
        /** @brief 目标流的响应 trailers。 */
        H2::HeaderList Trailers_;
        /** @brief 已解析并拼接的拥有型响应载荷。 */
        std::vector<std::byte> Payload_;
    };

} // namespace Prism::Gun::Grpc::Detail
