/**
 * @file ReqState.hpp
 * @brief HTTP/1.1 首请求 framing、Upgrade 门控与半关闭状态 owner。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/any_io_executor.hpp>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Http1/Forward/Request/Detail/Framing.hpp>
#include <Prism/Protocols/Http1/Forward/Request/Transport.hpp>
#include <Prism/Protocols/Http1/Forward/Request/Detail/ReqSource.hpp>
#include <Prism/Protocols/Http1/Forward/Request/Detail/Upgrade.hpp>
#include <Prism/Protocols/Http1/Parser.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Http11::Detail
{
    /** @brief 首请求转发使用的 typed I/O 失败。 */
    using IoFailure = Prism::Fault::Failure;

    /**
     * @brief 独占保存首请求 body framing、Upgrade gate 与终态失败的状态 owner。
     * @details 活动读写完成前由外层载体保活。
     */
    class ReqState final
    {
    public:
        /**
         * @brief 接管首请求内层传输、预读字节与 framing 配置。
         * @param Options 按值移交的构造参数；Inner 须非空，Header 会被复制。
         */
        explicit ReqState(ForwardRequestOptions Options);

        /**
         * @brief 返回内层传输的真实执行器。
         * @return 当前内层载体的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor
        {
            return Source_.Inner()->Executor();
        }

        /**
         * @brief 返回共享持有的可修改内层传输导航视图。
         * @return 非拥有指针；失效时机与 Source_ 持有的内层载体一致。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier *
        {
            return Source_.Inner().get();
        }

        /**
         * @brief 返回共享持有的只读内层传输导航视图。
         * @return 非拥有指针；失效时机与 Source_ 持有的内层载体一致。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier *
        {
            return Source_.Inner().get();
        }

        /**
         * @brief 提交 Upgrade 半关闭事实后转交底层写半关闭。
         * @param Handler 接收底层写半关闭结果的一次性完成处理。
         */
        auto StartWriteShutdown(Prism::IoCarrier::Completion Handler)
            -> void;

        /**
         * @brief 清除本地转发状态并交付底层关闭。
         * @return 缺失内层时成功，否则返回底层 Close 的控制结果。
         */
        [[nodiscard]] auto Close()
            -> Prism::IoCarrier::ControlResult;

        /**
         * @brief 记录取消事实并取消底层挂起操作。
         * @return 缺失内层时成功，否则返回底层 Cancel 的控制结果。
         * @details 本操作不把连接标记为已关闭。
         */
        [[nodiscard]] auto Cancel()
            -> Prism::IoCarrier::ControlResult;

        /**
         * @brief 读取转发数据，由正式前门复用。
         * @param[out] Buffer 接收数据的缓冲，须保持有效至协程完成。
         * @return 等待一次读取结束；结果含字节数与首要错误，不等待填满缓冲。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 写入转发数据，由正式前门复用。
         * @param Buffer 待写数据，须保持有效且不变至协程完成。
         * @return 等待一次写入结束；结果含写入字节数及底层或 Upgrade 错误。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 查询底层连接及本地关闭状态。
         * @return 内层非空、底层开放且本地未关闭时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool
        {
            return Source_.Inner() && Source_.Inner()->IsOpen() && !Closed_;
        }

    private:
        /**
         * @brief 把帧解析错误转换为 typed native failure。
         * @param Value 要转换的协议错误。
         * @return 携带对应 native error code 的 I/O 失败。
         */
        [[nodiscard]] static auto ProtocolFailure(const Prism::Error Value)
            -> IoFailure;

        /**
         * @brief 把尚未交付的请求头复制到调用方缓冲。
         * @param[out] Buffer 接收剩余头部字节的缓冲。
         * @return 本次复制的字节数；头部已交付或缓冲为空时返回零。
         */
        auto CopyHeader(std::span<std::byte> Buffer)
            -> std::size_t;

        /**
         * @brief 记录本地故障并同步交付给 Upgrade 门控。
         * @param Failure 待记录故障；成功值会替换为 IoError。
         * @param[out] Output 接收同一故障。
         */
        auto Fail(IoFailure Failure, IoFailure &Output)
            -> void;

        /**
         * @brief 读取一条以 CRLF 结束的 chunk 或 trailer 行。
         * @param[out] Failure 接收读取失败或协议错误。
         * @return 读到完整 CRLF 行时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ReadLine(IoFailure &Failure)
            -> Net::awaitable<bool>;

        /** @brief 把当前行追加到待交付的 chunk framing 输出。 */
        auto QueueLine()
            -> void;

        /**
         * @brief 按 chunked framing 生成并交付可用字节。
         * @param[out] Buffer 接收 size line、数据和 trailer 字节。
         * @param[out] Failure 接收本轮首个读取或协议错误。
         * @return 等待本轮结束；返回写入缓冲的字节数，可能少于缓冲容量。
         */
        [[nodiscard]] auto ReadChunked(std::span<std::byte> Buffer,
                                       IoFailure &Failure)
            -> Net::awaitable<std::size_t>;

        /**
         * @brief 先交付已有隧道字节，再按需读取一次上游。
         * @param[out] Buffer 接收本轮隧道字节。
         * @param[out] Failure 接收读取或同批终态。
         * @param Prefix 本轮开始时已写入 Buffer 的字节数。
         * @return 等待本轮结束；返回包含 Prefix 的累计字节数。
         */
        [[nodiscard]] auto ReadTunnel(std::span<std::byte> Buffer,
                                      IoFailure &Failure,
                                      std::size_t Prefix)
            -> Net::awaitable<std::size_t>;

        /**
         * @brief 在正文边界后处理 EOF、升级等待或隧道读取。
         * @param[out] Buffer 接收升级后的隧道字节。
         * @param[out] Failure 接收正文终态、门控失败或隧道读取结果。
         * @return 等待边界处理结束；返回本轮隧道字节数或零。
         */
        [[nodiscard]] auto ReadAfterBody(std::span<std::byte> Buffer,
                                         IoFailure &Failure)
            -> Net::awaitable<std::size_t>;

        /** @brief 持有内层传输、预读缓冲和同批读取终态。 */
        ReqSource Source_;
        /** @brief 保存尚未交付给调用方的请求头字节。 */
        std::vector<std::byte> Header_;
        /** @brief 保存尚未交付的 chunked framing 输出。 */
        std::vector<std::byte> Output_;
        /** @brief 保存当前读取中的 chunk size 或 trailer 行。 */
        std::vector<std::byte> Line_;
        /** @brief 指向 Header_ 下一个待交付字节。 */
        std::size_t HeaderOffset_{0};
        /** @brief 指向 Output_ 下一个待交付字节。 */
        std::size_t OutputOffset_{0};
        /** @brief Content-Length 正文尚未交付的字节数。 */
        std::uint64_t Remaining_{0};
        /** @brief 当前 chunk 数据尚未交付的字节数。 */
        std::uint64_t ChunkRemaining_{0};
        /** @brief 当前请求正文应采用的 framing 模式。 */
        ForwardBodyMode BodyMode_{ForwardBodyMode::None};
        /** @brief chunked 解析器当前等待的 framing 片段。 */
        ChunkState ChunkState_{ChunkState::SizeLine};
        /** @brief 缓存并持续交付的终止读取、Upgrade 或协议失败。 */
        IoFailure Failure_;
        /** @brief chunked 正文末尾的 EOF 已消费，后续不得再次读取内层。 */
        bool SourceEof_{false};
        /** @brief 正文结束后是否需要等待 Upgrade 接受才能读取隧道。 */
        bool AwaitUpgrade_{false};
        /** @brief 本地关闭状态；影响开放查询与后续读取结果。 */
        bool Closed_{false};
        /** @brief 跟踪 Upgrade 响应、取消和失败的响应门控。 */
        Upgrade Upgrade_;
    };
} // namespace Prism::Http11::Detail
