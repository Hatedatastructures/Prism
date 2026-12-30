/**
 * @file TcpAccess.hpp
 * @brief TCP 中继流预读消费、批量同步 I/O 与状态访问辅助声明。
 */
#pragma once

#include <Prism/Contracts/Io/Result.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/Stream/TcpStream.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/system/error_code.hpp>

#include <cstddef>
#include <optional>
#include <span>

namespace Prism::Transport::Detail
{
    /** @brief 保存一次 TCP 批量读取的流、缓冲和错误输出。 */
    struct BatchReadAttempt final
    {
        /** @brief 待读取的 TCP 流。 */
        TcpStream& Stream;
        /** @brief 借用的批量接收窗口。 */
        std::span<const Net::mutable_buffer> Buffers;
        /** @brief 接收本次尝试原生错误的位置。 */
        boost::system::error_code& Error;
    };

    /** @brief 保存一次 TCP 批量写入的流、缓冲和进度。 */
    struct BatchWriteAttempt final
    {
        /** @brief 待写入的 TCP 流。 */
        TcpStream& Stream;
        /** @brief 借用的批量只读输入窗口。 */
        std::span<const Net::const_buffer> Buffers;
        /** @brief 本次最多写入的字节数。 */
        std::size_t Bytes;
        /** @brief 接收本次尝试原生错误的位置。 */
        boost::system::error_code& Error;
    };

    /** @brief 保存使用可写缓冲序列的 TCP 批量写入参数。 */
    struct MutableBatchWriteAttempt final
    {
        /** @brief 待写入的 TCP 流。 */
        TcpStream& Stream;
        /** @brief 借用的可写窗口序列，写入时只读取其内容。 */
        std::span<const Net::mutable_buffer> Buffers;
        /** @brief 本次最多写入的字节数。 */
        std::size_t Bytes;
        /** @brief 接收本次尝试原生错误的位置。 */
        boost::system::error_code& Error;
    };

    /** @brief 集中访问 TCP 流的中继读写和状态。 */
    struct TcpStreamAccess final
    {
        /** @brief 记录即时 I/O 尝试是否有结果及处理字节数。 */
        struct ImmediateAttempt final
        {
            /** @brief 是否已经取得可交付的即时结果。 */
            bool HasResult{false};
            /** @brief 本次即时操作处理的字节数。 */
            std::size_t Bytes{0};
        };

        /** @brief 异步读取完成统计，用于恢复即时读判定。 */
        struct ReadCompletion final
        {
            /** @brief 本次异步读取实际取得的字节数。 */
            std::size_t Bytes{0U};
            /** @brief 本次异步读取窗口的总容量。 */
            std::size_t Capacity{0U};
            /** @brief 本次异步读取返回的原生错误。 */
            const boost::system::error_code& Error;
        };

        /**
         * @brief 检查是否还有预读字节或保存的读取终态。
         * @param Stream 待检查的 TCP 流。
         * @return 存在未交付字节或终态时为 true，否则为 false。
         */
        [[nodiscard]] static auto HasReadPrefix(const TcpStream& Stream) noexcept
            -> bool;

        /**
         * @brief 查询下一读取终态，不消费预读内容。
         * @param Stream 待检查的 TCP 流。
         * @return 前面没有待交付字节且存在终态时返回该失败，否则为空。
         */
        [[nodiscard]] static auto PendingReadTerminal(const TcpStream& Stream) noexcept
            -> std::optional<Prism::Fault::Failure>;

        /**
         * @brief 消费并交付 TCP 流中的一段预读数据或终态。
         * @param[in,out] Stream 持有预读分段和消费位置的 TCP 流。
         * @param[out] Buffer 接收预读字节的缓冲。
         * @return 有预读结果时交付字节数和终态；非空缓冲无待交付内容时为空，空缓冲返回零字节成功。
         */
        [[nodiscard]] static auto ReadPrefix(TcpStream& Stream, std::span<std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult>;

        /**
         * @brief 尝试在非阻塞 socket 上即时读取。
         * @param[in,out] Stream 提供 socket 并记录即时读取预算的 TCP 流。
         * @param[out] Buffer 接收读取字节的缓冲。
         * @param[out] Error 执行 socket 操作时接收原生错误的位置。
         * @return 有可交付即时结果时标记 HasResult，否则需要异步等待。
         */
        [[nodiscard]] static auto TryRead(TcpStream& Stream, std::span<std::byte> Buffer,
            boost::system::error_code& Error) noexcept
            -> ImmediateAttempt;

        /**
         * @brief 尝试在非阻塞 socket 上即时写入。
         * @param[in,out] Stream 提供 socket 并记录即时写入预算的 TCP 流。
         * @param Buffer 本次写入的只读缓冲。
         * @param[out] Error 执行 socket 操作时接收原生错误的位置。
         * @return 有可交付即时结果时标记 HasResult，否则需要异步等待。
         */
        [[nodiscard]] static auto TryWrite(TcpStream& Stream, std::span<const std::byte> Buffer,
            boost::system::error_code& Error) noexcept
            -> ImmediateAttempt;

        /**
         * @brief 尝试向多个缓冲窗口即时读取 TCP 数据。
         * @param Input 借用的 TCP 流、接收窗口及错误输出。
         * @return 有可交付即时结果时标记 HasResult，否则需要异步等待。
         */
        [[nodiscard]] static auto TryReadBatch(BatchReadAttempt Input) noexcept
            -> ImmediateAttempt;

        /**
         * @brief 尝试即时写入多个只读缓冲窗口。
         * @param Input 借用的 TCP 流、输入窗口、字节上限及错误输出。
         * @return 有可交付即时结果时标记 HasResult，否则需要异步等待。
         */
        [[nodiscard]] static auto TryWriteBatch(BatchWriteAttempt Input) noexcept
            -> ImmediateAttempt;

        /**
         * @brief 尝试从多个可写窗口即时发送数据。
         * @param Input 借用的 TCP 流、输入窗口、字节上限及错误输出。
         * @return 有可交付即时结果时标记 HasResult，否则需要异步等待。
         */
        [[nodiscard]] static auto TryMutableWriteBatch(MutableBatchWriteAttempt Input) noexcept
            -> ImmediateAttempt;

        /**
         * @brief 重置预算并重新允许即时读取。
         * @param[in,out] Stream 待读取的 TCP 流。
         */
        static auto PrepareImmediateRead(TcpStream& Stream) noexcept
            -> void;

        /**
         * @brief 标记异步读取开始。
         * @param[in,out] Stream 持有读取状态的 TCP 流。
         */
        static auto BeginAsyncRead(TcpStream& Stream) noexcept
            -> void;

        /**
         * @brief 标记异步读取已结束。
         * @param[in,out] Stream 持有读取状态的 TCP 流。
         */
        static auto EndAsyncRead(TcpStream& Stream) noexcept
            -> void;

        /**
         * @brief 标记异步写入开始。
         * @param[in,out] Stream 持有写入状态的 TCP 流。
         */
        static auto BeginAsyncWrite(TcpStream& Stream) noexcept
            -> void;

        /**
         * @brief 标记异步写入已结束。
         * @param[in,out] Stream 持有写入状态的 TCP 流。
         */
        static auto EndAsyncWrite(TcpStream& Stream) noexcept
            -> void;

        /**
         * @brief 根据异步读取结果决定是否恢复即时读取。
         * @param[in,out] Stream 持有即时读取状态的 TCP 流。
         * @param Info 本次读取字节数、缓冲容量和原生错误。
         */
        static auto CompleteRead(TcpStream& Stream, const ReadCompletion& Info) noexcept
            -> void;

        /**
         * @brief 重置 TCP 即时写入的字节预算。
         * @param[in,out] Stream 待写入的 TCP 流。
         */
        static auto PrepareWrite(TcpStream& Stream) noexcept
            -> void;

        /**
         * @brief 重置预算并重新允许即时写入。
         * @param[in,out] Stream 待写入的 TCP 流。
         */
        static auto PrepareImmediateWrite(TcpStream& Stream) noexcept
            -> void;

        /**
         * @brief 根据异步写入结果决定是否恢复即时写入。
         * @param[in,out] Stream 持有即时写入状态的 TCP 流。
         * @param Bytes 本次写入的字节数。
         * @param Error 本次写入的原生错误。
         */
        static auto CompleteWrite(TcpStream& Stream, std::size_t Bytes,
            const boost::system::error_code& Error) noexcept
            -> void;

        /**
         * @brief 获取 TCP 流持有的 socket。
         * @param Stream 提供 socket 的 TCP 流。
         * @return 借用的 socket 引用，有效期不超过该流。
         */
        [[nodiscard]] static auto Socket(TcpStream& Stream) noexcept
            -> Net::ip::tcp::socket&;

    private:
        /**
         * @brief 尝试即时写入只读或可写缓冲窗口序列。
         * @tparam AttemptType 批量写入尝试类型。
         * @param Input 借用的 TCP 流、输入窗口、字节上限及错误输出。
         * @return 有可交付即时结果时标记 HasResult，否则需要异步等待。
         */
        template <class AttemptType>
        [[nodiscard]] static auto TryWriteBatchImpl(AttemptType Input) noexcept
            -> ImmediateAttempt;
    };

    /**
     * @brief 将原生 TCP 操作结果转换为中继结果。
     * @param Bytes 本次操作处理的字节数。
     * @param Error 本次操作的原生错误。
     * @return 保留字节数并映射原生错误的结果。
     */
    [[nodiscard]] auto DirectIoResult(std::size_t Bytes, const boost::system::error_code& Error) noexcept
        -> Prism::IoResult;

    /**
     * @brief 等待首次可读，不提前预约池缓冲。
     * @param Source 等待可读事件的 TCP 流。
     * @return 等待结束后交付成功或原生失败。
     */
    [[nodiscard]] auto WaitForInitialTcpData(TcpStream& Source)
        -> Net::awaitable<Prism::Fault::Failure>;

    /**
     * @brief 池耗尽时窥视一个字节以区分空 EOF 和待转发数据。
     * @param Source 待检查的 TCP 流。
     * @return 等待后交付窥视字节数及失败；零字节成功转换为 EOF。
     * @note 此操作不消耗 socket 中的字节。
     */
    [[nodiscard]] auto ProbeTcpAfterBufferFailure(TcpStream& Source)
        -> Net::awaitable<Prism::IoResult>;
} // namespace Prism::Transport::Detail
