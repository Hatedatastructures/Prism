/**
 * @file TcpStream.hpp
 * @brief 唯一拥有已连接 TCP socket 的字节流。
 */
#pragma once

#include <Prism/Network/Transport/Stream/ByteStream.hpp>

#include <boost/asio/ip/tcp.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

namespace Prism::Transport
{
    class RelaySession;

    namespace Detail
    {
        struct TcpStreamAccess;
    } // namespace Detail

    /** @brief 握手已记录终态与最后一批预读字节的原始交付顺序。 */
    enum class TcpReadTerminalDelivery
    {
        /** @brief 与最后一批预读字节同时交付终态。 */
        WithLastPrefix,

        /** @brief 在全部预读字节之后交付终态。 */
        AfterPrefix
    };

    /**
     * @brief TCP 流销毁后的最终关闭 owner。
     * @details 只在原 worker 执行域使用。
     * @note 流未退休时不能关闭；关闭失败后须保留 owner 并检查状态。
     *       POSIX 关闭失败且句柄状态未知时不会重试该句柄。
     */
    class TcpStreamRetirement final
    {
    public:
        /**
         * @brief 保存最终关闭所属的执行器。
         * @param Executor 原 worker 执行器；调用方须保活其上下文并在该执行域调用关闭。
         */
        explicit TcpStreamRetirement(Net::any_io_executor Executor) noexcept;

        /** @brief 销毁退休 owner；析构期间的关闭尝试不返回回执。 */
        ~TcpStreamRetirement() noexcept;

        /**
         * @brief 禁止复制退休 owner。
         * @param 1 被禁止复制的对象。
         */
        TcpStreamRetirement(const TcpStreamRetirement&) = delete;

        /**
         * @brief 禁止复制赋值退休 owner。
         * @param 1 被禁止复制的对象。
         * @return 此操作已禁用。
         */
        auto operator=(const TcpStreamRetirement&) -> TcpStreamRetirement& = delete;

        /**
         * @brief 关闭已退休流移交的 socket。
         * @return 关闭已确认时成功；流未退休时为 Blocked，其他失败返回原有原因。
         * @details 关闭失败不代表句柄已关闭。
         * @note 不自动切换执行域；调用方须在原 worker 上调用并保留未完成关闭的 owner。
         */
        [[nodiscard]] auto Close() noexcept
            -> ByteStream::ControlResult;

        /**
         * @brief 查询 socket 释放或关闭时记录的首个失败。
         * @return 首次记录的失败；未记录时为成功值，后续成功不抹除历史失败。
         * @note 流尚未退休导致的 Blocked 不写入此记录。
         */
        [[nodiscard]] auto CloseFailure() const noexcept
            -> Prism::Fault::Failure
        {
            return CloseFailure_;
        }

        /**
         * @brief 在原执行域查询最终关闭状态。
         * @return 已确认关闭时为 true，否则为 false。
         */
        [[nodiscard]] auto IsClosed() const noexcept
            -> bool
        {
            return Closed_;
        }

    private:
        friend class TcpStream;
        friend class Reliable;
        friend class RelaySession;

        /**
         * @brief 接收原持有者移交的 socket。
         * @param Socket 按移动引用接管的 socket；调用前不得已有句柄或退休回执。
         */
        auto TakeSocket(Net::ip::tcp::socket&& Socket) noexcept
            -> void;

        /** @brief 标记流已交付退休回执，允许尝试最终关闭。 */
        auto Retired() noexcept
            -> void;

        /** @brief 保存的原 worker 执行器；关闭不会自动向其调度。 */
        Net::any_io_executor Executor_;
        /** @brief 尚未释放原生句柄的已移交 socket。 */
        std::optional<Net::ip::tcp::socket> Socket_;
        /** @brief 从 socket 释放、仍待最终关闭的原生句柄。 */
        std::optional<Net::ip::tcp::socket::native_handle_type> Native_;
        /** @brief 已记录的首个 socket 释放或关闭失败。 */
        Prism::Fault::Failure CloseFailure_{};
        /** @brief 原持有者是否已交付退休回执。 */
        bool Retired_{false};
        /** @brief 是否已确认最终关闭。 */
        bool Closed_{false};
        /** @brief POSIX 关闭失败后句柄状态未知；不重试，也不报告为已关闭。 */
        bool CloseUnknown_{false};
    };

    /** @brief 一层预读及其终态；失败保持 sticky，不再读取后续层。 */
    struct TcpReadSegment final
    {
        /** @brief 本层待交付的预读字节。 */
        std::vector<std::byte> Bytes;
        /** @brief 预读关联的终态；无终态时为成功值。 */
        Prism::Fault::Failure Terminal{};
        /** @brief 终态与最后一批预读的交付顺序。 */
        TcpReadTerminalDelivery Delivery{TcpReadTerminalDelivery::WithLastPrefix};
    };

    /** @brief 已连接的唯一 socket 和按层排序的预读及终态。 */
    struct TcpStreamInput final
    {
        /** @brief 按值移交的已连接 socket。 */
        Net::ip::tcp::socket Socket;
        /** @brief 按层排序的预读及终态。 */
        std::vector<TcpReadSegment> ReadSegments;
        /** @brief 可选的最终关闭 owner。 */
        std::shared_ptr<TcpStreamRetirement> Retirement{};
    };

    /**
     * @brief 拥有已连接 socket 的字节流。
     * @details 按层交付预读及其粘滞终态。
     * @note 调用方须在全部泵和 I/O 排空后销毁流。存在退休 owner 时，socket 随析构移交给它。
     *       各成员须在绑定执行域使用，每个方向最多一项 I/O；流不更改调用方设置的 TCP_NODELAY。
     */
    class TcpStream final : public ByteStream
    {
    public:
        /**
         * @brief 接管 socket、预读和可选退休 owner。
         * @param Input 按值移交的构造输入。
         */
        explicit TcpStream(TcpStreamInput Input) noexcept;

        /** @brief 销毁流；有退休 owner 时先移交 socket，成员销毁后再交付退休回执。 */
        ~TcpStream() noexcept override;

        /**
         * @brief 按顺序读取预读片段或底层 socket。
         * @param Buffer 借用的接收缓冲，须保持有效至操作完成。
         * @return 等待读取结束，返回字节数及可能同时出现的终态或失败。
         * @note 进入操作时协程已取消会先返回 Canceled；调用方须保持流存活至等待结束。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override;

        /**
         * @brief 向 socket 写入部分字节。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至操作完成。
         * @return 等待写入结束，返回已写字节数和失败原因。
         * @note 进入操作时协程已取消会先返回 Canceled；调用方须保持流存活至等待结束。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override;

        /**
         * @brief 半关闭 socket 的发送方向。
         * @return 等待操作结束；成功无值，失败时返回原因。
         * @note 进入操作时协程已取消会返回 Canceled；调用方须保持流存活至等待结束。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override;

        /**
         * @brief 获取流绑定的执行器。
         * @return 执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override;

        /**
         * @brief 尝试同步非阻塞读取预读前缀或 socket 数据。
         * @param[out] Buffer 借用的接收缓冲。
         * @return 同步取得结果时返回读取结果，需异步等待时返回空值。
         */
        [[nodiscard]] auto TryReadSomeSync(std::span<std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult> override;

        /**
         * @brief 尝试同步非阻塞写入 socket。
         * @param Buffer 借用的只读输入缓冲。
         * @return 同步取得结果时返回写入结果，需异步等待时返回空值。
         */
        [[nodiscard]] auto TryWriteSomeSync(std::span<const std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult> override;

        /**
         * @brief 使用 RelayLane 的直接读入口。
         * @param Buffer 借用的接收缓冲，须保持有效至操作完成。
         * @return 等待读取结束，返回字节数和失败原因。
         * @note 此入口不预查协程取消状态；调用前须检查连接生命周期并由外层负责取消。
         *       调用方须保活流至等待结束。
         */
        [[nodiscard]] auto ReadSomeDirect(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 使用 RelayLane 的直接写入口。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至操作完成。
         * @return 等待写入结束，返回字节数和失败原因。
         * @note 此入口不预查协程取消状态；调用前须检查连接生命周期并由外层负责取消。
         *       调用方须保活流至等待结束。
         */
        [[nodiscard]] auto WriteSomeDirect(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 使用 RelayLane 的直接写半关闭入口。
         * @return 等待操作结束；成功无值，失败时返回原因。
         * @note 此入口不预查协程取消状态；调用前须检查连接生命周期并由外层负责取消。
         *       调用方须保活流至等待结束。
         */
        [[nodiscard]] auto ShutdownWriteDirect()
            -> Net::awaitable<ControlResult>;

        /**
         * @brief 大流量连接按需将内核收发缓冲调大到 1 MiB，避免短连接承受内核池分配开销。
         */
        auto TuneBulkBuffers() noexcept
            -> void;

    private:
        friend struct Detail::TcpStreamAccess;

        /** @brief 常规读写连续即时系统调用的次数预算，用于避免长期占用 worker。 */
        static constexpr std::size_t ImmediateIoBudget = 128;

        /** @brief 直通泵连续即时读写的默认字节预算，兼顾高并发 Echo64 吞吐与多流公平性。 */
        static constexpr std::size_t DefaultDirectImmediateIoBudget = 2U * 1024U * 1024U;

        /**
         * @brief 执行预读回放或 socket 部分读取。
         * @tparam CheckCancellation 是否在读取前检查协程取消状态。
         * @param Buffer 借用的接收缓冲，须保持有效至等待结束。
         * @return 等待读取结束，返回字节数及终态或失败。
         * @note 调用方须保活本对象至等待结束。
         */
        template <bool CheckCancellation>
        [[nodiscard]] auto ReadSomeImpl(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 执行 socket 部分写入。
         * @tparam CheckCancellation 是否在写入前检查协程取消状态。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至等待结束。
         * @return 等待写入结束，返回字节数及失败。
         * @note 调用方须保活本对象至等待结束。
         */
        template <bool CheckCancellation>
        [[nodiscard]] auto WriteSomeImpl(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 执行 socket 发送方向的半关闭。
         * @tparam CheckCancellation 是否在半关闭前检查协程取消状态。
         * @return 等待半关闭结束；成功无值，失败时返回原因。
         * @note 调用方须保活本对象至等待结束。
         */
        template <bool CheckCancellation>
        [[nodiscard]] auto ShutdownWriteImpl()
            -> Net::awaitable<ControlResult>;

        /** @brief 最后析构，在 socket 移交退休 owner 且成员销毁后交付回执。 */
        struct RetirementSentinel final
        {
            /** @brief 共享持有的可选最终关闭 owner。 */
            std::shared_ptr<TcpStreamRetirement> Owner;
            /** @brief 存在 owner 时交付流及成员的退休回执。 */
            ~RetirementSentinel() noexcept;
        };

        /** @brief 最后析构的退休回执，确保其他成员先销毁。 */
        RetirementSentinel Retirement_;
        /** @brief socket 创建时绑定的执行器。 */
        const Net::any_io_executor Executor_;
        /** @brief 当前流独占的 socket；析构时可移交退休 owner。 */
        Net::ip::tcp::socket Socket_;
        /** @brief 按顺序读取的预读片段和终态。 */
        std::vector<TcpReadSegment> ReadSegments_;
        /** @brief 当前处理的预读片段索引。 */
        std::size_t SegmentIndex_{0};
        /** @brief 当前片段中已交付的字节数。 */
        std::size_t PrefixOffset_{0};
        /** @brief 常规路径连续成功的即时读取次数。 */
        std::size_t ImmediateReads_{0};
        /** @brief 常规路径连续成功的即时写入次数。 */
        std::size_t ImmediateWrites_{0};
        /** @brief 直通泵连续即时读取的字节数。 */
        std::size_t DirectReadBytes_{0};
        /** @brief 直通泵连续即时写入的字节数。 */
        std::size_t DirectWriteBytes_{0};
        /** @brief 直通泵连续即时操作的字节预算。 */
        std::size_t DirectImmediateIoBudget_{DefaultDirectImmediateIoBudget};
        /** @brief 是否允许尝试即时读取（默认关闭，满缓冲读回后再启用以省去短连接 WSAEWOULDBLOCK 系统调用）。 */
        bool ImmediateReadsEnabled_{false};
        /** @brief 是否允许尝试即时写入。 */
        bool ImmediateWritesEnabled_{true};
        /** @brief socket 是否已启用非阻塞模式。 */
        bool NonBlocking_{false};
        /** @brief 是否有异步读取在途。 */
        bool AsyncReadPending_{false};
        /** @brief 是否有异步写入在途。 */
        bool AsyncWritePending_{false};
        /** @brief 是否已将内核收发缓冲升级为大流量尺寸。 */
        bool BulkBuffersTuned_{false};
    };
} // namespace Prism::Transport
