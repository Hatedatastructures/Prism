/** @file TcpStream.hpp @brief 唯一拥有已连接 TCP socket 的字节流。 */
#pragma once

#include <Prism/Transport/IByteStream.hpp>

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
        WithLastPrefix,
        AfterPrefix
    };

    /**
     * @brief TCP 流销毁后的最终关闭 owner。
     * @details 只在原 worker 使用；流析构前后依次唯一拥有 socket，未确认关闭时保留 socket 或 Windows
     *          原生句柄并返回首因，调用方必须保活本对象及关联预约直至重试成功。流未退休时 Close 返回
     *          Blocked；调用方须由流的实际 owner 确认退出，不能把该结果当作退休。没有半关闭或数据 I/O。
     */
    class TcpStreamRetirement final
    {
    public:
        explicit TcpStreamRetirement(Net::any_io_executor Executor) noexcept;
        ~TcpStreamRetirement() noexcept;
        TcpStreamRetirement(const TcpStreamRetirement&) = delete;
        auto operator=(const TcpStreamRetirement&) -> TcpStreamRetirement& = delete;

        /** @brief 真实关闭已退休流移交的 socket；未成功前保留唯一所有权并允许重试。 */
        [[nodiscard]] auto Close() noexcept -> IByteStream::ControlResult;
        /** @brief 返回关闭过程的首个原生失败；即使后续重试成功也不抹除。 */
        [[nodiscard]] auto CloseFailure() const noexcept -> Prism::Fault::Failure
        {
            return CloseFailure_;
        }
        /** @brief 已确认最终关闭；原执行域同步查询。 */
        [[nodiscard]] auto IsClosed() const noexcept -> bool
        {
            return Closed_;
        }

    private:
        friend class TcpStream;
        friend class Reliable;
        friend class RelaySession;
        auto TakeSocket(Net::ip::tcp::socket&& Socket) noexcept -> void;
        auto Retired() noexcept -> void;
        Net::any_io_executor Executor_;
        std::optional<Net::ip::tcp::socket> Socket_;
        std::optional<Net::ip::tcp::socket::native_handle_type> Native_;
        Prism::Fault::Failure CloseFailure_{};
        bool Retired_{false};
        bool Closed_{false};
        // POSIX close() 失败后句柄状态未知；隔离该句柄，不重试也不报告为已关闭。
        bool CloseUnknown_{false};
    };

    /** @brief 一层预读及其终态；失败保持 sticky，不再读取后续层。 */
    struct TcpReadSegment final
    {
        std::vector<std::byte> Bytes;
        Prism::Fault::Failure Terminal{};
        TcpReadTerminalDelivery Delivery{TcpReadTerminalDelivery::WithLastPrefix};
    };

    /** @brief 已连接的唯一 socket 和按层排序的预读及终态。 */
    struct TcpStreamInput final
    {
        Net::ip::tcp::socket Socket;
        std::vector<TcpReadSegment> ReadSegments;
        std::shared_ptr<TcpStreamRetirement> Retirement{};
    };

    /**
     * @brief 已连接 socket 的字节流 owner，数据操作直接交给 Asio socket。
     * @details 构造时按值移动 socket 与按层排序的预读；每次读取至多交付一层及其粘滞终态。
     *          首个粘滞终态后的各层仍由流持有，但原有读取语义使它们不可达。
     *          读写 span 只借用到真实 completion，Bytes 和 Failure
     *          同时返回，EOF、取消及 Native cause 不折叠。每方向最多一个操作，取消来自
     *          调用 coroutine 的 slot；取消后等待 socket completion 才返回。
     *          ShutdownWrite 只关闭发送方向；唯一连接 owner 在全部泵与 I/O drain 后析构流。
     *          若提供 Retirement，析构时将 socket 移交给该唯一退休 owner，后者在原域执行最终关闭；
     *          否则由 socket 析构直接关闭。所有成员均在 socket 构造时固定的 worker executor 上调用。
     *          保留调用方已设置的 TCP_NODELAY；监听准入或拨号阶段负责配置该选项。
     *          非阻塞设置成功时优先试探 socket；每方向连续成功试探次数有界，之后通过异步 I/O 让出。
     *          读探测遇到未就绪时暂时停用后续失败试探，只有异步读交付完整缓冲才恢复，
     *          避免源端供给不足时每个数据块重复一次失败系统调用。RelayLane 等待首个可读事件后
     *          再预约数据块，空闲连接不为首次读取持有数据缓冲。
     */
    class TcpStream final : public IByteStream
    {
    public:
        explicit TcpStream(TcpStreamInput Input) noexcept;
        ~TcpStream() noexcept override;

        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override;
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override;
        [[nodiscard]] auto ShutdownWrite() -> Net::awaitable<ControlResult> override;
        [[nodiscard]] auto Executor() const -> Net::any_io_executor override;

        /** @brief RelayLane 专用的已绑定取消快速入口；调用者须先检查连接生命周期。 */
        [[nodiscard]] auto ReadSomeDirect(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult>;
        /** @brief RelayLane 专用的已绑定取消快速入口；调用者须先检查连接生命周期。 */
        [[nodiscard]] auto WriteSomeDirect(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;
        /** @brief RelayLane 专用的半关闭快速入口；调用者须先检查连接生命周期。 */
        [[nodiscard]] auto ShutdownWriteDirect() -> Net::awaitable<ControlResult>;

    private:
        friend struct Detail::TcpStreamAccess;
        // 连续即时系统调用必须周期性让出 worker，避免小片段流量独占事件循环。
        static constexpr std::size_t ImmediateIoBudget = 32;
        // 直通泵按实际读写字节限制连续占用；默认每 2 MiB 让出一次，避免短连接的一方向长期饿死另一方向。
        static constexpr std::size_t DefaultDirectImmediateIoBudget = 2U * 1024U * 1024U;
        template <bool CheckCancellation>
        [[nodiscard]] auto ReadSomeImpl(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult>;
        template <bool CheckCancellation>
        [[nodiscard]] auto WriteSomeImpl(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;
        template <bool CheckCancellation>
        [[nodiscard]] auto ShutdownWriteImpl() -> Net::awaitable<ControlResult>;

        /** @brief 最后析构，在 socket 移交退休 owner 且成员销毁后交付回执。 */
        struct RetirementSentinel final
        {
            std::shared_ptr<TcpStreamRetirement> Owner;
            ~RetirementSentinel() noexcept;
        };
        RetirementSentinel Retirement_;
        const Net::any_io_executor Executor_;
        Net::ip::tcp::socket Socket_;
        std::vector<TcpReadSegment> ReadSegments_;
        std::size_t SegmentIndex_{0};
        std::size_t PrefixOffset_{0};
        std::size_t ImmediateReads_{0};
        std::size_t ImmediateWrites_{0};
        std::size_t DirectReadBytes_{0};
        std::size_t DirectWriteBytes_{0};
        std::size_t DirectImmediateIoBudget_{DefaultDirectImmediateIoBudget};
        bool ImmediateReadsEnabled_{true};
        bool ImmediateWritesEnabled_{true};
        bool NonBlocking_{false};
        bool AsyncReadPending_{false};
        bool AsyncWritePending_{false};
    };
} // namespace Prism::Transport
