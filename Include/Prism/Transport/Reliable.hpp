/** @file Reliable.hpp @brief 拥有TCP socket的typed I/O叶子，真实read与timer共同退出后才完成。 */
#pragma once
#include <Prism/Foundation/Fault/FailureState.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/ip/tcp.hpp>

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <optional>
#include <span>
namespace Prism::Transport
{
    class ConnectionLifetime;
    class TcpStreamRetirement;
    /**
     * @brief 拥有 TCP socket 的 Reliable 叶子载体：typed 读写、连接期限与写半关闭的真实交付点。
     * @details 输入所有权：Executor 构造时本层拥有新建 socket，SocketType 构造时移动拥有已建 socket；
     *          Connect 的 endpoint 与 timeout 按值复制进操作帧，读写 span 只借用到该操作 completion。
     *          ReleaseSocket() 把 socket 所有权整体移出给冷移交调用方，此后本层 IsOpen 为假、
     *          读写一律 InvalidArgument，它只在无在途预约的移交点使用，不授权并发发起。
     *          输出与错误：Connect 返回 awaitable<ControlResult>，数据面返回 IoResult{Bytes, Failure}。
     *          远端 EOF 映射为 Fault::Code::Eof，取消为 Canceled，其余底层错误由 Fault::FromNative 保留
     *          Native 原 category/value；deadline 到期只改写领域 Code 为 Timeout 而不抹掉原生原因。
     *          取消：OnCancel 调用 socket cancel，可重复且对未打开的 socket 直接成功；进行中的 read/write
     *          在取消后恰好完成一次并保留已交付字节。设了 Timeout_ 的读由 parallel_group 等到 native
     *          读与 timer 两个完成源都退出后才交付，超时不提前宣称操作已消失。
     *          半关闭：StartWriteShutdown 只下发 shutdown_send，写方向封止而读取方向继续可用，其自身的
     *          原生错误同样经 FromNative 交付；半关闭不是最终关闭，之后仍可 Close。
     *          最终关闭者：普通路径由本层 OnClose 关闭 socket；独占移交后本层不再拥有 socket，
     *          OnClose/OnCancel 在原域通知同一 ConnectionLifetime，流退休 owner 在真实排空后执行关闭。
     *          上层 Close 成功只表示命令已交付原 executor，真实退出须等待 Activity()->Drain()。
     *          executor：冷构造固定的 socket executor 是唯一状态域，Socket_ 与 Timeout_ 为非原子成员，
     *          SetTimeout 与所有 Start* 必须在同一执行域串行调用。
     */
    class Reliable final : public Transmission
    {
    public:
        using SocketType = Net::ip::tcp::socket;
        explicit Reliable(Net::any_io_executor Executor);
        explicit Reliable(SocketType Socket);
        /** @brief 连接参数按值拥有；真实connect和deadline均退出才返回，取消保留原生cause。 */
        auto Connect(const Net::ip::tcp::endpoint& Endpoint,
            std::chrono::milliseconds Timeout = std::chrono::seconds(5)) -> Net::awaitable<ControlResult>;
        [[nodiscard]] auto TransportType() const noexcept -> Type override
        {
            return Type::Tcp;
        }
        [[nodiscard]] auto IsOpen() const -> bool override
        {
            return Socket_ && Socket_->is_open();
        }
        auto SetTimeout(std::chrono::milliseconds Timeout) -> void override
        {
            Timeout_ = Timeout;
        }
        [[nodiscard]] auto NativeSocket() noexcept -> SocketType&
        {
            assert(Socket_);
            return *Socket_;
        }
        [[nodiscard]] auto NativeSocket() const noexcept -> const SocketType&
        {
            assert(Socket_);
            return *Socket_;
        }
        /** @brief 仅在无 I/O 且未被 RelaySession 预约的冷移交点调用；固定 executor 保持有效。 */
        [[nodiscard]] auto ReleaseSocket() noexcept -> std::optional<SocketType>;
        /**
         * @brief 在原 worker 借出直接 socket 字节流，并持有可撤销的完整中继活动预约。
         * @details 仅在无读超时、无冷移交预约且当前为空闲时成功。返回流不拥有 socket，也不改变
         *          半关闭和最终关闭 owner；Close 撤销空闲预约，在途方向真实退出后释放活动槽。
         *          调用者仍须持有本载体到流及真实 I/O 全部退出。
         */
        [[nodiscard]] auto AcquireRelayStream() -> std::unique_ptr<IByteStream> override;
        [[nodiscard]] auto DataPlaneLeaf() noexcept -> std::shared_ptr<Reliable> override;
        /**
         * @brief 为一次 TLS 操作取得叶 socket 活动 token；关闭已开始或活动耗尽时返回空。
         * @details token 必须覆盖整次 TLS 操作并在原 executor 上释放；最后一个 token 释放时，
         *          若 Close 已到达，才执行最终关闭。释放顺序保证 Activity 在真实关闭后归零。
         * @note 本方法、ReleaseSocket 与 AcquireRelayStream 的互斥依赖调用方在叶 executor 的同一
         *       串行域内调用；普通多线程 io_context 不能仅凭 DirectState_ 消除 check-then-act 竞争。
         */
        [[nodiscard]] auto AcquireDirectOperation() -> std::shared_ptr<void>;
        /** @brief 当前是否有尚未退栈的 TLS 操作 token；只用于同一原 executor 的状态检查。 */
        [[nodiscard]] auto HasActiveDirectOperation() const noexcept -> bool;

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override;
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override;
        auto StartWriteShutdown(Completion Handler) -> void override;
        [[nodiscard]] auto OnClose() -> ControlResult override;
        [[nodiscard]] auto OnCancel() -> ControlResult override;

    private:
        friend class RelaySession;
        class RelayStream;
        class RelayLease;
        struct ConnectOptions;
        struct ConnectInput;
        struct ConnectOperation;
        struct ConnectWork;
        struct ConnectInitiation;
        class TimedRead;
        class DirectLeaseState;
        [[nodiscard]] static auto AwaitConnect(ConnectInitiation Initiation) -> Net::awaitable<ControlResult>;
        auto ReleaseDirectOperation() noexcept -> void;
        auto RequestCloseAfterDirectRelease() noexcept -> void;
        /** @brief 判断关闭标志或直接 TLS 操作计数是否非零。 */
        [[nodiscard]] auto HasDirectState() const noexcept -> bool;
        [[nodiscard]] auto TryBeginDirectOperation() noexcept -> bool;
        [[nodiscard]] auto EndDirectOperation() noexcept -> bool;
        [[nodiscard]] auto FinishClose() -> ControlResult;
        static constexpr std::uint64_t DirectClosingFlag = std::uint64_t{1} << 63;
        static constexpr std::uint64_t DirectOperationMask = DirectClosingFlag - 1;
        std::optional<SocketType> Socket_;
        std::chrono::milliseconds Timeout_{0};
        std::shared_ptr<ConnectionLifetime> RelayLifetime_;
        std::shared_ptr<TcpStreamRetirement> RelayRetirement_;
        Fault::Failure RelayFailure_{};
        bool RelayReserved_{false};
        bool RelayBorrowed_{false};
        bool DirectWriteBorrowed_{false};
        std::atomic<std::uint64_t> DirectState_{0};
        bool CloseFinished_{false};
        Fault::FailureState DirectWakeFailure_{};
        std::weak_ptr<RelayLease> RelayLease_;
    };
    [[nodiscard]] auto MakeReliable(const Net::any_io_executor& Executor) -> SharedTransmission;
    [[nodiscard]] auto MakeReliable(Net::ip::tcp::socket Socket) -> SharedTransmission;
} // namespace Prism::Transport
