/** @file Reliable.hpp @brief TCP socket 载体的连接、读写与活动预约。 */
#pragma once
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/ip/tcp.hpp>

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <optional>
#include <span>

namespace Prism::Transport
{
    class ConnLifetime;
    class TcpStreamRetirement;

    /**
     * @brief 拥有 TCP socket 的叶子载体，提供连接、读写和写半关闭。
     * @details 操作和状态须在绑定执行域串行访问。
     * @note 关闭请求受理不代表活动已退休；调用方须等待排空并核验退休状态。
     *       socket 独占移交后，最终关闭由流的退休 owner 负责。
     */
    class Reliable final : public IoTransport
    {
    public:
        /** @brief 叶载体使用的 TCP socket 类型。 */
        using SocketType = Net::ip::tcp::socket;

        /**
         * @brief 在指定执行域创建 socket。
         * @param Executor socket 使用的执行器。
         */
        explicit Reliable(Net::any_io_executor Executor);

        /**
         * @brief 接管现有 socket。
         * @param Socket 按值移交的 TCP socket。
         */
        explicit Reliable(SocketType Socket);

        /**
         * @brief 连接指定端点。
         * @param Endpoint 调用时复制的远端端点；返回等待对象后不再借用。
         * @param Timeout 连接期限；非正值不设置有效期限。
         * @return 等待连接和期限操作退出；成功无值，取消、超时或失败时返回原因。
         * @note 超时保留原生错误；已发起的连接失败后会尝试关闭 socket。
         */
        auto Connect(const Net::ip::tcp::endpoint& Endpoint,
            std::chrono::milliseconds Timeout = std::chrono::seconds(5))
            -> Net::awaitable<ControlResult>;

        /**
         * @brief 获取载体类型。
         * @return TCP 类型。
         */
        [[nodiscard]] auto TransportType() const noexcept
            -> Type override
        {
            return Type::Tcp;
        }

        /**
         * @brief 查询是否仍持有打开的 socket。
         * @return socket 打开时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Socket_ && Socket_->is_open();
        }

        /**
         * @brief 设置后续读取的超时。
         * @param Timeout 读取期限；非正值不启用计时器。
         */
        auto SetTimeout(std::chrono::milliseconds Timeout)
            -> void override
        {
            Timeout_ = Timeout;
        }

        /**
         * @brief 借用当前 socket。
         * @return socket 引用；socket 移出或本对象销毁后引用失效。
         * @note 调用方须保证当前仍持有 socket。
         */
        [[nodiscard]] auto NativeSocket() noexcept
            -> SocketType&
        {
            assert(Socket_);
            return *Socket_;
        }

        /**
         * @brief 借用只读的当前 socket。
         * @return socket 引用；socket 移出或本对象销毁后引用失效。
         * @note 调用方须保证当前仍持有 socket。
         */
        [[nodiscard]] auto NativeSocket() const noexcept
            -> const SocketType&
        {
            assert(Socket_);
            return *Socket_;
        }

        /**
         * @brief 在冷移交点移出 socket。
         * @return 成功时返回 socket；不存在或被其他借用占用时返回空值。
         * @details 调用前须停止所有 I/O。
         */
        [[nodiscard]] auto ReleaseSocket() noexcept
            -> std::optional<SocketType>;

        /**
         * @brief 在原 worker 借出直接 socket 字节流。
         * @return 成功返回借用流；执行域、空闲状态或预约条件不满足时为空。
         * @details 借用期间不转移 socket 关闭权。
         * @note 已启用读取超时时拒绝借出；调用方须保活载体至借用流及实际 I/O 全部退出。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<ByteStream> override;

        /**
         * @brief 获取本载体的数据面叶。
         * @return 共享句柄；本对象未被共享持有时为空。
         */
        [[nodiscard]] auto DataPlaneLeaf() noexcept
            -> std::shared_ptr<Reliable> override;

        /**
         * @brief 为一次 TLS 操作预约叶 socket 活动。
         * @return 成功返回活动 token，状态不允许或预约失败时为空。
         * @details token 须覆盖整次操作并在原域释放。
         * @note 与 socket 移交及借用的互斥依赖调用方在同一执行域串行调用。
         *       关闭已请求时，最后一个 token 释放后才会继续请求关闭。
         */
        [[nodiscard]] auto AcquireDirectOperation()
            -> std::shared_ptr<void>;

        /**
         * @brief 在原执行域查询 TLS 操作预约。
         * @return 仍有活动 token 时为 true，否则为 false。
         */
        [[nodiscard]] auto HasActiveDirectOperation() const noexcept
            -> bool;

    protected:
        /**
         * @brief 在原执行域启动一次 TCP 读取。
         * @param[out] Buffer 借用的输出缓冲，须保持有效至 Handler 开始执行。
         * @param Handler 接收实际字节数和错误的完成回调。
         * @note 配置超时时等待读取和计时器均退出后交付结果。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 在原执行域启动一次 TCP 写入。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至 Handler 开始执行。
         * @param Handler 接收实际字节数和错误的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 请求关闭 socket 写方向，读取方向仍可使用。
         * @param Handler 接收半关闭结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override;

        /**
         * @brief 撤销中继借用并处理本层关闭请求。
         * @return 关闭动作结果；直接操作尚未退出时可能返回 WouldBlock 或其他错误。
         * @note 已移交 socket 的最终关闭由对应退休 owner 负责。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override;

        /**
         * @brief 请求取消 socket 或中继活动。
         * @return 请求处理成功时无值，底层取消失败时返回错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override;

    private:
        friend class RelaySession;
        /** @brief 借用 socket 的中继字节流。 */
        class RelayStream;
        /** @brief 管理中继 I/O 预约和撤销。 */
        class RelayLease;
        /** @brief 已复制的连接端点和期限。 */
        struct ConnectOptions;
        /** @brief 保活载体并持有连接选项的输入。 */
        struct ConnectInput;
        /** @brief 执行连接及期限竞争的异步操作。 */
        struct ConnectOperation;
        /** @brief 在活动预约内发起连接的工作项。 */
        struct ConnectWork;
        /** @brief 持有连接输入及完成执行器的发起对象。 */
        struct ConnectInitiation;
        /** @brief 合并读取和计时器完成结果。 */
        class TimedRead;
        /** @brief 一次直接操作的活动租约。 */
        class DirectLeaseState;

        /**
         * @brief 等待连接发起和完成结果。
         * @param Initiation 按值接收的连接发起信息。
         * @return 等待结束后返回连接结果；已有取消或连接失败时返回错误。
         */
        [[nodiscard]] static auto AwaitConnect(ConnectInitiation Initiation)
            -> Net::awaitable<ControlResult>;

        /** @brief 归还直接操作计数；最后一项退出时推进已请求的关闭。 */
        auto ReleaseDirectOperation() noexcept
            -> void;

        /** @brief 重新请求关闭，并记录发起失败。 */
        auto RequestCloseAfterDirectRelease() noexcept
            -> void;

        /**
         * @brief 查询关闭标志或直接操作计数是否非零。
         * @return 存在关闭标志或活动计数时为 true，否则为 false。
         */
        [[nodiscard]] auto HasDirectState() const noexcept
            -> bool;

        /**
         * @brief 在尚未封止时增加直接操作计数。
         * @return 计数成功为 true；关闭标志已设置时为 false。
         */
        [[nodiscard]] auto TryBeginDirectOperation() noexcept
            -> bool;

        /**
         * @brief 归还一次直接操作计数。
         * @return 已请求关闭且本次归还后计数为零时为 true，否则为 false。
         */
        [[nodiscard]] auto EndDirectOperation() noexcept
            -> bool;

        /**
         * @brief 执行本层关闭或通知已移交的中继 owner。
         * @return 动作成功时无值；直接操作未退出或关闭失败时返回错误。
         */
        [[nodiscard]] auto FinishClose()
            -> ControlResult;

        /** @brief 直接操作状态中的关闭标志位。 */
        static constexpr std::uint64_t DirectClosingFlag = std::uint64_t{1} << 63;
        /** @brief 直接操作状态中的活动计数掩码。 */
        static constexpr std::uint64_t DirectOperationMask = DirectClosingFlag - 1;

        /** @brief 本层持有的 socket；移交后为空。 */
        std::optional<SocketType> Socket_;
        /** @brief 后续读取使用的超时期限。 */
        std::chrono::milliseconds Timeout_{0};
        /** @brief 已移交中继使用的连接生命周期。 */
        std::shared_ptr<ConnLifetime> RelayLifetime_;
        /** @brief 中继 socket 的退休与关闭 owner。 */
        std::shared_ptr<TcpStreamRetirement> RelayRetirement_;
        /** @brief 中继期间保存的关闭或取消结果。 */
        Fault::Failure RelayFailure_{};
        /** @brief 是否由中继会话预约 socket。 */
        bool RelayReserved_{false};
        /** @brief 是否已借出双向中继流。 */
        bool RelayBorrowed_{false};
        /** @brief 是否已借出仅写方向的直接流。 */
        bool DirectWriteBorrowed_{false};
        /** @brief 原子保存直接操作计数和关闭标志。 */
        std::atomic<std::uint64_t> DirectState_{0};
        /** @brief 本层 socket 关闭路径是否已成功完成。 */
        bool CloseFinished_{false};
        /** @brief 直接操作关闭或重新请求关闭时记录的错误。 */
        Fault::FailState DirectWakeFailure_{};
        /** @brief 可撤销的中继活动预约，不延长其寿命。 */
        std::weak_ptr<RelayLease> RelayLease_;
    };

    /**
     * @brief 创建接管现有 socket 的 TCP 载体。
     * @param Socket 按值移交的 TCP socket。
     * @return 新载体的共享句柄。
     */
    [[nodiscard]] auto MakeReliable(Net::ip::tcp::socket Socket)
        -> SharedIoTransport;
} // namespace Prism::Transport
