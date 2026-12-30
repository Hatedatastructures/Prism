/**
 * @file MemStream.hpp
 * @brief 同一strand上的有界内存流，统一IoResult和真实等待操作。
 */
#pragma once
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/experimental/channel.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <utility>

namespace Prism
{
    /**
     * @brief 测试与基准使用的有界内存流载体。
     * @details 配对端点共用 strand，各自持有队列。
     * @note 端点以弱引用保存对端，在途写入持有本端及可用的对端状态。
     *       除 Closed 外的状态须在共享 strand 上串行访问，或在驱动事件循环前配置。
     */
    class MemStream : public IoTransport
    {
    public:
        /** @brief 默认不限制读取等待时间。 */
        static constexpr std::chrono::milliseconds DefaultTimeout{0};

        /**
         * @brief 单端状态及有界接收队列。
         * @details 每端最多排队 64 个 64 KiB 块。
         * @note 池按需增长；整块读完才归还租约，对端关闭不直接销毁未读块。
         */
        struct State final
        {
            /**
             * @brief 在指定执行器上创建端点状态和通知通道。
             * @param Executor 两个通道及状态共用的 strand 执行器。
             */
            explicit State(ExecutorType Executor);
            /** @brief 串行访问端点队列和非原子状态的执行器。 */
            ExecutorType Executor;
            /** @brief 队列有数据或端点状态变化时的通知通道。 */
            Net::experimental::channel<void(boost::system::error_code)> Readable;
            /** @brief 接收队列有空位或端点状态变化时的通知通道。 */
            Net::experimental::channel<void(boost::system::error_code)> Writable;
            /** @brief 按需提供有界队列块的内存池。 */
            Memory::BytePool Pool;
            /** @brief 最多容纳 64 个已接收内存块的环形队列。 */
            std::array<std::optional<Memory::OwnedBytes>, 64> Queue;
            /** @brief 下一个读取块的队列下标。 */
            std::size_t Head{0};
            /** @brief 下一个写入块的队列下标。 */
            std::size_t Tail{0};
            /** @brief 当前排队的内存块数。 */
            std::size_t Count{0};
            /** @brief 当前读取块中已消费的字节数。 */
            std::size_t Offset{0};
            /** @brief 取消时递增并由在途操作用于检测取消的纪元。 */
            std::uint64_t CancelEpoch{0};
            /** @brief 本端已关闭状态，供跨执行域查询使用。 */
            std::atomic<bool> Closed{false};
            /** @brief 对端已关闭写方向且队列读尽后返回 EOF。 */
            bool PeerEof{false};
            /** @brief 本端已关闭写方向。 */
            bool WriteClosed{false};
            /** @brief 后续读取的超时；非正值表示不设超时。 */
            std::chrono::milliseconds Timeout{DefaultTimeout};
        };

        /**
         * @brief 创建没有配对端点的内存流。
         * @param Executor 用于创建本端 strand 的底层执行器。
         */
        explicit MemStream(ExecutorType Executor);

        /**
         * @brief 查询本端是否已执行关闭动作。
         * @return 本端未关闭时返回 true，否则返回 false；不反映对端状态。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !In_->Closed.load();
        }

        /**
         * @brief 设置后续读取的超时时间。
         * @param Timeout 正值启用读取超时；零或负值关闭读取超时。
         * @note 须在原 strand 串行设置，或在事件循环开始驱动前设置。
         */
        auto SetTimeout(std::chrono::milliseconds Timeout)
            -> void override
        {
            In_->Timeout = Timeout;
        }

    protected:
        /**
         * @brief 提交本端队列的读取。
         * @param Buffer 借用的输出缓冲，须保持有效直至 Handler 返回。
         * @param Handler 在原 strand 完成一次回调并交付字节数和结果；超时返回 Timeout，
         *                关闭或取消返回 Canceled，对端写关闭且队列读尽返回 Eof。
         * @note SetTimeout 只影响读取；取消不清空已排队数据。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 向对端队列提交写入。
         * @param Buffer 借用的输入缓冲，须保持有效且不变直至 Handler 返回。
         * @param Handler 在原 strand 完成一次回调并交付字节数和结果；关闭返回 ConnectionAborted，
         *                取消返回 Canceled，内存池分配失败时交付池错误。
         * @note 队列满时等待空间；每次成功写入至多复制一个池块且不设超时。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 关闭本端写方向并通知仍存活的对端。
         * @param Handler 在原 strand 完成一次回调；本端写方向关闭并通知对端后交付结果。
         *                本端读取方向仍可用。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override;

        /**
         * @brief 执行本端关闭并唤醒等待操作。
         * @return 成功表示本端关闭状态已置位，并已通知仍存活的对端。
         * @note 须另行等待 Activity 的 Drain，以确认在途操作排空。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override;

        /**
         * @brief 唤醒本端取消影响的等待操作。
         * @return 成功表示取消纪元已推进并已发出通知。
         * @note 已排队的数据不会因此清空。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override;

    private:
        /** @brief 读取协程持有的端点状态和借用输出缓冲。 */
        struct ReadInput;
        /** @brief 写入协程持有的端点状态和借用输入缓冲。 */
        struct WriteInput;
        /** @brief 执行队列读取、超时和取消检查的组合操作。 */
        struct ReadOperation;
        /** @brief 执行队列写入、背压和取消检查的组合操作。 */
        struct WriteOperation;
        /**
         * @brief 唤醒指定端点的读写等待者。
         * @param Value 要通知的端点状态。
         */
        static auto Notify(const std::shared_ptr<State>& Value)
            -> void;

        /**
         * @brief 将 Asio 通知错误转换为 I/O 结果。
         * @param Error 收到的 Asio 错误码。
         * @return 零字节结果及保留原生错误类别和值的故障。
         */
        [[nodiscard]] static auto Failure(boost::system::error_code Error)
            -> IoResult;

        /**
         * @brief 接管端点状态并以弱引用保存配对端。
         * @param Input 由本端共享持有的状态。
         * @param Peer 可能已销毁的配对端状态。
         */
        MemStream(std::shared_ptr<State> Input, std::weak_ptr<State> Peer);
        /** @brief 本端共享持有的队列和 I/O 状态。 */
        std::shared_ptr<State> In_;
        /** @brief 不延长配对端生命周期的状态引用。 */
        std::weak_ptr<State> Peer_;
        /**
         * @brief 声明创建一对内存流端点的友元入口。
         * @param Executor 两端共享 strand 使用的执行器。
         * @return 可相互读写的两个端点。
         */
        friend auto MakeMemoryPair(ExecutorType Executor)
            -> std::pair<MemStream, MemStream>;
    };

    /**
     * @brief 创建共享 strand 的一对内存流端点。
     * @param Executor 创建两端共享 strand 所用的执行器。
     * @return 可相互读写的两个端点；调用方负责各端关闭与排空。
     */
    [[nodiscard]] auto MakeMemoryPair(Net::any_io_executor Executor)
        -> std::pair<MemStream, MemStream>;
    static_assert(IoTransportLike<MemStream>);
} // namespace Prism
