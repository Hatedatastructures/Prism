/**
 * @file Providers.hpp
 * @brief 原生 QUIC stream 与 datagram provider 接口。
 */
#pragma once

#include <Prism/Protocols/Transport/Quic/Engine/Connection.hpp>
#include <Prism/Protocols/Transport/Quic/Engine/StreamAction.hpp>

#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <system_error>
#include <utility>

namespace Prism::Quic::Detail
{
    /**
     * @brief 按批次阈值合并 stream 回调数据。
     * @param State 接收状态。
     * @param Data 待复制的回调数据；单次数据可超过批次阈值。
     */
    auto AppendStreamReceiveData(StreamState& State, std::span<const std::byte> Data)
        -> void;

    /** @brief 将 native QUIC 流状态暴露为流提供者。 */
    class NativeStream final : public StreamProvider, public std::enable_shared_from_this<NativeStream>
    {
    public:
        /**
         * @brief 绑定 native 连接和流状态。
         * @param OwnerValue native 连接的弱引用。
         * @param StateValue 共享流状态。
         */
        NativeStream(std::weak_ptr<QuicSession> OwnerValue, std::shared_ptr<StreamState> StateValue);

        /**
         * @brief 读取流中已接收或后续到达的数据。
         * @param Buffer 输出缓冲，须保持有效至协程完成。
         * @param[out] ErrorCode 接收错误，须保持有效至协程完成。
         * @return 等待读取结束后返回字节数；EOF 或失败时通过 ErrorCode 报告。
         * @note 调用时清空 ErrorCode；状态缺失或缓冲为空时返回零。
         */
        [[nodiscard]] auto Read(std::span<std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t> override;

        /**
         * @brief 写入一段流数据。
         * @param Buffer 输入缓冲，须保持有效且不变至协程完成。
         * @param[out] ErrorCode 写入错误，须保持有效至协程完成。
         * @return 等待写入结束后返回写入字节数；失败时通过 ErrorCode 报告。
         * @note 调用时清空 ErrorCode；状态缺失或缓冲为空时返回零。
         */
        [[nodiscard]] auto Write(std::span<const std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t> override;

        /**
         * @brief 请求关闭此流。
         * @return 成功表示关闭已受理或已结束；无法受理时返回错误。
         */
        [[nodiscard]] auto Close()
            -> ControlResult override;

        /**
         * @brief 获取该流的活动与关闭回执。
         * @return 共享活动对象；没有流状态时为空。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        /**
         * @brief 请求结束流的写入方向。
         * @return 等待本地写端关闭操作结束；失败时返回错误。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override;

        /**
         * @brief 等待对端确认本地 FIN。
         * @return 确认后成功；写端尚未排空或连接失败时返回错误。
         */
        [[nodiscard]] auto WaitForWriteAcknowledgement()
            -> Net::awaitable<ShutdownResult> override;

        /**
         * @brief 查询 QUIC 流标识。
         * @return 流标识；没有流状态时返回 -1。
         */
        [[nodiscard]] auto StreamId() const noexcept
            -> std::int64_t override
        {
            if (State_)
            {
                return State_->Id;
            }
            return -1;
        }

        /**
         * @brief 获取流状态使用的执行器。
         * @return 流执行器；没有流状态时返回空执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            if (State_)
            {
                return State_->Executor;
            }
            return Net::any_io_executor{};
        }

        /**
         * @brief 查询流的关闭状态。
         * @return 流状态缺失或已关闭时为 true，否则为 false。
         */
        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override
        {
            return !State_ || State_->Closed;
        }

    private:
        /**
         * @brief 保持流操作预约并读取数据或终态。
         * @param Reservation 按值持有的流活动预约。
         * @param Buffer 借用的输出缓冲，须保持有效至协程完成。
         * @param[out] ErrorCode 接收错误，须保持有效至协程完成。
         * @return 等待读取结束，返回复制的字节数。
         */
        [[nodiscard]] static auto ReadOwned(StreamAction::Operation Reservation, std::span<std::byte> Buffer,
            std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t>;
        /**
         * @brief 保持流操作预约并提交写入。
         * @param Reservation 按值持有的流活动预约。
         * @param Buffer 借用的数据，须保持有效且不变至协程完成。
         * @param[out] ErrorCode 写入错误，须保持有效至协程完成。
         * @return 等待提交结束，返回接纳的字节数。
         */
        [[nodiscard]] static auto WriteOwned(StreamAction::Operation Reservation,
            std::span<const std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t>;
        /**
         * @brief 保持流预约并等待写方向关闭。
         * @param Owner 共享持有的流提供者。
         * @param Reservation 按值持有的流活动预约。
         * @return 等待本地关闭尝试结束，返回结果。
         */
        [[nodiscard]] static auto ShutdownOwned(std::shared_ptr<NativeStream> Owner,
            StreamAction::Operation Reservation)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        /**
         * @brief 保持流预约并等待 FIN 确认。
         * @param Owner 共享持有的流提供者。
         * @param Reservation 按值持有的流活动或终态观察预约。
         * @return 等待确认或失败，返回结果。
         */
        [[nodiscard]] static auto AcknowledgementOwned(std::shared_ptr<NativeStream> Owner,
            StreamAction::Operation Reservation)
            -> Net::awaitable<ShutdownResult>;
        /** @brief provider、状态、关闭回执与独立 executor/PMR 的析构顺序固定。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> Context_;
        /** @brief 指向原生连接的弱引用。 */
        std::weak_ptr<QuicSession> Owner_;
        /** @brief 共享持有的流状态。 */
        std::shared_ptr<StreamState> State_;
        /** @brief 跟踪流操作和终态的活动回执。 */
        std::shared_ptr<StreamAction> Activity_;
    };

    /** @brief 将 native QUIC 包状态暴露为包提供者。 */
    class NativeDatagram final : public DatagramProvider, public std::enable_shared_from_this<NativeDatagram>
    {
        friend struct DgSendAcc;

    public:
        /**
         * @brief 绑定 native 连接、包状态和协议执行器。
         * @param OwnerValue native 连接的弱引用。
         * @param StateValue 共享包状态。
         * @param ProtocolExecutor 驱动协议侧操作的执行器。
         */
        NativeDatagram(std::weak_ptr<QuicSession> OwnerValue, std::shared_ptr<DatagramState> StateValue,
            Net::any_io_executor ProtocolExecutor);

        /**
         * @brief 获取协议侧执行器。
         * @return 构造时提供的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return ProtocolExecutor_;
        }

        /**
         * @brief 接收一个包。
         * @param Buffer 输出缓冲，须保持有效至协程完成；容量不足时丢弃超出的字节。
         * @param[out] ErrorCode 接收错误，须保持有效至协程完成。
         * @return 等待接收结束后返回复制字节数；失败时通过 ErrorCode 报告。
         * @note 调用时清空 ErrorCode；状态缺失或缓冲为空时返回零，不取出包。
         */
        [[nodiscard]] auto Receive(std::span<std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t> override;

        /**
         * @brief 发送一个包。
         * @param Buffer 输入缓冲，须保持有效且不变至协程完成。
         * @param[out] ErrorCode 发送错误，须保持有效至协程完成。
         * @return 等待操作结束后返回受理字节数；失败时通过 ErrorCode 报告。
         */
        [[nodiscard]] auto Send(std::span<const std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t> override;

        /** @brief 在状态和连接可预约时请求关闭包提供者，否则直接返回。 */
        auto Close()
            -> void override;

        /** @brief 在状态和连接可预约时请求取消包操作，否则直接返回。 */
        auto Cancel()
            -> void override;

        /**
         * @brief 查询包状态是否关闭。
         * @return 状态缺失或已关闭时为 true，否则为 false。
         */
        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override
        {
            return !State_ || State_->Closed;
        }

    private:
        /**
         * @brief 在协议执行器上选择本地或跨执行器接收路径。
         * @param Provider 共享持有的包提供者。
         * @param Buffer 借用的输出缓冲，须保持有效至协程完成。
         * @param[out] ErrorCode 接收错误，须保持有效至协程完成。
         * @return 等待接收结束，返回复制字节数。
         */
        [[nodiscard]] static auto ReceiveOwned(std::shared_ptr<NativeDatagram> Provider,
            std::span<std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t>;
        /**
         * @brief 在跨执行器队列上等待包或终态。
         * @param Provider 共享持有的包提供者。
         * @param Buffer 借用的输出缓冲，须保持有效至协程完成。
         * @param[out] ErrorCode 接收错误，须保持有效至协程完成。
         * @return 等待接收结束，返回复制字节数。
         */
        [[nodiscard]] static auto ReceiveCrossOwned(std::shared_ptr<NativeDatagram> Provider,
            std::span<std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t>;
        /**
         * @brief 在本地队列上等待包或终态。
         * @param Provider 共享持有的包提供者。
         * @param Buffer 借用的输出缓冲，须保持有效至协程完成。
         * @param[out] ErrorCode 接收错误，须保持有效至协程完成。
         * @return 等待接收结束，返回复制字节数。
         */
        [[nodiscard]] static auto ReceiveLocalOwned(std::shared_ptr<NativeDatagram> Provider,
            std::span<std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t>;

        /**
         * @brief 保持提供者并提交包。
         * @param Provider 共享持有的包提供者。
         * @param Buffer 借用的数据，须保持有效且不变至协程完成。
         * @param[out] ErrorCode 发送错误，须保持有效至协程完成。
         * @return 等待提交结束，返回接纳字节数。
         */
        [[nodiscard]] static auto SendOwned(std::shared_ptr<NativeDatagram> Provider,
            std::span<const std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t>;

        /** @brief 外部包句柄先销毁 State/channel，再释放原独立 executor owner。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> Context_;
        /** @brief 指向原生连接的弱引用。 */
        std::weak_ptr<QuicSession> Owner_;
        /** @brief 共享持有的包状态。 */
        std::shared_ptr<DatagramState> State_;
        /** @brief 协议侧使用的执行器。 */
        Net::any_io_executor ProtocolExecutor_;
        /** @brief 协议侧执行器是否与包状态执行器不同。 */
        bool CrossExecutor_{false};
    };

} // namespace Prism::Quic::Detail
