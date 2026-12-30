/**
 * @file PreviewIo.hpp
 * @brief 持有预读前缀，并通过正式入口转发部分 I/O。
 */
#pragma once
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/Activity/Owner.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <span>
#include <utility>

namespace Prism::Transport
{
    /**
     * @brief 创建预读层所需的前缀、字节池和读取终态。
     * @details 前缀只借用至 Create 返回。
     */
    struct PrefixInput final
    {
        /** @brief 同步创建期间借用的预读字节。 */
        std::span<const std::byte> Data;
        /** @brief 为非空前缀提供存储的共享字节池。 */
        std::shared_ptr<Memory::BytePool> Bytes;
        /** @brief 随前缀末段或后续非空读取交付并保持粘滞的终态。 */
        Fault::Failure Terminal;
    };

    /**
     * @brief 持有预读前缀，消费后将 I/O 转交底层载体。
     * @details 终态随前缀末段交付并保持粘滞。
     * @note 状态须在底层执行器的串行域修改；关闭后仍须等待活动排空。
     */
    class PreviewIo final : public IoTransport
    {
    public:
        /**
         * @brief 创建预读层并复制非空前缀。
         * @param Inner 共享持有的底层载体，不能为空。
         * @param Input 前缀、字节池及终态；字节池不能为空。
         * @return 无前缀且无终态时返回原载体；否则返回预读层，输入或池失败时返回错误。
         */
        [[nodiscard]] static auto Create(const SharedIoTransport& Inner, PrefixInput Input)
            -> std::expected<SharedIoTransport, Fault::Failure>;

        /**
         * @brief 借用下层载体。
         * @return 下层载体指针；已移出时为空，调用方须保证载体在使用期间存活。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> IoTransport* override
        {
            return Inner_.get();
        }

        /**
         * @brief 获取本层和下层的组合活动。
         * @return 共享活动句柄；关闭转交后排空会等待下层。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Contract::TransportAction> override
        {
            return Activity_.Activity();
        }

        /**
         * @brief 借用只读下层载体。
         * @return 下层载体指针；已移出时为空，调用方须保证载体在使用期间存活。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const IoTransport* override
        {
            return Inner_.get();
        }

        /**
         * @brief 共享持有下层载体。
         * @return 下层载体的共享指针；已移出时为空。
         */
        [[nodiscard]] auto Inner() const noexcept
            -> SharedIoTransport
        {
            return Inner_;
        }

        /**
         * @brief 在空闲、前缀已消费且没有粘滞终态时移出底层载体。
         * @return 没有借用流、没有在途 I/O 且满足前缀条件时返回载体，否则返回空指针。
         */
        [[nodiscard]] auto Release()
            -> SharedIoTransport override;

        /**
         * @brief 借出可撤销的预读前缀、终态和下层字节流。
         * @return 原执行域空闲且各层借出成功时返回字节流，否则返回空指针。
         * @note 借用流不取得最终关闭权；调用方须在其操作退出后负责关闭并排空载体。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<ByteStream> override;

        /**
         * @brief 查询下层暴露的可靠载体。
         * @return 下层提供的共享载体；没有下层时返回空指针。
         */
        [[nodiscard]] auto DataPlaneLeaf() noexcept
            -> std::shared_ptr<Reliable> override
        {
            if (Inner_)
            {
                return Inner_->DataPlaneLeaf();
            }
            return nullptr;
        }

    protected:
        /**
         * @brief 从预读前缀复制字节并推进读取位置。
         * @param Buffer 同步借用的可写缓冲。
         * @return 实际复制的字节数；没有可复制字节时为零。
         */
        [[nodiscard]] auto ReadForwardingPrefix(std::span<std::byte> Buffer) noexcept
            -> std::size_t override;

        /**
         * @brief 取得可用于流移交的下层载体。
         * @return 已借出双向中继流或没有下层时为空，否则共享持有下层。
         */
        [[nodiscard]] auto AcquireTransferNext() noexcept
            -> SharedIoTransport override;

        /**
         * @brief 获取未消费前缀及粘滞终态的快照。
         * @return 已借出双向中继流时为空；否则返回含借用前缀视图和终态的快照。
         * @note 前缀视图仅在本层存活且前缀未被修改时有效。
         */
        [[nodiscard]] auto SnapshotTransferRead() const noexcept
            -> std::optional<TransferReadState> override;

        /** @brief 消费移交时已复制的前缀和终态。 */
        auto CommitTransferRead() noexcept
            -> void override;

        /**
         * @brief 优先读取预读前缀和终态，否则转发给下层。
         * @param Buffer 借用的可写缓冲，须保持有效至完成处理器调用。
         * @param Handler 接收读取字节数及失败的完成处理器。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 将写入转发给下层。
         * @param Buffer 借用的只读缓冲，须保持有效且不变至完成处理器调用。
         * @param Handler 接收写入字节数及失败的完成处理器。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 将写半关闭转交底层，保留读取方向。
         * @param Handler 接收结果的完成处理器。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override;

        /**
         * @brief 向底层请求关闭；存在底层且受理后登记后续排空。
         * @return 下层为空或关闭请求已受理时成功；底层拒绝时返回错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override;

        /**
         * @brief 向底层载体转发取消。
         * @return 返回底层取消结果；底层为空时成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override;

    private:
        /** @brief 按值持有预读前缀及其终态。 */
        struct OwnedPrefix final
        {
            /** @brief 从字节池取得的前缀存储。 */
            Memory::OwnedBytes Bytes;
            /** @brief 前缀之后保持的读取终态。 */
            Fault::Failure Terminal;
        };

        /** @brief 借用本层与下层的中继字节流。 */
        class RelayByteStream;
        /** @brief 管理中继流的 I/O 预约和撤销。 */
        class RelayLease;

        /**
         * @brief 接管下层及已复制的前缀。
         * @param Inner 按值持有的下层载体。
         * @param Input 按值持有的前缀存储和终态。
         */
        PreviewIo(SharedIoTransport Inner, OwnedPrefix Input);

        /** @brief 共享持有的下层载体。 */
        SharedIoTransport Inner_;
        /** @brief 尚待消费的预读存储。 */
        Memory::OwnedBytes Preread_;
        /** @brief 当前预读存储中下一个字节的偏移。 */
        std::size_t Offset_{0};
        /** @brief 前缀末段及其后读取交付的粘滞终态。 */
        Fault::Failure Terminal_;
        /** @brief 组合本层与下层的活动排空入口。 */
        ActivityOwner Activity_;
        /** @brief 是否已借出双向中继流。 */
        bool RelayBorrowed_{false};
        /** @brief 是否已借出仅写入的中继流。 */
        bool DirectWriteBorrowed_{false};
        /** @brief 可在关闭时撤销的中继流预约。 */
        std::weak_ptr<RelayLease> RelayLease_;
    };
} // namespace Prism::Transport
