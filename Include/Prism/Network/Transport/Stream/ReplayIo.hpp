/** @file ReplayIo.hpp @brief 有界候选捕获和回放载体。 */
#pragma once

#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/Activity/Owner.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <atomic>
#include <cstddef>
#include <expected>
#include <memory>
#include <span>
#include <utility>

namespace Prism::Transport
{
    /** @brief 回放层对底层载体的关闭权限。 */
    enum class ReplayMode
    {
        /** @brief 提交前借用底层载体，常规关闭和取消不向下转发。 */
        Candidate,

        /** @brief 接管底层载体的关闭和取消。 */
        Owned
    };

    /**
     * @brief 回放层的捕获预算、关闭权限和字节池配置。
     * @details 捕获存储在首次需要时申请。
     */
    struct ReplayOptions final
    {
        /** @brief 捕获上限，单位为字节。 */
        std::size_t MaxBytes{64U * 1024U};
        /** @brief 初始关闭权限模式。 */
        ReplayMode Mode{ReplayMode::Candidate};
        /** @brief 为捕获内容提供存储的共享字节池；创建时不能为空。 */
        std::shared_ptr<Memory::BytePool> Bytes;
    };

    /**
     * @brief 在底层载体上捕获并回放有界前缀。
     * @details 状态修改须在底层执行器的串行域进行。
     * @note 候选模式提交前，常规关闭和取消不转发，写半关闭会被拒绝。
     */
    class ReplayIo final : public IoTransport
    {
    public:
        /**
         * @brief 创建回放层，捕获存储按需申请。
         * @param Inner 调用期间借用的底层载体句柄，不能为空；成功时回放层共享持有载体。
         * @param Options 按值接管的模式、非空字节池和非零捕获上限。
         * @return 成功返回回放层；空载体、空池或零上限返回 InvalidArgument，超出单块容量返回 OversizedMsg。
         * @note 构造和分配异常向调用方传播。
         */
        [[nodiscard]] static auto Create(const SharedIoTransport& Inner, ReplayOptions Options)
            -> std::expected<std::shared_ptr<ReplayIo>, Fault::Failure>;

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
         * @brief 查询下层载体是否仍打开。
         * @return 下层存在且打开时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_ && Inner_->IsOpen();
        }

        /**
         * @brief 在已提交且空闲时借出回放前缀和下层字节流。
         * @return 已提交、原执行域空闲且各层借出成功时返回字节流；条件不满足或分配失败时为空。
         * @details 借用期间本层拒绝常规读写。
         * @note 借用流不取得最终关闭权；调用方须在其操作退出后负责关闭并排空载体。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<ByteStream> override;

        /**
         * @brief 在提交回放后查询下层暴露的可靠载体。
         * @return 已提交且有下层时返回其结果；否则返回空指针。
         */
        [[nodiscard]] auto DataPlaneLeaf() noexcept
            -> std::shared_ptr<Reliable> override
        {
            if (Committed_)
            {
                if (Inner_)
                {
                    return Inner_->DataPlaneLeaf();
                }
            }
            return nullptr;
        }

        /**
         * @brief 将捕获内容的读取位置重置到开头。
         * @return 未提交且未向底层转发写入时成功；否则返回 InvalidArgument 且不改变偏移。
         */
        [[nodiscard]] auto Rewind() noexcept
            -> ControlResult;

        /**
         * @brief 查询能否重置回放位置。
         * @return 未提交且未向底层转发写入时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CanRewind() const noexcept
            -> bool
        {
            return !Committed_ && !Wrote_;
        }

        /**
         * @brief 提交候选并取得下层关闭权限。
         * @note 尚未消费的捕获尾部继续回放；已消费完时释放缓存。本操作不发起关闭。
         */
        auto Commit() noexcept
            -> void;

        /**
         * @brief 允许候选在提交前发起写入。
         * @note 实际向下层提交写入后不能再回绕，即使写入失败。
         */
        auto EnableWrites() noexcept
            -> void
        {
            WritesEnabled_ = true;
        }

        /**
         * @brief 在回放内容已消费且未借出时移出底层载体。
         * @return 已提交且满足释放条件时返回载体，否则返回空指针。
         * @note 此方法不检查在途 I/O，也不转移本层已保存的终态；调用前须确保操作退出。
         *       如需保留该终态，调用方须在移交前自行处理。
         */
        [[nodiscard]] auto Release()
            -> SharedIoTransport override;

        /**
         * @brief 接管并请求底层载体关闭。
         * @return 等待关闭派发结果；重叠调用返回 WouldBlock，其他失败返回关闭错误。
         * @details 子活动退出仍须通过 Activity 排空。
         * @note 关闭流程屏蔽取消；调用者须保持本对象存活至协程取得自身引用。
         */
        [[nodiscard]] auto CloseUnderlying()
            -> Net::awaitable<ControlResult>;

    protected:
        /**
         * @brief 查询是否持有下层关闭权限。
         * @return 已提交或模式为 Owned 时为 true，否则为 false。
         */
        [[nodiscard]] auto OwnsClose() const noexcept
            -> bool override;

        /**
         * @brief 回放缓存、交付已保存终态，或从下层捕获和读取数据。
         * @param[out] Buffer 借用的接收缓冲，须保持有效至完成处理返回。
         * @param Handler 接收字节数和失败值的完成处理器。
         * @note 捕获上限耗尽时报告 OversizedMsg；回放缓存后再交付已保存的终态。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 向下层提交一次部分写入。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至完成处理返回。
         * @param Handler 接收字节数和失败值的完成处理器。
         * @note 未提交且未启用写入时报告 InvalidArgument；借出冲突时报告 WouldBlock。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 在拥有关闭权时转发写半关闭。
         * @param Handler 接收关闭结果的完成处理器。
         * @note 无关闭权或下层时报告 InvalidArgument；借出冲突时报告 WouldBlock。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override;

        /**
         * @brief 撤销借出流，并在拥有关闭权时请求底层关闭。
         * @return 成功表示关闭请求已受理；底层拒绝时返回错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override;

        /**
         * @brief 在拥有关闭权时转发取消。
         * @return 未拥有关闭权或底层为空时成功，否则返回底层取消结果。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override;

    private:
        /**
         * @brief 接管已校验的回放配置和下层载体。
         * @param Inner 按值共享持有的非空下层载体。
         * @param Options 按值接收的模式、字节池和捕获上限。
         */
        ReplayIo(SharedIoTransport Inner, ReplayOptions Options);

        /** @brief 捕获下层读取结果并交付完成处理器。 */
        class CaptureCompletion;
        /** @brief 持有回放层和租约的独占转发字节流。 */
        class RelayByteStream;
        /** @brief 管理转发字节流预约和撤销的租约。 */
        class RelayLease;

        /** @brief 共享持有的下层载体，可由 Release 移出。 */
        SharedIoTransport Inner_;
        /** @brief 提供捕获存储的共享字节池。 */
        std::shared_ptr<Memory::BytePool> Bytes_;
        /** @brief 按需申请、用于捕获和回放的拥有缓冲。 */
        Memory::OwnedBytes Cache_;
        /** @brief 捕获上限，单位为字节。 */
        std::size_t MaxBytes_;
        /** @brief 已交付的捕获字节数。 */
        std::size_t Offset_{0};
        /** @brief 捕获读取保存的终态；缓存耗尽后持续交付。 */
        Fault::Failure StoredFailure_;
        /** @brief 当前下层关闭权限模式。 */
        ReplayMode Mode_;
        /** @brief 是否已提交候选。 */
        bool Committed_{false};
        /** @brief 提交前是否允许写入。 */
        bool WritesEnabled_{false};
        /** @brief 是否已经向下层提交写入请求，不取决于写入结果。 */
        bool Wrote_{false};
        /** @brief 是否已借出独占转发流。 */
        bool RelayBorrowed_{false};
        /** @brief 是否已借出仅写方向的直接预约。 */
        bool DirectWriteBorrowed_{false};
        /** @brief 用于关闭时撤销转发预约的弱引用。 */
        std::weak_ptr<RelayLease> RelayLease_;
        /** @brief 是否已成功转交下层关闭请求。 */
        bool UnderlyingCloseDelivered_{false};
        /** @brief 是否有 CloseUnderlying 操作在途。 */
        std::atomic_bool ClosingUnderlying_{false};
        /** @brief 本层活动和下层关闭转交后的组合排空状态。 */
        ActivityOwner Activity_;
    };
} // namespace Prism::Transport
