/**
 * @file MuxRootReq.hpp
 * @brief 已认证 mux 根创建的唯一资源交接与失败保留请求。
 */
#pragma once

#include <Prism/Contract/Ingress/DataPlane.hpp>
#include <Prism/Foundation/Generation/Lifetime.hpp>

#include <expected>
#include <memory>

namespace Prism::Contract
{
    /**
     * @brief 握手前预预约的 mux 根失败退休 owner。
     * @details 由 C4 和 AnyTLS C3 票据实现。
     */
    class MuxRootCreateOwner
    {
    public:
        /** @brief 销毁根创建 owner。 */
        virtual ~MuxRootCreateOwner() = default;

        /**
         * @brief 尝试领取一次根创建权。
         * @return 成功领取时返回 true；不可领取或已被领取时返回 false。
         */
        [[nodiscard]] virtual auto ClaimMuxRootCreate() noexcept
            -> bool = 0;

        /**
         * @brief 将数据面移入预预约票据。
         * @param Plane 待转移的数据面；退休前由票据持有。
         */
        virtual auto AttachMuxRootPlane(ProtocolDataPlane&& Plane) noexcept
            -> void = 0;

        /**
         * @brief 将根代次租约移入同一票据。
         * @param Lease 待转移的代次租约；退休前由票据持有。
         */
        virtual auto AttachMuxRootGenerationLease(Prism::Foundation::GenerationUseLease&& Lease) noexcept
            -> void = 0;

        /**
         * @brief 查询是否允许接管祖先流配额。
         * @return 可以接管时返回 true，否则返回 false。
         */
        [[nodiscard]] virtual auto CanAttachMuxRootParentStreamLease() const noexcept
            -> bool = 0;

        /**
         * @brief 接管嵌套 mux 根的祖先流配额，每个创建 owner 只接管一次。
         * @param Lease 成功时移入的流租约；失败时不移交。
         * @return 成功接管时返回 true；已接管或当前不可接管时返回 false。
         */
        [[nodiscard]] auto AttachMuxRootParentStreamLease(Prism::Account::StreamLease&& Lease) noexcept
            -> bool;

        /**
         * @brief 读取根数据面的载体。
         * @return 共享持有的载体；无载体时为空。
         */
        [[nodiscard]] virtual auto MuxRootTransport() const noexcept
            -> Prism::SharedIoCarrier = 0;

        /**
         * @brief 将已构造的 mux 会话交给同一票据。
         * @param Session 待持有的会话 owner；退休前由票据保留。
         */
        virtual auto AttachMuxRootSession(std::shared_ptr<MuxSession> Session) noexcept
            -> void = 0;

        /**
         * @brief 移出已接管的根数据面。
         * @return 被移交的数据面；没有数据面时返回空数据面。
         */
        [[nodiscard]] virtual auto TakeMuxRootPlane() noexcept
            -> ProtocolDataPlane = 0;

        /**
         * @brief 移出已接管的根代次租约。
         * @return 被移交的租约；没有租约时返回空租约。
         */
        [[nodiscard]] virtual auto TakeMuxRootGenerationLease() noexcept
            -> Prism::Foundation::GenerationUseLease = 0;

        /**
         * @brief 移出已接管的祖先流租约。
         * @return 被移交的租约；没有租约时返回空租约。
         */
        [[nodiscard]] auto TakeMuxRootParentStreamLease() noexcept
            -> Prism::Account::StreamLease;

        /** @brief 根资源已移交时结束本票据的独立退休责任。 */
        virtual auto TransferMuxRoot() noexcept
            -> void = 0;

        /** @brief 根创建失败时保留票据并请求退休。 */
        virtual auto RetainMuxRoot() noexcept
            -> void = 0;

        /** @brief root 已完成物理退休；同票据归还仅供根生命周期的活动预约。 */
        virtual auto OnMuxRootRetired() noexcept
            -> void = 0;

    protected:
        /** @brief 归还仍由本票据持有的祖先流租约。 */
        auto ReleaseMuxRootParentStreamLease() noexcept
            -> void;

    private:
        /** @brief 等待移交或归还的祖先流租约。 */
        Prism::Account::StreamLease ParentStreamLease_;
        /** @brief 是否曾经接管祖先流租约。 */
        bool ParentStreamLeaseClaimed_{false};
    };

    /** @brief 唯一的 mux 根创建请求；析构时未完成转移就保留其预预约 owner。 */
    class MuxRootReq final
    {
    public:
        /** @brief 禁止创建没有预预约 owner 的请求。 */
        MuxRootReq() = delete;

        /**
         * @brief 禁止复制请求。
         * @param 1 被禁止复制的请求。
         */
        MuxRootReq(const MuxRootReq&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的请求。
         * @return 此操作已禁用。
         */
        auto operator=(const MuxRootReq&)
            -> MuxRootReq& = delete;

        /**
         * @brief 移交请求及其退休责任。
         * @param Other 被移交的请求。
         */
        MuxRootReq(MuxRootReq&& Other) noexcept;

        /**
         * @brief 保留当前未移交资源，并接收另一个请求。
         * @param Other 被移交的请求。
         * @return 当前请求的引用。
         */
        auto operator=(MuxRootReq&& Other) noexcept
            -> MuxRootReq&;

        /** @brief 未完成移交时保留创建票据并请求退休。 */
        ~MuxRootReq() noexcept;

        /**
         * @brief 一次性接管数据面，并预留同代使用租约。
         * @param Owner 预预约的失败退休 owner。
         * @param GenerationUseState 用于取得同代租约的状态。
         * @param Plane 待交接的 mux 数据面。
         * @return 成功返回创建请求；参数无效、票据已被占用或租约获取失败时返回对应错误。
         * @note 先将数据面交给票据，再取得租约；后续会话或注册表分配失败时票据仍保有资源。
         */
        [[nodiscard]] static auto
        Prepare(std::shared_ptr<MuxRootCreateOwner> Owner,
                std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState,
                ProtocolDataPlane&& Plane)
            -> std::expected<MuxRootReq, Prism::Fault::Failure>;

        /**
         * @brief 借用创建请求持有的代次使用状态。
         * @return 共享指针的只读引用，有效期不超过本请求；请求移交后为空。
         */
        [[nodiscard]] auto GenerationUseState() const noexcept
            -> const std::shared_ptr<Prism::Foundation::GenerationUseState>&
        {
            return GenerationUseState_;
        }

        /**
         * @brief 读取创建票据持有的入站载体。
         * @return 共享持有的载体；请求无 owner 或票据无载体时为空。
         */
        [[nodiscard]] auto Inbound() const noexcept
            -> Prism::SharedIoCarrier
        {
            if (!Owner_)
            {
                return {};
            }
            return Owner_->MuxRootTransport();
        }

        /**
         * @brief 取得创建票据，以便通知根物理退休；不转移其资源。
         * @return 票据的共享指针；请求无 owner 时为空。
         */
        [[nodiscard]] auto CreateOwner() const noexcept
            -> std::shared_ptr<MuxRootCreateOwner>
        {
            return Owner_;
        }

        /**
         * @brief 尝试领取此请求唯一一次的会话创建权。
         * @return 成功领取时返回 true；请求不可用或已领取时返回 false。
         */
        [[nodiscard]] auto BeginSessionCreation() noexcept
            -> bool;

        /**
         * @brief 将已创建的会话交给票据；须在有效请求上调用。
         * @param Session 非空会话；尚未领取创建权或已有会话时不接管。
         */
        auto AttachSession(std::shared_ptr<MuxSession> Session) noexcept
            -> void;

        /**
         * @brief 从票据移出根数据面；须在有效请求上调用。
         * @return 已接入会话时返回票据持有的数据面，否则返回空数据面。
         */
        [[nodiscard]] auto TakePlane() noexcept
            -> ProtocolDataPlane;

        /**
         * @brief 从票据移出根代次租约；须在有效请求上调用。
         * @return 已接入会话时返回票据持有的租约，否则返回空租约。
         */
        [[nodiscard]] auto TakeGenerationUseLease() noexcept
            -> Prism::Foundation::GenerationUseLease;

        /**
         * @brief 从票据移出祖先流租约；须在有效请求上调用。
         * @return 已接入会话且首次提取时返回票据持有的租约，否则返回空租约。
         */
        [[nodiscard]] auto TakeParentStreamLease() noexcept
            -> Prism::Account::StreamLease;

        /** @brief 会话已接入且已提取祖先流租约时，通知票据移交并释放请求持有的引用。 */
        auto Transfer() noexcept
            -> void;

        /**
         * @brief 已创建的根会话接管退休责任时，解除本请求的独立失败退休。
         * @return 请求有效、会话已接入且已提取祖先流租约时返回 true，否则返回 false。
         */
        [[nodiscard]] auto AdoptByRootRetirement() noexcept
            -> bool;

    private:
        /**
         * @brief 创建已领取票据的请求。
         * @param Owner 共享持有的创建票据。
         * @param GenerationUseState 共享持有的代次使用状态。
         */
        MuxRootReq(
            std::shared_ptr<MuxRootCreateOwner> Owner,
            std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState) noexcept;

        /** @brief 尚未移交时让票据保留资源并请求退休。 */
        auto Retain() noexcept
            -> void;

        /** @brief 未完成移交时持有的创建票据。 */
        std::shared_ptr<MuxRootCreateOwner> Owner_;
        /** @brief 用于取得根代次租约的使用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState_;
        /** @brief 请求是否已移交或交由票据保留。 */
        bool Transferred_{false};
        /** @brief 是否已领取会话创建权。 */
        bool SessionCreationClaimed_{false};
        /** @brief 是否已将会话接入票据。 */
        bool SessionAttached_{false};
        /** @brief 是否已尝试从票据提取祖先流租约。 */
        bool ParentStreamLeaseTaken_{false};
    };
} // namespace Prism::Contract
