/**
 * @file Root.hpp
 * @brief provider 接入票据内的 mux root 创建资源槽。
 */
#pragma once

#include <Prism/Contracts/Transport/MuxRootTicket.hpp>

#include <atomic>
#include <memory>
#include <optional>

namespace Prism::Protocols
{
    /**
     * @brief MuxRootCreateOwner 的同票据状态基类，不拥有独立关闭或重试生命周期。
     * @details 保存根数据面、会话和租约槽位。
     * @note 派生票据负责接入资源和最终退休。
     */
    class ProviderRoot : public Prism::Contract::MuxRootCreateOwner
    {
        friend class SessionResult;

    protected:
        /** @brief 保存根数据面的传输、会话与待移交数据面。 */
        struct RootOwner final
        {
            /** @brief 根数据面的共享传输句柄。 */
            Prism::SharedIoTransport Transport;
            /** @brief 根包会话的共享句柄。 */
            std::shared_ptr<Prism::Contract::DatagramSession> Datagram;
            /** @brief 多路复用根会话的共享句柄。 */
            std::shared_ptr<Prism::Contract::MuxSession> Mux;
            /** @brief 尚未移交的根数据面。 */
            std::optional<Prism::Contract::ProtocolDataPlane> PendingPlane;
        };

        /** @brief 创建根资源槽。 */
        ProviderRoot();

        /** @brief 根会话登记后通知派生票据。 */
        virtual auto OnMuxRootSessionAttached() noexcept
            -> void = 0;

        /** @brief 请求派生票据处理根资源保留。 */
        virtual auto RetainMuxRootTicket() noexcept
            -> void = 0;

    public:
        /**
         * @brief 认领一次 mux root 创建机会。
         * @return 首次认领成功时为 true，此后为 false。
         */
        [[nodiscard]] auto ClaimMuxRootCreate() noexcept
            -> bool override;

        /**
         * @brief 保存待移交的数据面和传输观察句柄。
         * @param Plane 移交的数据面。
         * @note 须在票据释放根资源槽前调用。
         */
        auto AttachMuxRootPlane(Prism::Contract::ProtocolDataPlane&& Plane) noexcept
            -> void override;

        /**
         * @brief 保存根数据面使用的代次租约。
         * @param Lease 移交的代次租约。
         */
        auto AttachMuxRootGenerationLease(Prism::Foundation::GenerationUseLease&& Lease) noexcept
            -> void override;

        /**
         * @brief 查询是否可附加父流租约。
         * @return 本票据始终返回 false。
         */
        [[nodiscard]] auto CanAttachMuxRootParentStreamLease() const noexcept
            -> bool override
        {
            return false;
        }

        /**
         * @brief 获取已保存的根传输句柄。
         * @return 根传输的共享句柄；槽位为空时返回空句柄。
         */
        [[nodiscard]] auto MuxRootTransport() const noexcept
            -> Prism::SharedIoTransport override
        {
            if (RootSlot_)
            {
                return RootSlot_->Transport;
            }
            return Prism::SharedIoTransport{};
        }

        /**
         * @brief 登记根会话并发布其资源槽。
         * @param Session 根会话共享句柄；为空时不操作。
         * @note 非空会话须在票据释放根资源槽前登记。
         */
        auto AttachMuxRootSession(std::shared_ptr<Prism::Contract::MuxSession> Session) noexcept
            -> void override;

        /**
         * @brief 取走待移交的根数据面。
         * @return 保存的数据面；没有数据面时返回默认值。
         */
        [[nodiscard]] auto TakeMuxRootPlane() noexcept
            -> Prism::Contract::ProtocolDataPlane override;

        /**
         * @brief 取走已保存的代次租约。
         * @return 移交的租约；未保存时为空。
         */
        [[nodiscard]] auto TakeMuxRootGenerationLease() noexcept
            -> Prism::Foundation::GenerationUseLease override;

        /** @brief 根数据面移交时，本基类无需额外操作。 */
        auto TransferMuxRoot() noexcept
            -> void override
        {
        }

        /** @brief 委托派生票据处理根资源保留。 */
        auto RetainMuxRoot() noexcept
            -> void override
        {
            RetainMuxRootTicket();
        }

        /** @brief 清除已发布的根槽及槽中保存的 mux 会话。 */
        auto OnMuxRootRetired() noexcept
            -> void override;

    protected:
        /** @brief 构造时创建、资源释放时清除的根槽。 */
        std::shared_ptr<RootOwner> RootSlot_;
        /** @brief 原子发布给关闭与退休路径的根槽。 */
        std::atomic<std::shared_ptr<RootOwner>> Root_;
        /** @brief 根数据面的代次使用租约。 */
        Prism::Foundation::GenerationUseLease RootGenerationUseLease_;
        /** @brief 根会话创建机会是否已认领。 */
        std::atomic<bool> MuxRootCreateClaimed_{false};
    };
} // namespace Prism::Protocols
