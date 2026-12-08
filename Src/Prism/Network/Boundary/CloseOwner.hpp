/**
 * @file CloseOwner.hpp
 * @brief QUIC Registry 唯一协议 owner、reservation 与 close receipt 私有存储。
 */
#pragma once

#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Boundary/QuicBudget.hpp>
#include <Prism/Network/Boundary/QuicTypes.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

namespace Prism::Boundary
{
    /** @brief 只按唯一协议 owner 身份计数和重试 QUIC close。 */
    class QuicConnectionRegistryCloseOwner final
    {
    public:
        /** @brief 注册表保留的 QUIC 连接租约类型。 */
        using Lease = Prism::Contract::QuicConnectionLease;
        /** @brief 连接 owner 的稳定身份指针。 */
        using OwnerIdentity = const Prism::Contract::QuicConnectionOwner*;
        /** @brief 全局 QUIC 连接容量预约类型。 */
        using Reservation = QuicBudget::Reservation;

        /** @brief 一条 QUIC lease 的 owner 级资源和关闭回执。 */
        struct Owner final
        {
            /** @brief 共享持有的连接租约。 */
            std::shared_ptr<Lease> LeaseValue;
            /** @brief 连接占用的全局容量预约。 */
            std::shared_ptr<Reservation> Admission;
            /** @brief 关联同一连接的 CID 集合。 */
            std::vector<QuicCid> ConnectionIds;
            /** @brief 尚未受理的关闭请求保留的首个失败。 */
            std::optional<Prism::Fault::Failure> CloseFailure;
            /** @brief 最近一次关闭请求是否已受理。 */
            bool CloseAccepted{false};
            /** @brief 是否已安装对端地址迁移回调。 */
            bool PeerMigrationInstalled{false};
            /** @brief 对端地址迁移记录的失败。 */
            std::optional<Prism::Fault::Failure> PeerMigrationFailure;
            /** @brief 关闭重试链中的下一个 owner。 */
            std::shared_ptr<Owner> NextCloseRetry;
            /** @brief 是否已经加入关闭重试链。 */
            bool CloseRetryQueued{false};
            /** @brief 已经发起的自动关闭重试次数。 */
            std::size_t AutomaticCloseRetries{0};
        };

        /** @brief 接管新 unique owner 与它的首个 CID。 */
        struct Admission final
        {
            /** @brief 待保留的连接租约。 */
            std::shared_ptr<Lease> LeaseValue;
            /** @brief 待移交的全局容量预约。 */
            std::shared_ptr<Reservation> ReservationValue;
            /** @brief 连接的首个 CID。 */
            QuicCid ConnectionId;
        };

        /**
         * @brief 绑定全局连接容量预算。
         * @param Budget 后续预约使用的共享预算，须非空。
         */
        explicit QuicConnectionRegistryCloseOwner(std::shared_ptr<QuicBudget> Budget);

        /**
         * @brief 为新连接预留全局容量；超限时不创建 owner。
         * @return 成功返回预约；达到连接上限时返回空指针。
         */
        [[nodiscard]] auto TryReserve()
            -> std::shared_ptr<Reservation>;

        /**
         * @brief 按稳定身份查找已保留 owner。
         * @param Identity 待查找的 owner 身份。
         * @return 找到时返回共享 owner，否则返回空指针。
         */
        [[nodiscard]] auto Find(const OwnerIdentity Identity) const noexcept
            -> std::shared_ptr<Owner>;

        /**
         * @brief 按 completion reservation 查找 owner。
         * @param Value 待匹配的预约指针。
         * @return 找到时返回共享 owner，否则返回空指针。
         */
        [[nodiscard]] auto Find(const Reservation* Value) const noexcept
            -> std::shared_ptr<Owner>;

        /**
         * @brief 为新 owner 建立唯一 slot。
         * @param Input 按值接收的连接租约、预约与首个 CID。
         * @return 返回新建或已有 owner；输入无效或 CID 冲突时返回空指针。
         */
        [[nodiscard]] auto Retain(Admission Input)
            -> std::shared_ptr<Owner>;

        /**
         * @brief 将另一个 CID alias 计入同一 unique owner。
         * @param[in,out] Value 要更新的 owner。
         * @param ConnectionId 要添加的 CID；已存在时不重复添加。
         */
        auto AddConnectionId(Owner& Value, QuicCid ConnectionId)
            -> void;

        /**
         * @brief 查找外部注册 lease 所保留的 CID owner。
         * @param ConnectionId 待匹配的 CID 字节。
         * @return 仅有一个匹配时返回共享 owner；无匹配或多重匹配时返回空指针。
         */
        [[nodiscard]] auto FindByConnectionId(std::span<const std::byte> ConnectionId) const
            -> std::shared_ptr<Owner>;

        /**
         * @brief 只在真实 completion observer 或外部退休确认后释放 owner 槽。
         * @param Identity 已确认退休的 owner 身份。
         */
        auto Retire(OwnerIdentity Identity)
            -> void;

        /**
         * @brief 请求一次关闭并保留首次未接受原因。
         * @param[in,out] Value 接收关闭结果的 owner。
         * @return 成功表示关闭请求已受理；失败时返回保留的首个失败。
         */
        [[nodiscard]] auto RequestClose(Owner& Value)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 继续请求所有唯一 owner，保留各自失败与 reservation。
         * @return 全部请求受理时成功；否则返回遍历中首个失败。
         */
        [[nodiscard]] auto RequestCloseAll()
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 返回仍保留容量的 unique owner 数。
         * @return 当前保留的 owner 数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t;

    private:
        /** @brief 共享的全局连接容量预算。 */
        std::shared_ptr<QuicBudget> Budget_;
        /** @brief 按稳定身份保留的唯一连接 owner。 */
        std::unordered_map<OwnerIdentity, std::shared_ptr<Owner>> Owners_;
    };
} // namespace Prism::Boundary
