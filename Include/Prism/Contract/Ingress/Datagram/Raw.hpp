/** @file Raw.hpp @brief 原始数据报所有权交接；不依赖 Boundary 分类。 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Generation/Lifetime.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Contract
{
    /** @brief 借用数据报载荷并记录来源和序号。 */
    struct DatagramView final
    {
        /** @brief 借用的数据报载荷。 */
        std::span<const std::byte> Payload;
        /** @brief 数据报来源。 */
        boost::asio::ip::udp::endpoint Peer;
        /** @brief 数据报序号。 */
        std::uint64_t Sequence{0};
    };

    /** @brief 拥有数据报载荷及其代次使用租约。 */
    struct DatagramPacket final
    {
        /** @brief 拥有的数据报载荷。 */
        std::vector<std::byte> Payload;
        /** @brief 数据报来源。 */
        boost::asio::ip::udp::endpoint Peer;
        /** @brief 数据报序号。 */
        std::uint64_t Sequence{0};
        /** @brief 数据报持有的代次使用租约。 */
        Prism::Foundation::GenerationUseLease GenerationUse;
    };

    /** @brief 协议持有 peer 和 egress 的原始数据报入站契约。 */
    class RawDatagramIngress
    {
    public:
        /** @brief 销毁数据报入站对象。 */
        virtual ~RawDatagramIngress() = default;

        /**
         * @brief 判断数据报是否匹配当前 binding。
         * @param Packet 借用至返回的数据报视图；本操作不取得代次租约。
         * @return 匹配时为 true，否则为 false。
         */
        [[nodiscard]] virtual auto Matches(DatagramView Packet) const
            -> bool = 0;

        /**
         * @brief 匹配本 binding 已有的 datagram association，不创建新 association。
         * @param Packet 借用至返回的数据报视图。
         * @return 存在匹配的 association 时为 true，否则为 false。
         */
        [[nodiscard]] virtual auto MatchesExistingAssociation(DatagramView Packet) const
            -> bool = 0;

        /**
         * @brief 查询已建立的 association 是否需要保留在后续代次的路由快照中。
         * @return 需要保留时为 true，否则为 false。
         */
        [[nodiscard]] virtual auto HasActiveAssociations() const noexcept
            -> bool = 0;

        /**
         * @brief 按序接管已拥有数据报的前缀。
         * @param Packets 按顺序排列的待交接数据报；未接管后缀仍归调用者，可重新分类。
         * @return 成功接管的前缀数据报数量。
         */
        [[nodiscard]] virtual auto Consume(std::span<DatagramPacket> Packets)
            -> std::size_t = 0;

        /**
         * @brief 封止入站并取消协议 I/O；可从任意线程发起。
         * @note 操作由 binding executor 驱动，公共入口 socket 由 Boundary 关闭；数据报无半关闭。
         */
        virtual auto Close() noexcept
            -> void = 0;

        /**
         * @brief 等待协议拥有的任务实际退栈。
         * @return 等待结束后，成功表示任务已退栈；失败保留首因与仍在途 owner。
         */
        [[nodiscard]] virtual auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> = 0;
    };

    /** @brief 保存当前代和需继续路由的旧代原始数据报绑定。 */
    class RawDatagramIngressSnapshot final
    {
    public:
        /** @brief 一个入站所有者及其所属代次的使用状态。 */
        struct Binding final
        {
            /** @brief 共享持有的数据报入站所有者。 */
            std::shared_ptr<RawDatagramIngress> Owner;
            /** @brief 与此绑定所属代次关联的使用状态。 */
            std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;

            /**
             * @brief 取得此绑定所属代次的使用预约。
             * @return 成功返回租约；使用状态为空或预约失败时返回错误。
             */
            [[nodiscard]] auto AcquireUse() const
                -> std::expected<Prism::Foundation::GenerationUseLease, Prism::Fault::Failure>;
        };

        /** @brief 构造快照所需的代次身份和绑定集合。 */
        struct Options final
        {
            /** @brief 当前代次标识。 */
            Prism::GenerationId Generation{};
            /** @brief 当前代次的使用状态。 */
            std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
            /** @brief 当前代次的数据报绑定。 */
            std::vector<Binding> Current;
            /** @brief 为继续处理已有流量而保留的旧代绑定。 */
            std::vector<Binding> Retired;
        };

        /**
         * @brief 接收代次身份、使用状态和绑定集合。
         * @param OptionsValue 按值移交的快照内容。
         */
        explicit RawDatagramIngressSnapshot(Options OptionsValue)
            : Generation_(OptionsValue.Generation), UseState_(std::move(OptionsValue.UseState)),
              Current_(std::move(OptionsValue.Current)), Retired_(std::move(OptionsValue.Retired))
        {
        }

        /**
         * @brief 读取当前代次标识。
         * @return 快照保存的代次标识。
         */
        [[nodiscard]] auto Generation() const noexcept
            -> Prism::GenerationId
        {
            return Generation_;
        }

        /**
         * @brief 借用当前代次的使用状态所有者，不取得使用预约。
         * @return 共享指针的只读引用，有效期不超过本快照；状态可为空。
         */
        [[nodiscard]] auto UseStateOwner() const noexcept
            -> const std::shared_ptr<Prism::Foundation::GenerationUseState>&
        {
            return UseState_;
        }

        /**
         * @brief 取得当前代次的使用预约。
         * @return 成功返回租约；使用状态为空或预约失败时返回错误。
         */
        [[nodiscard]] auto AcquireUse() const
            -> std::expected<Prism::Foundation::GenerationUseLease, Prism::Fault::Failure>;

        /**
         * @brief 借用当前代次的绑定集合。
         * @return 只读视图，有效期不超过本快照。
         */
        [[nodiscard]] auto Bindings() const noexcept
            -> std::span<const Binding>
        {
            return Current_;
        }

        /**
         * @brief 借用为继续处理已有流量而保留的旧代绑定集合。
         * @return 只读视图，有效期不超过本快照。
         */
        [[nodiscard]] auto RetiredBindings() const noexcept
            -> std::span<const Binding>
        {
            return Retired_;
        }

        /**
         * @brief 读取当前代次尚未归还的使用预约数量。
         * @return 当前预约数；使用状态为空时返回零。
         */
        [[nodiscard]] auto OutstandingUses() const noexcept
            -> std::uint64_t
        {
            if (!UseState_)
            {
                return 0U;
            }
            return UseState_->Outstanding();
        }

    private:
        /** @brief 当前代次标识。 */
        const Prism::GenerationId Generation_;
        /** @brief 当前代次的使用状态。 */
        const std::shared_ptr<Prism::Foundation::GenerationUseState> UseState_;
        /** @brief 当前代次的绑定。 */
        const std::vector<Binding> Current_;
        /** @brief 后续路由仍需保留的旧代绑定。 */
        const std::vector<Binding> Retired_;
    };
} // namespace Prism::Contract
