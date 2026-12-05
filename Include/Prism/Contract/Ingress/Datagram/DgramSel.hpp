/** @file DgramSel.hpp @brief 单包共享的同代 raw/QUIC ingress 选择。 */
#pragma once

#include <Prism/Contract/Ingress/QuicConn.hpp>
#include <Prism/Contract/Ingress/Datagram/Raw.hpp>

#include <memory>
#include <utility>

namespace Prism::Contract
{
    /**
     * @brief 将同代原生数据报和 QUIC 绑定固定为同一入站选择。
     * @details 返回的成员引用借用至本对象销毁。
     */
    class DgramSel final
    {
    public:
        /** @brief 入站选择所需的代次和快照。 */
        struct Options final
        {
            /** @brief 要固定的配置代次。 */
            Prism::Foundation::GenerationPin Generation;
            /** @brief 该代次的使用状态。 */
            std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
            /** @brief 原生数据报入站快照。 */
            std::shared_ptr<const RawDatagramIngressSnapshot> Raw;
            /** @brief QUIC 入站绑定快照。 */
            std::shared_ptr<const QuicIngressBindingSnapshot> Quic;
        };

        /**
         * @brief 按值接收并持有代次及入站快照。
         * @param Value 待保存的代次、使用状态和快照。
         */
        explicit DgramSel(Options Value)
            : Generation_(std::move(Value.Generation)), UseState_(std::move(Value.UseState)),
              Raw_(std::move(Value.Raw)), Quic_(std::move(Value.Quic))
        {
        }

        /**
         * @brief 检查快照与代次及使用状态是否一致。
         * @return 所需对象存在且代次、状态匹配时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsValid() const noexcept
            -> bool
        {
            return Generation_ && UseState_ && Raw_ && Quic_ && Raw_->Generation() == Generation_->Id() &&
                Raw_->UseStateOwner() == UseState_ && Quic_->IsValid() &&
                Quic_->GenerationOwner() == Generation_ && Quic_->UseState() == UseState_;
        }

        /**
         * @brief 检查当前有效选择是否属于指定代次与使用状态。
         * @param Generation 待比较的代次。
         * @param UseState 待比较的使用状态。
         * @return 当前选择有效且两个对象身份均匹配时返回 true，否则返回 false。
         */
        [[nodiscard]] auto
        Matches(const Prism::Foundation::GenerationPin& Generation,
                const std::shared_ptr<Prism::Foundation::GenerationUseState>& UseState) const noexcept
            -> bool
        {
            return IsValid() && Generation_ == Generation && UseState_ == UseState;
        }

        /**
         * @brief 借用所持有的配置代次。
         * @return 代次指针的常量引用；构造时未提供则为空。
         */
        [[nodiscard]] auto GenerationOwner() const noexcept
            -> const Prism::Foundation::GenerationPin&
        {
            return Generation_;
        }

        /**
         * @brief 借用所持有的代次使用状态。
         * @return 状态指针的常量引用；构造时未提供则为空。
         */
        [[nodiscard]] auto UseState() const noexcept
            -> const std::shared_ptr<Prism::Foundation::GenerationUseState>&
        {
            return UseState_;
        }

        /**
         * @brief 借用原生数据报入站快照。
         * @return 快照指针的常量引用；构造时未提供则为空。
         */
        [[nodiscard]] auto Raw() const noexcept
            -> const std::shared_ptr<const RawDatagramIngressSnapshot>&
        {
            return Raw_;
        }

        /**
         * @brief 借用 QUIC 入站绑定快照。
         * @return 快照指针的常量引用；构造时未提供则为空。
         */
        [[nodiscard]] auto Quic() const noexcept
            -> const std::shared_ptr<const QuicIngressBindingSnapshot>&
        {
            return Quic_;
        }

    private:
        /** @brief 持有的配置代次。 */
        const Prism::Foundation::GenerationPin Generation_;
        /** @brief 持有的代次使用状态。 */
        const std::shared_ptr<Prism::Foundation::GenerationUseState> UseState_;
        /** @brief 持有的原生数据报入站快照。 */
        const std::shared_ptr<const RawDatagramIngressSnapshot> Raw_;
        /** @brief 持有的 QUIC 入站绑定快照。 */
        const std::shared_ptr<const QuicIngressBindingSnapshot> Quic_;
    };
} // namespace Prism::Contract
