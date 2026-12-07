/** @file Registry.hpp @brief 内建项注册表及冻结入口。 */
#pragma once

#include <Prism/Application/Composition/Builtin/Snapshot.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace Prism::Composition::Builtin
{

    /** @brief 注册表构造时可提供的外部能力。 */
    struct RegistryOptions
    {
        /** @brief 注册前已经提供的能力。 */
        CapabilitySet InitialCapabilities{};
    };

    /** @brief 显式注册 builtin 并一次性冻结为不可变快照。 */
    class Registry final
    {
    public:
        /**
         * @brief 使用外部能力创建空注册表。
         * @param Options 初始能力配置。
         */
        explicit Registry(const RegistryOptions Options = {}) : Capabilities_(Options.InitialCapabilities)
        {
        }

        /**
         * @brief 注册一个内建项并合并其提供的能力。
         * @param Descriptor 按值接管的名称、能力和回调。
         * @return 成功返回分配的标识；已冻结、描述无效、重复或能力不足时返回错误。
         * @details 按当前注册顺序检查依赖能力。
         * @note 分配异常向外传播；键插入失败时可能已经追加注册项。
         */
        [[nodiscard]] auto Register(BuiltinDescriptor Descriptor)
            -> Prism::Foundation::Expected<Prism::BuiltinId>;

        /**
         * @brief 检查所需能力并冻结当前注册项。
         * @param Request 按值接收的必需能力、身份和代次。
         * @return 成功返回只读快照；已冻结或能力不足时返回错误。
         * @note 快照复制或构造异常向外传播，此时尚未标记冻结。
         */
        [[nodiscard]] auto Freeze(FreezeRequest Request)
            -> Prism::Foundation::Expected<std::shared_ptr<const BuiltSnap>>;

        /**
         * @brief 查询注册表是否已经冻结。
         * @return 已冻结返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsFrozen() const noexcept
            -> bool
        {
            return Frozen_;
        }

        /**
         * @brief 查询已注册项数量。
         * @return 当前注册项数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            return Entries_.size();
        }

        /**
         * @brief 获取当前可用能力。
         * @return 初始能力与已注册项提供能力的集合副本。
         */
        [[nodiscard]] auto Capabilities() const noexcept
            -> CapabilitySet
        {
            return Capabilities_;
        }

        /**
         * @brief 获取冻结结果。
         * @return 已冻结时返回快照共享指针，否则返回空指针。
         */
        [[nodiscard]] auto Snapshot() const noexcept
            -> std::shared_ptr<const BuiltSnap>
        {
            return Snapshot_;
        }

    private:
        /** @brief 由种类和名称组成的去重键。 */
        using Key = std::pair<std::string, std::string>;

        /** @brief 按注册顺序保存的内建项。 */
        std::vector<RegisteredBuiltin> Entries_;
        /** @brief 已登记的种类和名称组合。 */
        std::set<Key> Keys_;
        /** @brief 当前已具备的能力。 */
        CapabilitySet Capabilities_{};
        /** @brief 冻结后持有的只读快照。 */
        std::shared_ptr<const BuiltSnap> Snapshot_{};
        /** @brief 是否已经完成冻结。 */
        bool Frozen_{false};
    };

} // namespace Prism::Composition::Builtin
