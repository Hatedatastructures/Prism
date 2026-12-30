/**
 * @file Snapshot.hpp
 * @brief 不可变内建项快照及调用入口。
 */
#pragma once

#include <Prism/Application/Composition/Builtin/Descriptor.hpp>
#include <Prism/Infra/Support/EntityId.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace Prism::Composition::Builtin
{

    /** @brief 将注册表冻结为不可变快照时使用的值请求。 */
    struct FreezeRequest
    {
        /** @brief 冻结时必须具备的能力。 */
        CapabilitySet RequiredCapabilities{};
        /** @brief 参与快照标识计算的身份文本。 */
        std::string Identity{};
        /** @brief 写入回调请求并参与快照标识计算的配置代次。 */
        Prism::GenerationId Generation{};
    };

    class Registry;

    /** @brief 注册完成后只读的 builtin 快照。 */
    class BuiltSnap final
    {
    public:
        /** @brief 快照中保存的内建项。 */
        using Entry = RegisteredBuiltin;

        /**
         * @brief 获取由冻结内容计算的标识。
         * @return 根据身份、代次、能力和注册项元数据计算的标识；计算不包含回调。
         */
        [[nodiscard]] auto Identity() const noexcept
            -> Prism::BuiltinSnapshotId
        {
            return Identity_;
        }

        /**
         * @brief 获取快照标识。
         * @return 与 Identity 相同的标识。
         */
        [[nodiscard]] auto Id() const noexcept
            -> Prism::BuiltinSnapshotId
        {
            return Identity();
        }

        /**
         * @brief 借用按注册顺序保存的内建项。
         * @return 指向内部条目的只读视图，有效期不超过本快照。
         */
        [[nodiscard]] auto Entries() const noexcept
            -> std::span<const Entry>
        {
            return Entries_;
        }

        /**
         * @brief 查询快照内的注册项数量。
         * @return 注册项数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            return Entries_.size();
        }

        /**
         * @brief 获取冻结时具备的能力。
         * @return 能力集合副本。
         */
        [[nodiscard]] auto Capabilities() const noexcept
            -> CapabilitySet
        {
            return Capabilities_;
        }

        /**
         * @brief 按标识查找内建项。
         * @param Id 要查询的标识。
         * @return 找到时返回内部条目的借用指针，否则返回空指针；指针有效期不超过本快照。
         */
        [[nodiscard]] auto Find(const Prism::BuiltinId Id) const noexcept
            -> const Entry*;

        /**
         * @brief 同步调用指定内建项的回调。
         * @param Request 指定要调用的内建项标识。
         * @return 回调的结果；标识不存在、回调无效或抛出异常时返回对应错误。
         */
        [[nodiscard]] auto Invoke(const InvocationRequest& Request) const
            -> Prism::Foundation::Expected<void>;

    private:
        friend class Registry;

        /**
         * @brief 创建内建项快照。
         * @param Entries 按值接管的注册项。
         * @param Capabilities 冻结时的能力。
         * @param Request 快照身份及代次。
         * @return 新建快照的只读共享指针。
         */
        [[nodiscard]] static auto Make(std::vector<Entry> Entries, CapabilitySet Capabilities,
            FreezeRequest Request)
            -> std::shared_ptr<const BuiltSnap>;

        /**
         * @brief 接管冻结内容并计算快照标识。
         * @param Entries 注册项。
         * @param Capabilities 冻结时的能力。
         * @param Request 身份文本、所需能力和代次。
         */
        BuiltSnap(std::vector<Entry> Entries, CapabilitySet Capabilities, FreezeRequest Request);

        /** @brief 快照拥有的注册项。 */
        std::vector<Entry> Entries_;
        /** @brief 冻结时具备的能力。 */
        CapabilitySet Capabilities_{};
        /** @brief 调用回调时使用的代次。 */
        Prism::GenerationId Generation_{};
        /** @brief 根据冻结内容计算的快照标识。 */
        Prism::BuiltinSnapshotId Identity_{};
    };

} // namespace Prism::Composition::Builtin
