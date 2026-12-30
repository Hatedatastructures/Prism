/**
 * @file FileTransaction.hpp
 * @brief Reload 配置文件事务的 Src 私有契约。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Application::OperationsConfigurationPersistence
{
    /** @brief 文件事务使用的领域失败值。 */
    using Failure = Prism::Fault::Failure;

    /** @brief Reload 应用前替换配置；发布失败时用内存副本回滚原文件。 */
    class FileTxn final
    {
    public:
        /** @brief 创建未激活的文件事务。 */
        FileTxn() = default;

        /**
         * @brief 禁止复制文件事务。
         * @param 1 被禁止复制的事务。
         */
        FileTxn(const FileTxn&) = delete;

        /**
         * @brief 禁止复制赋值文件事务。
         * @param 1 被禁止复制的事务。
         * @return 此操作已禁用。
         */
        auto operator=(const FileTxn&) -> FileTxn& = delete;

        /**
         * @brief 移交文件路径、副本和回滚责任。
         * @param Other 移交后不再激活的事务。
         */
        FileTxn(FileTxn&& Other) noexcept;

        /**
         * @brief 尝试回滚当前事务并接管另一事务。
         * @param Other 被移交的事务；自赋值时保持不变。
         * @return 当前事务引用。
         * @note 当前事务回滚失败不会由此操作返回。
         */
        auto operator=(FileTxn&& Other) noexcept -> FileTxn&;

        /** @brief 尝试回滚活动事务并擦除内存副本；回滚失败不向外报告。 */
        ~FileTxn() noexcept;

        /**
         * @brief 备份原文件并用临时文件替换配置。
         * @param Path 同步借用的非空目标路径。
         * @param Json 同步借用的非空配置文本。
         * @param Operation 非零操作标识，用于构造临时文件名。
         * @return 成功返回持有回滚责任的事务；输入、临时文件冲突或 I/O 失败返回错误。
         * @note 内存分配等异常可能向外传播。
         */
        [[nodiscard]] static auto Replace(const std::filesystem::path& Path, const std::string_view Json,
            const std::uint64_t Operation)
            -> std::expected<FileTxn, Failure>;

        /** @brief Reload 发布成功后放弃内存副本；临时文件已随原子替换消失。 */
        auto Commit() noexcept
            -> void;

        /**
         * @brief 恢复替换前的文件状态。
         * @return 未激活或恢复成功时无值；I/O 失败时返回错误并保留活动状态和副本。
         * @note 原文件存在时用临时文件原子替换；否则删除新文件。
         */
        [[nodiscard]] auto Rollback() noexcept
            -> std::expected<void, Failure>;

    private:
        /**
         * @brief 以受限权限独占创建并写入临时文件，完成后持久化刷盘。
         * @param Path 同步借用的目标路径。
         * @param Text 同步借用的待写文本。
         * @param Permissions 可选的目标文件权限；设置时在替换前应用。
         * @return 写入、刷盘并设置权限成功时为 true，否则为 false。
         */
        [[nodiscard]] static auto WriteExclusive(const std::filesystem::path& Path,
            const std::string_view Text,
            const std::optional<std::filesystem::perms> Permissions) noexcept
            -> bool;

        /**
         * @brief 删除文件并检查其不再存在。
         * @param Path 同步借用的文件路径。
         * @return 文件不存在且检查无错误时为 true，否则为 false。
         */
        [[nodiscard]] static auto Remove(const std::filesystem::path& Path) noexcept
            -> bool;

        /**
         * @brief 将源文件替换到目标路径。
         * @param Source 同步借用的源路径。
         * @param Destination 同步借用的目标路径。
         * @return 系统替换成功时为 true，否则为 false。
         */
        [[nodiscard]] static auto ReplacePath(const std::filesystem::path& Source,
            const std::filesystem::path& Destination) noexcept
            -> bool;

        /**
         * @brief 覆写当前字符串内容并清空长度。
         * @param[in,out] Value 要擦除的内存文本。
         */
        static auto Wipe(std::string& Value) noexcept
            -> void;

        /** @brief 待替换和恢复的目标路径。 */
        std::filesystem::path Path_;
        /** @brief 用于替换与恢复的临时文件路径。 */
        std::filesystem::path Temporary_;
        /** @brief 尚需回滚时保留的原文件内容。 */
        std::string Original_;
        /** @brief 替换前原文件的权限快照，供替换与回滚还原。 */
        std::optional<std::filesystem::perms> OriginalPermissions_;
        /** @brief 替换前目标文件是否存在。 */
        bool HadOriginal_{false};
        /** @brief 是否仍需回滚本次替换。 */
        bool Active_{false};
    };
} // namespace Prism::Application::OperationsConfigurationPersistence
