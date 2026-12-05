/**
 * @file PathSink.hpp
 * @brief 按规范化文件路径共享的唯一轮转文件句柄 owner。
 */
#pragma once

#include <Prism/Foundation/Utility/Diagnose/Context/Epoch.hpp>

#include <atomic>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <fstream>
#include <ios>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Diagnose::Detail
{
    /** @brief 单条格式化记录提交给共享物理路径 owner 的 epoch 策略。 */
    struct PathWritePolicy final
    {
        /** @brief 新记录采用的渲染模式。 */
        RenderMode Mode{RenderMode::CompactHuman};
        /** @brief 当前文件达到的轮转字节阈值。 */
        std::uint64_t RotateBytes{0U};
        /** @brief 普通轮转文件的目标保留数。 */
        std::uint32_t RotateFiles{0U};
    };

    /** @brief 同一路径跨 Diagnose epoch 共用一个顺序写入的物理文件 owner。 */
    class PathSink final
    {
    public:
        /** @brief 关闭文件并尝试回收未写入的准备产物。 */
        ~PathSink() noexcept
        {
            (void)Close();
        }

        /**
         * @brief 从后端设置解析日志目标路径。
         * @param Settings 提供日志目录和文件名的冻结设置。
         * @return 成功返回弱规范化路径；解析失败时返回 FileOpen 错误。
         */
        [[nodiscard]] static auto ResolvePath(const BackendSettings& Settings)
            -> std::expected<std::filesystem::path, BackendError>
        {
            std::error_code Error;
            const auto Requested = Settings.Logging.Directory / Settings.Logging.FileName;
            auto Canonical = std::filesystem::weakly_canonical(Requested, Error);
            if (Error)
            {
                return std::unexpected(BackendError{BackendErrorCode::FileOpen, Requested.string(),
                                                    "cannot resolve Diagnose log path"});
            }
            return Canonical;
        }

        /**
         * @brief 准备目录并以追加方式创建物理文件 owner。
         * @param Path 日志文件目标路径。
         * @param InitialMode 空或无法识别已有内容时采用的渲染模式。
         * @return 成功返回共享文件 owner；建目录、检查或打开失败时返回错误。
         */
        [[nodiscard]] static auto Create(const std::filesystem::path& Path, const RenderMode InitialMode)
            -> std::expected<std::shared_ptr<PathSink>, BackendError>
        {
            auto Owner = std::shared_ptr<PathSink>(new PathSink(Path));
            if (const auto Directories = Owner->CreateDirectories(); !Directories)
            {
                return std::unexpected(Directories.error());
            }
            std::error_code Error;
            const auto Exists = std::filesystem::exists(Path, Error);
            if (Error)
            {
                return std::unexpected(BackendError{BackendErrorCode::FileOpen, Path.string(),
                                                    "cannot inspect Diagnose log file"});
            }
            if (Exists)
            {
                Owner->CreatedForPrepare_ = false;
                if (std::filesystem::is_directory(Path, Error) || Error)
                {
                    return std::unexpected(BackendError{BackendErrorCode::FileOpen, Path.string(),
                                                        "Diagnose log path is not a file"});
                }
                Owner->Size_ = std::filesystem::file_size(Path, Error);
                if (Error)
                {
                    return std::unexpected(BackendError{BackendErrorCode::FileOpen, Path.string(),
                                                        "cannot read Diagnose log size"});
                }
                if (Owner->Size_ != 0U)
                {
                    Owner->Mode_ = Owner->ExistingMode();
                    Owner->NeedsLegacyArchive_ = !Owner->Mode_.has_value();
                }
            }
            if (!Owner->Mode_)
            {
                Owner->Mode_ = InitialMode;
            }
            Owner->File_.open(Path, std::ios::binary | std::ios::out | std::ios::app);
            if (!Owner->File_.is_open())
            {
                return std::unexpected(
                    BackendError{BackendErrorCode::FileOpen, Path.string(), "cannot open Diagnose log file"});
            }
            Owner->FileOpened_ = true;
            return Owner;
        }

        /**
         * @brief 禁止复制文件 owner。
         * @param 1 被禁止复制的 sink。
         */
        PathSink(const PathSink&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的 sink。
         * @return 此操作已禁用。
         */
        auto operator=(const PathSink&)
            -> PathSink& = delete;

        /**
         * @brief 按策略写入记录文本和换行。
         * @param Payload 调用期间借用的记录文本。
         * @param Policy 本条记录采用的模式与轮转限制。
         * @return 记录和换行均写入成功时为 true；关闭、失败或轮转写入失败时为 false。
         */
        [[nodiscard]] auto Write(const std::string_view Payload, const PathWritePolicy& Policy)
            -> bool
        {
            if (Closed_ || FileFailed_)
            {
                return false;
            }
            const auto Added = static_cast<std::uint64_t>(Payload.size()) + 1U;
            if (Added > UINT64_MAX - Size_)
            {
                return MarkFailed();
            }
            if (NeedsLegacyArchive_)
            {
                File_.flush();
                if (!File_.good())
                {
                    return MarkFailed();
                }
                File_.close();
                if (File_.fail() || !ArchiveLegacyFile())
                {
                    return MarkFailed();
                }
                File_.clear();
                File_.open(Path_, std::ios::binary | std::ios::out | std::ios::trunc);
                if (!File_.is_open())
                {
                    return MarkFailed();
                }
                NeedsLegacyArchive_ = false;
                Size_ = 0U;
                Mode_ = Policy.Mode;
            }
            if (!Mode_)
            {
                Mode_ = Policy.Mode;
            }
            if (!SameMode(*Mode_, Policy.Mode) && !Rotate(*Mode_, Policy.Mode, Policy.RotateFiles))
            {
                return MarkFailed();
            }
            Mode_ = Policy.Mode;
            if (Size_ != 0U && Size_ + Added > Policy.RotateBytes &&
                !Rotate(Policy.Mode, Policy.Mode, Policy.RotateFiles))
            {
                return MarkFailed();
            }
            File_.write(Payload.data(), static_cast<std::streamsize>(Payload.size()));
            File_.put('\n');
            if (!File_.good())
            {
                return MarkFailed();
            }
            Size_ += Added;
            EverWritten_ = true;
            return true;
        }

        /**
         * @brief 刷新已打开的输出文件。
         * @return 刷新成功时为 true；已关闭、此前失败或刷新失败时为 false。
         */
        [[nodiscard]] auto Flush()
            -> bool
        {
            if (Closed_ || FileFailed_)
            {
                return false;
            }
            File_.flush();
            return File_.good() || MarkFailed();
        }

        /**
         * @brief 关闭输出并尝试清理未写入的准备产物。
         * @return 未记录输出或文件清理失败时为 true；目录删除错误不计入。
         */
        [[nodiscard]] auto Close() noexcept
            -> bool
        {
            if (Closed_)
            {
                return CloseSucceeded_;
            }
            if (File_.is_open())
            {
                File_.flush();
                if (!File_.good())
                {
                    (void)MarkFailed();
                }
                File_.close();
                if (File_.fail())
                {
                    (void)MarkFailed();
                }
            }
            Closed_ = true;
            if (CreatedForPrepare_ && FileOpened_ && !EverWritten_)
            {
                std::error_code Error;
                std::filesystem::remove(Path_, Error);
                if (Error)
                {
                    (void)MarkFailed();
                }
            }
            if (!EverWritten_)
            {
                RemovePreparedDirectories();
            }
            return CloseSucceeded_;
        }

        /**
         * @brief 读取已记录的永久输出失败次数。
         * @return 首次标记的累计失败数；重复标记不累加。
         */
        [[nodiscard]] auto ErrorCount() const noexcept
            -> std::uint64_t
        {
            return ErrorCount_.load(std::memory_order_relaxed);
        }

        /**
         * @brief 借用本 sink 的目标路径。
         * @return 目标路径的只读引用，有效期不超过本对象。
         */
        [[nodiscard]] auto Path() const noexcept
            -> const std::filesystem::path&
        {
            return Path_;
        }

    private:
        /**
         * @brief 保存目标路径并建立空文件 owner。
         * @param PathValue 按值接收并由本对象保存的目标路径。
         */
        explicit PathSink(std::filesystem::path PathValue) : Path_(std::move(PathValue))
        {
        }

        /**
         * @brief 冷准备仅创建缺失的父目录并记录本 owner 创建的路径。
         * @return 所有父目录可用时成功；检查或创建失败时返回 Directory 错误。
         */
        [[nodiscard]] auto CreateDirectories()
            -> std::expected<void, BackendError>
        {
            std::vector<std::filesystem::path> Missing;
            auto Directory = Path_.parent_path();
            for (auto Parent = Directory; !Parent.empty(); Parent = Parent.parent_path())
            {
                std::error_code Error;
                const auto Exists = std::filesystem::exists(Parent, Error);
                if (Error)
                {
                    return std::unexpected(BackendError{BackendErrorCode::Directory, Parent.string(),
                                                        "cannot inspect Diagnose log directory"});
                }
                if (Exists)
                {
                    if (!std::filesystem::is_directory(Parent, Error) || Error)
                    {
                        return std::unexpected(BackendError{BackendErrorCode::Directory, Parent.string(),
                                                            "Diagnose log parent is not a directory"});
                    }
                    break;
                }
                Missing.push_back(Parent);
                const auto Next = Parent.parent_path();
                if (Next == Parent)
                {
                    break;
                }
            }
            for (auto Entry = Missing.rbegin(); Entry != Missing.rend(); ++Entry)
            {
                std::error_code Error;
                const auto Created = std::filesystem::create_directory(*Entry, Error);
                if (Error)
                {
                    std::error_code ExistsError;
                    const auto Exists = std::filesystem::exists(*Entry, ExistsError);
                    if (ExistsError || !Exists || !std::filesystem::is_directory(*Entry, ExistsError) ||
                        ExistsError)
                    {
                        RemovePreparedDirectories();
                        return std::unexpected(BackendError{BackendErrorCode::Directory, Entry->string(),
                                                            "cannot create Diagnose log directory"});
                    }
                }
                else if (Created)
                {
                    CreatedDirectories_.push_back(*Entry);
                }
                else
                {
                    std::error_code ExistsError;
                    if (!std::filesystem::is_directory(*Entry, ExistsError) || ExistsError)
                    {
                        RemovePreparedDirectories();
                        return std::unexpected(BackendError{BackendErrorCode::Directory, Entry->string(),
                                                            "Diagnose log parent is not a directory"});
                    }
                }
            }
            return {};
        }

        /** @brief 逆序尝试删除本 owner 创建的空目录并清除记录。 */
        auto RemovePreparedDirectories() noexcept
            -> void
        {
            for (auto Entry = CreatedDirectories_.rbegin(); Entry != CreatedDirectories_.rend(); ++Entry)
            {
                std::error_code Error;
                std::filesystem::remove(*Entry, Error);
            }
            CreatedDirectories_.clear();
        }

        /**
         * @brief 轮转当前文件并为后续记录重新打开输出。
         * @param CurrentMode 待归档当前文件的渲染模式。
         * @param NextMode 新文件的渲染模式。
         * @param RotateFiles 轮转文件的目标保留数。
         * @return 归档或移位、截断打开及所需清理均成功时为 true，否则为 false。
         */
        [[nodiscard]] auto Rotate(RenderMode CurrentMode, RenderMode NextMode, std::uint32_t RotateFiles)
            -> bool;

        /**
         * @brief 由首个非空白字节识别已有文件的渲染模式。
         * @return 首字节为左花括号时返回 Structured，其他内容或读取失败时返回空值。
         */
        [[nodiscard]] auto ExistingMode() const
            -> std::optional<RenderMode>
        {
            std::ifstream Input(Path_, std::ios::binary);
            char First = '\0';
            while (Input.get(First) && (First == '\r' || First == '\n' || First == ' ' || First == '\t'))
            {
            }
            if (!Input)
            {
                return {};
            }
            if (First == '{')
            {
                return RenderMode::Structured;
            }
            return {};
        }

        /**
         * @brief 将无法识别的已有文件移到未占用的 legacy 后缀。
         * @return 成功完成重命名时为 true；检查或重命名失败时为 false。
         */
        [[nodiscard]] auto ArchiveLegacyFile()
            -> bool;

        /**
         * @brief 将当前与普通轮转文件归档为指定模式的序列。
         * @param Mode 归档序列使用的原渲染模式。
         * @param RotateFiles 归档序列的目标保留数。
         * @return 所有归档、移位和清理成功时为 true，否则为 false。
         */
        [[nodiscard]] auto ArchiveCurrentMode(const RenderMode Mode, const std::uint32_t RotateFiles)
            -> bool;

        /**
         * @brief 轮转同渲染模式的当前文件。
         * @param RotateFiles 普通轮转序列的目标保留数。
         * @return 清理、移位和移动当前文件均成功时为 true，否则为 false。
         */
        [[nodiscard]] auto RotateCurrentFile(const std::uint32_t RotateFiles)
            -> bool;

        /**
         * @brief 删除指定模式下从给定序号开始的归档。
         * @param Mode 要清理的归档渲染模式。
         * @param FirstIndex 包含在内的首个归档序号。
         * @return 指定范围内的删除均无错误时为 true，否则为 false。
         */
        [[nodiscard]] auto RemoveModeArchivesFrom(const RenderMode Mode, const std::uint32_t FirstIndex)
            -> bool;

        /**
         * @brief 删除指定模式超过目标保留数的归档。
         * @param Mode 要清理的归档渲染模式。
         * @param RotateFiles 归档序列的目标保留数。
         * @return 所有多余归档删除均无错误时为 true，否则为 false。
         */
        [[nodiscard]] auto RemoveExcessModeArchives(const RenderMode Mode, const std::uint32_t RotateFiles)
            -> bool;

        /**
         * @brief 删除超过目标保留数的普通轮转文件。
         * @param RotateFiles 普通轮转序列的目标保留数。
         * @return 所有多余文件删除均无错误时为 true，否则为 false。
         */
        [[nodiscard]] auto RemoveExcessRotations(const std::uint32_t RotateFiles)
            -> bool;

        /**
         * @brief 删除普通轮转序列最大序号对应的最旧文件。
         * @param RotateFiles 普通轮转序列的目标保留数。
         * @return 文件不存在或删除无错误时为 true，否则为 false。
         */
        [[nodiscard]] auto RemoveOldest(const std::uint32_t RotateFiles)
            -> bool;

        /**
         * @brief 将现有普通轮转文件按序号后移一位。
         * @param RotateFiles 普通轮转序列的目标保留数。
         * @return 所有现存文件均移动成功或无需移动时为 true，否则为 false。
         */
        [[nodiscard]] auto ShiftRotated(const std::uint32_t RotateFiles)
            -> bool;

        /**
         * @brief 将当前文件移至普通轮转序列的第一位。
         * @return 重命名成功时为 true，否则为 false。
         */
        [[nodiscard]] auto MoveCurrent()
            -> bool;

        /** @brief 清除流错误状态并以追加方式重新打开目标。 */
        auto ReopenAppend() noexcept
            -> void
        {
            File_.clear();
            File_.open(Path_, std::ios::binary | std::ios::out | std::ios::app);
        }

        /**
         * @brief 判断两个渲染模式是否相同。
         * @param Left 左侧渲染模式。
         * @param Right 右侧渲染模式。
         * @return 相等时为 true，否则为 false。
         */
        [[nodiscard]] static auto SameMode(const RenderMode Left, const RenderMode Right) noexcept
            -> bool
        {
            return Left == Right;
        }

        /**
         * @brief 首次记录永久失败并返回 false。
         * @return 始终返回 false。
         */
        [[nodiscard]] auto MarkFailed() noexcept
            -> bool
        {
            if (!FileFailed_)
            {
                FileFailed_ = true;
                CloseSucceeded_ = false;
                ErrorCount_.fetch_add(1U, std::memory_order_relaxed);
            }
            return false;
        }

        /**
         * @brief 构造指定序号的普通轮转路径。
         * @param Index 从一开始的轮转序号。
         * @return 目标目录下的对应轮转路径。
         */
        [[nodiscard]] auto RotationPath(const std::uint32_t Index) const
            -> std::filesystem::path
        {
            return Path_.parent_path() /
                (Path_.stem().string() + "." + std::to_string(Index) + Path_.extension().string());
        }

        /**
         * @brief 构造指定渲染模式和序号的归档路径。
         * @param Mode 归档序列使用的渲染模式。
         * @param Index 从一开始的归档序号。
         * @return 带模式后缀的对应归档路径。
         */
        [[nodiscard]] auto ModeArchivePath(const RenderMode Mode, const std::uint32_t Index) const
            -> std::filesystem::path
        {
            auto Suffix = ".compact-human.";
            if (Mode == RenderMode::Structured)
            {
                Suffix = ".structured.";
            }
            else if (Mode == RenderMode::HumanWithFields)
            {
                Suffix = ".human-fields.";
            }
            return Path_.parent_path() /
                (Path_.stem().string() + Suffix + std::to_string(Index) + Path_.extension().string());
        }

        /** @brief 本 sink 的物理目标路径。 */
        std::filesystem::path Path_;
        /** @brief 当前以追加或截断模式打开的输出流。 */
        std::ofstream File_;
        /** @brief 当前活动文件的渲染模式；尚未选择时为空。 */
        std::optional<RenderMode> Mode_{};
        /** @brief 当前活动文件已跟踪的字节数。 */
        std::uint64_t Size_{0U};
        /** @brief 本 owner 创建且可供回滚清理的父目录。 */
        std::vector<std::filesystem::path> CreatedDirectories_{};
        /** @brief 目标文件在准备前是否存在。 */
        bool CreatedForPrepare_{true};
        /** @brief 是否曾成功打开目标文件。 */
        bool FileOpened_{false};
        /** @brief 是否曾成功写入记录和换行。 */
        bool EverWritten_{false};
        /** @brief 是否已记录永久输出失败。 */
        bool FileFailed_{false};
        /** @brief 首次写入前是否仍需归档无法识别的文件。 */
        bool NeedsLegacyArchive_{false};
        /** @brief 首次永久输出失败的累计计数。 */
        std::atomic<std::uint64_t> ErrorCount_{0U};
        /** @brief 是否已进入关闭流程。 */
        bool Closed_{false};
        /** @brief 当前关闭结果；后续失败会将其置为 false。 */
        bool CloseSucceeded_{true};
    };
}

#include <Prism/Foundation/Utility/Diagnose/Detail/PathRot.hpp>
