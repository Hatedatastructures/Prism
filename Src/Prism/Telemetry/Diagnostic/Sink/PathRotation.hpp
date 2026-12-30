/**
 * @file PathRotation.hpp
 * @brief 诊断输出文件的归档与轮转辅助实现。
 */
#pragma once

#include <Prism/Telemetry/Diagnostic/Sink/Path.hpp>

namespace Prism::Diagnose::Detail
{
    [[nodiscard]] inline auto PathSink::ArchiveLegacyFile()
        -> bool
    {
        std::error_code Error;
        const auto Base = std::filesystem::path(Path_.string() + ".legacy");
        auto Destination = Base;
        for (std::uint32_t Index = 0U; Index <= 64U; ++Index)
        {
            if (!std::filesystem::exists(Destination, Error))
            {
                if (Error)
                {
                    return false;
                }
                std::filesystem::rename(Path_, Destination, Error);
                return !Error;
            }
            if (Error)
            {
                return false;
            }
            Destination = std::filesystem::path(Base.string() + "." + std::to_string(Index + 1U));
        }
        return false;
    }

    [[nodiscard]] inline auto PathSink::ArchiveCurrentMode(const RenderMode Mode,
        const std::uint32_t RotateFiles)
        -> bool
    {
        auto RotatedFiles = std::uint32_t{0U};
        for (auto Index = 1U; Index < RotateFiles; ++Index)
        {
            std::error_code Error;
            if (!std::filesystem::exists(RotationPath(Index), Error))
            {
                if (Error)
                {
                    return false;
                }
                break;
            }
            ++RotatedFiles;
        }
        const auto Offset = static_cast<std::uint32_t>(Size_ != 0U);
        const auto CurrentFiles = RotatedFiles + Offset;
        if (CurrentFiles == 0U)
        {
            return RemoveModeArchivesFrom(Mode, RotateFiles + 1U) && RemoveExcessRotations(RotateFiles);
        }
        const auto FirstDiscarded = RotateFiles - CurrentFiles + 1U;
        if (!RemoveModeArchivesFrom(Mode, FirstDiscarded))
        {
            return false;
        }
        for (auto Index = FirstDiscarded - 1U; Index > 0U; --Index)
        {
            const auto Source = ModeArchivePath(Mode, Index);
            std::error_code Error;
            if (!std::filesystem::exists(Source, Error))
            {
                if (Error)
                {
                    return false;
                }
                continue;
            }
            std::filesystem::rename(Source, ModeArchivePath(Mode, Index + CurrentFiles), Error);
            if (Error)
            {
                return false;
            }
        }
        if (Offset != 0U)
        {
            std::error_code Error;
            std::filesystem::rename(Path_, ModeArchivePath(Mode, 1U), Error);
            if (Error)
            {
                return false;
            }
        }
        for (auto Index = 1U; Index <= RotatedFiles; ++Index)
        {
            std::error_code Error;
            std::filesystem::rename(RotationPath(Index), ModeArchivePath(Mode, Index + Offset), Error);
            if (Error)
            {
                return false;
            }
        }
        return RemoveExcessRotations(RotateFiles);
    }

    [[nodiscard]] inline auto PathSink::RotateCurrentFile(const std::uint32_t RotateFiles)
        -> bool
    {
        if (!RemoveExcessRotations(RotateFiles) || !RemoveOldest(RotateFiles) || !ShiftRotated(RotateFiles) ||
            !MoveCurrent())
        {
            return false;
        }
        return true;
    }

    [[nodiscard]] inline auto PathSink::RemoveModeArchivesFrom(const RenderMode Mode,
        const std::uint32_t FirstIndex)
        -> bool
    {
        std::error_code Error;
        for (auto Index = FirstIndex; Index <= 64U; ++Index)
        {
            std::filesystem::remove(ModeArchivePath(Mode, Index), Error);
            if (Error)
            {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] inline auto PathSink::RemoveExcessModeArchives(const RenderMode Mode,
        const std::uint32_t RotateFiles)
        -> bool
    {
        std::error_code Error;
        for (auto Index = RotateFiles + 1U; Index <= 64U; ++Index)
        {
            std::filesystem::remove(ModeArchivePath(Mode, Index), Error);
            if (Error)
            {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] inline auto PathSink::RemoveExcessRotations(const std::uint32_t RotateFiles)
        -> bool
    {
        std::error_code Error;
        for (auto Index = RotateFiles + 1U; Index <= 64U; ++Index)
        {
            std::filesystem::remove(RotationPath(Index), Error);
            if (Error)
            {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] inline auto PathSink::RemoveOldest(const std::uint32_t RotateFiles)
        -> bool
    {
        std::error_code Error;
        const auto Removed = std::filesystem::remove(RotationPath(RotateFiles), Error);
        (void)Removed;
        return !Error;
    }

    [[nodiscard]] inline auto PathSink::ShiftRotated(const std::uint32_t RotateFiles)
        -> bool
    {
        std::error_code Error;
        for (auto Index = RotateFiles; Index > 1U; --Index)
        {
            const auto Source = RotationPath(Index - 1U);
            if (!std::filesystem::exists(Source, Error))
            {
                if (Error)
                {
                    return false;
                }
                continue;
            }
            std::filesystem::rename(Source, RotationPath(Index), Error);
            if (Error)
            {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] inline auto PathSink::MoveCurrent()
        -> bool
    {
        std::error_code Error;
        std::filesystem::rename(Path_, RotationPath(1U), Error);
        return !Error;
    }
} // namespace Prism::Diagnose::Detail
