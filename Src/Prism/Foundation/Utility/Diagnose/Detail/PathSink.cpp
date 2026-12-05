/** @file PathSink.cpp @brief 实现诊断输出文件的轮转。 */
#include <Prism/Foundation/Utility/Diagnose/Detail/PathSink.hpp>

namespace Prism::Diagnose::Detail
{
    auto PathSink::Rotate(const RenderMode CurrentMode, const RenderMode NextMode,
                               const std::uint32_t RotateFiles)
        -> bool
    {
        if (!Flush())
        {
            return false;
        }
        File_.close();
        if (File_.fail())
        {
            return false;
        }
        bool Rotated;
        if (CurrentMode == NextMode)
        {
            Rotated = RotateCurrentFile(RotateFiles);
        }
        else
        {
            Rotated = ArchiveCurrentMode(CurrentMode, RotateFiles);
        }
        if (!Rotated)
        {
            ReopenAppend();
            return false;
        }
        File_.open(Path_, std::ios::binary | std::ios::out | std::ios::trunc);
        if (!File_.is_open())
        {
            ReopenAppend();
            return false;
        }
        if (CurrentMode != NextMode)
        {
            if (!RemoveExcessModeArchives(NextMode, RotateFiles))
            {
                return MarkFailed();
            }
        }
        Size_ = 0U;
        Mode_ = NextMode;
        return true;
    }
} // namespace Prism::Diagnose::Detail
