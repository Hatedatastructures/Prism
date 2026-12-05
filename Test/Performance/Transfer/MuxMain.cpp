/**
 * @file MuxMain.cpp
 * @brief Mux 多 lane 性能场景的进程入口。
 */

#include "PerfMux.hpp"

#include <cstdio>

/**
 * @brief 依次运行多路复用性能场景并输出各轮结果。
 * @return 所有轮次有效时返回零，否则返回一。
 */
int main()
{
    bool AllValid = true;
    for (const auto LaneCount : TransferPerfMux::LaneCounts)
    {
        for (std::size_t Round = 0; Round < TransferPerfMux::RoundCount; ++Round)
        {
            const auto ForwardOrder = Round % 2U == 0U;
            TransferPerfMux::RoundRequest Request;
            Request.Round = Round;
            Request.LaneCount = LaneCount;
            Request.ForwardOrder = ForwardOrder;
            Request.ServerFirst = ForwardOrder;
            const auto Result = TransferPerfMux::RunRound(Request);
            TransferPerfMux::PrintRound(Result);
            AllValid = Result.Valid() && AllValid;
        }
    }
    std::printf(
        "TransferPerfMux: lane-counts=1,2,4 rounds=%zu total-bytes-per-lane=%zu "
        "block-bytes=%zu fragment-bytes=%zu valid=%s\n",
        TransferPerfMux::RoundCount, TransferPerfMux::TotalBytes,
        TransferPerfMux::BlockSize, TransferPerfMux::FragmentBytes,
        TransferPerfMux::Detail::YesOrNo(AllValid));
    if (AllValid)
    {
        return 0;
    }
    return 1;
}
