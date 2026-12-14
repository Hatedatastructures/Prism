/**
 * @file MuxMain.cpp
 * @brief Mux 多 lane 性能场景的进程入口。
 */

#include <cstdio>
#include <initializer_list>
#include <string_view>

#include "PerfMux.hpp"

namespace
{
    auto CheckLaneCompletions()
        -> int
    {
        for (const auto Fragment : {7U, 257U})
        {
            for (const auto LaneCount : TransferPerfMux::LaneCounts)
            {
                for (const bool Forward : {false, true})
                {
                    for (const bool ServerFirst : {false, true})
                    {
                        TransferPerfMux::RoundRequest Request;
                        Request.Input.Total = TransferPerfMux::BlockSize + Fragment;
                        Request.Input.Fragment = Fragment;
                        Request.LaneCount = LaneCount;
                        Request.ForwardOrder = Forward;
                        Request.ServerFirst = ServerFirst;
                        std::printf("checking fragment=%u lanes=%zu forward=%d server-first=%d\n", Fragment,
                            LaneCount, Forward, ServerFirst);
                        std::fflush(stdout);
                        const auto Result = TransferPerfMux::RunRound(Request);
                        if (!Result.Valid())
                        {
                            std::printf("fragment=%u forward=%d server-first=%d\n", Fragment, Forward,
                                ServerFirst);
                            TransferPerfMux::PrintRound(Result);
                            return 1;
                        }
                    }
                }
            }
        }
        std::puts("Mux lane completion: 24 combinations passed");
        return 0;
    }
} // namespace

/**
 * @brief 依次运行多路复用性能场景并输出各轮结果。
 * @param Argc 命令行参数数量。
 * @param Argv 可用 --check-completions 执行有限组合的关闭回归。
 * @return 所选负载的每条流均满足回显与收尾条件时返回零。
 */
int main(int Argc, char** Argv)
{
    if (Argc == 2 && std::string_view(Argv[1]) == "--check-completions")
    {
        return CheckLaneCompletions();
    }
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
            std::printf("running mux round=%zu lanes=%zu total=%zu block=%zu fragment=%zu\n",
                Round + 1U, LaneCount, Request.Input.Total, Request.Input.Block, Request.Input.Fragment);
            std::fflush(stdout);
            const auto Result = TransferPerfMux::RunRound(Request);
            TransferPerfMux::PrintRound(Result);
            std::fflush(stdout);
            AllValid = Result.Valid() && AllValid;
        }
    }
    std::printf("TransferPerfMux: lane-counts=1,2,4 rounds=%zu total-bytes-per-lane=%zu "
                "block-bytes=%zu fragment-bytes=%zu valid=%s\n",
        TransferPerfMux::RoundCount, TransferPerfMux::TotalBytes, TransferPerfMux::BlockSize,
        TransferPerfMux::FragmentBytes, TransferPerfMux::Detail::YesOrNo(AllValid));
    if (AllValid)
    {
        return 0;
    }
    return 1;
}
