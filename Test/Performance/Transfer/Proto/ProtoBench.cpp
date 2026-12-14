/**
 * @file ProtoBench.cpp
 * @brief 协议层传输基准的独立 CLI 入口。
 */

#include "ProtoBench.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string_view>

namespace ProtocolTransferBench
{
}

namespace
{
    /**
     * @brief 获取 VMess 分块样本的执行顺序。
     * @param Round 从零开始的轮次。
     * @return 指向静态的 AB 或 BA 文本。
     */
    [[nodiscard]] auto RoundOrder(const std::size_t Round) noexcept
        -> const char*
    {
        if ((Round % 2U) == 0U)
        {
            return "AB";
        }
        return "BA";
    }

    /**
     * @brief 获取最终检查结果的报告文本。
     * @param Passed 全部检查是否通过。
     * @return 指向静态的 ALL PASS 或 FAILED 文本。
     */
    [[nodiscard]] auto FinalStatus(const bool Passed) noexcept
        -> const char*
    {
        if (Passed)
        {
            return "ALL PASS";
        }
        return "FAILED";
    }
} // namespace

/**
 * @brief 按命令行运行协议传输诊断或完整基准矩阵。
 * @param argc 命令行参数数量。
 * @param argv 同步借用的参数数组。
 * @return 诊断选项返回对应诊断结果；参数无效返回 2，完整矩阵全部有效返回 0，否则返回 1。
 */
int main(int argc, char** argv)
{
    using ProtocolTransferBench::BenchVmessChunk;
    using ProtocolTransferBench::ChunkRun;
    using ProtocolTransferBench::DefaultProtocolMatrixGroups;
    using ProtocolTransferBench::Gate;
    using ProtocolTransferBench::PayloadHash;
    using ProtocolTransferBench::PrintProtocolSeries;
    using ProtocolTransferBench::ProtocolRoundCount;
    using ProtocolTransferBench::ProtocolSeries;
    using ProtocolTransferBench::ProtocolSeriesPrintRequest;
    using ProtocolTransferBench::Result;
    using ProtocolTransferBench::RunAllocationPreflight;
    using ProtocolTransferBench::RunFailurePreflightCase;
    using ProtocolTransferBench::RunPreflightDiagnosis;
    using ProtocolTransferBench::RunProtocolDiagnosis;
    using ProtocolTransferBench::RunSocksRound;
    using ProtocolTransferBench::RunVmessRound;

    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    constexpr std::size_t TotalBytes = 256ULL * 1024 * 1024;
    constexpr std::size_t BlockSize = 262144;
    if (argc > 1 && std::strcmp(argv[1], "--check-series") == 0)
    {
        return ProtocolTransferBench::CheckProtocolSeries();
    }
    if (argc > 1 && std::strcmp(argv[1], "--diagnose-preflight") == 0)
    {
        return RunPreflightDiagnosis();
    }
    if (argc > 1 && std::strcmp(argv[1], "--diagnose") == 0)
    {
        return RunProtocolDiagnosis(TotalBytes, BlockSize);
    }
    if (argc > 1)
    {
        std::printf("usage: ProtocolTransferBench [--diagnose|--diagnose-preflight|--check-series]\n");
        std::fflush(stdout);
        return 2;
    }

    const auto ExpectedInputHash = PayloadHash(TotalBytes);
    bool AllValid = true;
    AllValid = RunAllocationPreflight() && AllValid;
    AllValid = RunFailurePreflightCase() && AllValid;
    std::size_t MatrixGroups = 0;
    for (const auto LaneCount : {std::size_t{1}, std::size_t{2}, std::size_t{4}})
    {
        ProtocolSeries SocksSeries;
        ProtocolSeries VmessSeries;
        for (std::size_t Round = 0; Round < SocksSeries.Rounds.size(); ++Round)
        {
            SocksSeries.Rounds[Round] = RunSocksRound(ProtocolTransferBench::ProtocolRoundOptions{TotalBytes,
                BlockSize, LaneCount, ExpectedInputHash});
            VmessSeries.Rounds[Round] = RunVmessRound(ProtocolTransferBench::ProtocolRoundOptions{TotalBytes,
                BlockSize, LaneCount, ExpectedInputHash});
            MatrixGroups += 2U;
        }
        AllValid =
            PrintProtocolSeries(ProtocolSeriesPrintRequest{"socks5", TotalBytes, LaneCount, &SocksSeries}) &&
            AllValid;
        AllValid =
            PrintProtocolSeries(ProtocolSeriesPrintRequest{"vmess", TotalBytes, LaneCount, &VmessSeries}) &&
            AllValid;
    }
    const auto MatrixValid = MatrixGroups == DefaultProtocolMatrixGroups;
    std::printf("protocol-matrix groups=%zu expected-groups=%zu expected-input-hash=%016llx valid=%s\n",
        MatrixGroups, DefaultProtocolMatrixGroups, static_cast<unsigned long long>(ExpectedInputHash),
        ProtocolTransferBench::Detail::YesOrNo(MatrixValid));
    AllValid = MatrixValid && AllValid;

    Result ReuseResult, NaiveResult;
    std::array<ChunkRun, ProtocolRoundCount> ReuseRuns{};
    std::array<ChunkRun, ProtocolRoundCount> NaiveRuns{};
    for (std::size_t Round = 0; Round < ReuseRuns.size(); ++Round)
    {
        if ((Round % 2U) == 0U)
        {
            ReuseRuns[Round] = BenchVmessChunk(true);
            NaiveRuns[Round] = BenchVmessChunk(false);
        }
        else
        {
            NaiveRuns[Round] = BenchVmessChunk(false);
            ReuseRuns[Round] = BenchVmessChunk(true);
        }
        ReuseResult.Samples[Round] = ReuseRuns[Round].ElapsedNanoseconds;
        NaiveResult.Samples[Round] = NaiveRuns[Round].ElapsedNanoseconds;
    }
    std::printf("---- vmess 加密 256MB（纯加密，无传输）----\n");
    bool ChunkValid = true;
    std::uint64_t ReferenceHash = 0;
    std::size_t ReferenceBytes = 0;
    for (std::size_t Round = 0; Round < ReuseRuns.size(); ++Round)
    {
        if (Round == 0U)
        {
            ReferenceHash = ReuseRuns[Round].OutputHash;
            ReferenceBytes = ReuseRuns[Round].OutputBytes;
        }
        const auto RoundValid = ReuseRuns[Round].Valid && NaiveRuns[Round].Valid &&
            ReuseRuns[Round].OutputHash == ReferenceHash && NaiveRuns[Round].OutputHash == ReferenceHash &&
            ReuseRuns[Round].OutputBytes == ReferenceBytes && NaiveRuns[Round].OutputBytes == ReferenceBytes;
        ChunkValid = ChunkValid && RoundValid;
        std::printf("vmess-chunk round=%zu order=%s reuse_hash=%016llx naive_hash=%016llx "
                    "reuse_bytes=%zu naive_bytes=%zu valid=%s\n",
            Round + 1U, RoundOrder(Round), static_cast<unsigned long long>(ReuseRuns[Round].OutputHash),
            static_cast<unsigned long long>(NaiveRuns[Round].OutputHash), ReuseRuns[Round].OutputBytes,
            NaiveRuns[Round].OutputBytes, ProtocolTransferBench::Detail::YesOrNo(RoundValid));
    }
    AllValid = ChunkValid && AllValid;
    AllValid = Gate("vmess Chunk 复用缓冲 (资源指针)", 256ULL * 1024 * 1024, ReuseResult) && AllValid;
    AllValid = Gate("vmess Chunk 每帧分配 (无资源指针)", 256ULL * 1024 * 1024, NaiveResult) && AllValid;
    std::printf("ProtocolTransferBench: %s\n", FinalStatus(AllValid));
    return static_cast<int>(!AllValid);
}
