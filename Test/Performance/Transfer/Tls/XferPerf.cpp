/**
 * @file XferPerf.cpp
 * @brief TransferPerf 的独立 CLI 入口。
 */

#include "XferPerf.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace TransferPerf
{
    /**
     * @brief 运行多种 I/O 模式的预检和对照测量。
     * @return 全部预检与测量有效时返回零，否则返回一。
     */
    [[nodiscard]] auto RunIoCompare()
        -> int;

    /**
     * @brief 测量回环 TCP 传输一次指定大小的数据。
     * @param TotalBytes 要传输的总字节数。
     * @param BlockSize 传输缓冲块的字节数。
     * @return 完成时返回耗时纳秒；传输未完成时返回零。
     */
    [[nodiscard]] auto BenchRawTcp(std::size_t TotalBytes, std::size_t BlockSize)
        -> std::int64_t;

    /**
     * @brief 报告测量结果并检查样本完整性和吞吐门限。
     * @param Name 用于报告的空终止名称。
     * @param Bytes 每个样本的传输字节数。
     * @param Measurement 待检查的耗时样本。
     * @return 样本均完成且中位吞吐达到门限时返回 true，否则返回 false。
     */
    [[nodiscard]] auto Gate(const char* Name, std::size_t Bytes, const Result& Measurement)
        -> bool;
} // namespace TransferPerf

/**
 * @brief 运行 TCP 基线或 I/O 模式对照。
 * @param Argc 命令行参数数量。
 * @param Argv 命令行参数数组。
 * @return 对照模式返回其结果；TCP 门限通过时返回零，否则返回一。
 */
int main(int Argc, char** Argv)
{
    using TransferPerf::Result;

    if (Argc > 1 && std::strcmp(Argv[1], "--io-compare") == 0)
    {
        // CTest 重定向 stdout 时也立即交付阶段输出，便于定位超时。
        std::setvbuf(stdout, nullptr, _IONBF, 0);
        return TransferPerf::RunIoCompare();
    }
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    constexpr std::size_t TotalBytes = 256ULL * 1024 * 1024;
    Result Block16K;
    Result Block256K;
    for (std::size_t SampleIndex = 0; SampleIndex < Block16K.Samples.size(); ++SampleIndex)
    {
        Block16K.Samples[SampleIndex] = TransferPerf::BenchRawTcp(TotalBytes, 16384);
        Block256K.Samples[SampleIndex] = TransferPerf::BenchRawTcp(TotalBytes, 262144);
    }
    if (!TransferPerf::Gate("Tcp raw 16KB block", TotalBytes, Block16K))
    {
        return 1;
    }
    if (!TransferPerf::Gate("Tcp raw 256KB block", TotalBytes, Block256K))
    {
        return 1;
    }
    std::printf("TransferPerf: ALL PASS\n");
    return 0;
}
