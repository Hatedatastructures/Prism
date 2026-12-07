/**
 * @file RecogPerf.cpp
 * @brief RecognitionPerf 的独立 CLI 入口。
 */

#include "RecogPerf.hpp"

#include <charconv>
#include <cstddef>
#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>
#include <system_error>

namespace
{
    namespace Net = boost::asio;
    namespace Core = Prism::Recognition;

    /**
     * @brief 读取环境变量中的正整数。
     * @param Name 空终止的环境变量名称。
     * @param Default 环境变量缺失或无效时使用的值。
     * @return 解析出的正整数，或调用方提供的默认值。
     */
    auto ReadCount(std::string_view Name, std::size_t Default)
        -> std::size_t
    {
        const auto* Value = std::getenv(Name.data());
        if (Value == nullptr)
        {
            return Default;
        }
        const auto* End = Value + std::char_traits<char>::length(Value);
        std::size_t Parsed = 0;
        const auto [Next, Error] = std::from_chars(Value, End, Parsed);
        if (Error == std::errc{} && Next == End && Parsed > 0)
        {
            return Parsed;
        }
        return Default;
    }

} // namespace

/**
 * @brief 运行识别性能对照或 owner 对照入口。
 * @param Argc 命令行参数数量。
 * @param Argv 命令行参数数组。
 * @return 分配计数预检失败时返回一，否则返回所选对照入口的结果。
 */
auto main(const int Argc, char* Argv[])
    -> int
{
    if (!Prism::Recognition::Perf::ValidateAllocationInstrumentation())
    {
        return 1;
    }
    if (Argc > 1 && std::string_view(Argv[1]) == "--owner-compare")
    {
        return Prism::Recognition::Perf::RunOwnerCompare();
    }
    const auto Warmup = ReadCount("PRISM_RECOGNITION_PERF_WARMUP", 1000);
    const auto Samples = ReadCount("PRISM_RECOGNITION_PERF_SAMPLES", 7);
    const auto Trials = ReadCount("PRISM_RECOGNITION_PERF_TRIALS", 10000);
    return Prism::Recognition::Perf::RunConfiguredCompare(Warmup, Samples, Trials);
}
