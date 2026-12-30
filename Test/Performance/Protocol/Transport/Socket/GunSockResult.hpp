/**
 * @file GunSockResult.hpp
 * @brief Gun socket 基准结果与采样参数。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <vector>

namespace
{
    /** @brief 汇总 gRPC socket 基准的性能、I/O 和清理结果。 */
    struct SocketPerfResult final
    {
        /** @brief 单次请求负载的字节数。 */
        std::size_t RequestBytes{0};
        /** @brief 单次请求与回显按两倍负载计算的字节数。 */
        std::size_t RoundTripBytes{0};
        /** @brief 汇总结果计划采集的测量样本数。 */
        std::size_t MeasuredSamples{0};
        /** @brief 本样本或汇总样本按往返口径累计的字节数。 */
        std::uint64_t TotalRoundTripBytes{0};
        /** @brief 本样本或汇总样本的墙钟秒数；单次包含建连和握手。 */
        double WallSeconds{0.0};
        /** @brief 按往返字节和墙钟秒数计算的 MiB/s。 */
        double ThroughputMiBPerSecond{0.0};
        /** @brief 本样本或汇总样本消耗的进程 CPU 秒数。 */
        double CpuSeconds{0.0};
        /** @brief 每 GiB 往返字节对应的进程 CPU 秒数。 */
        double CpuSecondsPerGiB{0.0};
        /** @brief 测量样本墙钟秒数的第 95 百分位。 */
        double P95WallSeconds{0.0};
        /** @brief 测量样本墙钟秒数的第 99 百分位。 */
        double P99WallSeconds{0.0};
        /** @brief 进程峰值私有内存字节数。 */
        std::uint64_t PeakPrivateBytes{0};
        /** @brief 客户端载体读调用数；汇总时累加。 */
        std::uint64_t ClientReadCalls{0};
        /** @brief 客户端载体写调用数；汇总时累加。 */
        std::uint64_t ClientWriteCalls{0};
        /** @brief 服务端载体读调用数；汇总时累加。 */
        std::uint64_t ServerReadCalls{0};
        /** @brief 服务端载体写调用数；汇总时累加。 */
        std::uint64_t ServerWriteCalls{0};
        /** @brief 客户端完成且状态、清理和回显校验均成功。 */
        bool ClientSucceeded{false};
        /** @brief 服务端运行及关闭、排空结果被判为成功。 */
        bool ServerSucceeded{false};
        /** @brief 客户端成功且服务端遇到指定 TLS 流错误时为真。 */
        bool ServerRunBenign{false};
        /** @brief 本样本或任一汇总样本是否触发超时。 */
        bool TimedOut{false};
        /** @brief 协商到的 TLS 版本；汇总保留首个非空值。 */
        std::string TlsVersion;
        /** @brief 协商到的 TLS 密码套件；汇总保留首个非空值。 */
        std::string TlsCipher;
        /** @brief 客户端终止错误文本；汇总保留首个非空值。 */
        std::string ClientTerminalError;
        /** @brief 客户端关闭错误文本；汇总保留首个非空值。 */
        std::string ClientCloseError;
        /** @brief 客户端排空错误文本；汇总保留首个非空值。 */
        std::string ClientDrainError;
        /** @brief 服务端运行错误或异常文本；汇总保留首个非空值。 */
        std::string ServerError;
        /** @brief 服务端关闭错误文本；汇总保留首个非空值。 */
        std::string ServerCloseError;
        /** @brief 服务端排空错误文本；汇总保留首个非空值。 */
        std::string ServerDrainError;
        /** @brief 场景异常文本；汇总保留首个非空值。 */
        std::string Exception;
        /** @brief 各测量样本的墙钟秒数。 */
        std::vector<double> SampleWallSeconds;
        /** @brief 各测量样本使用的本地端口。 */
        std::vector<std::uint16_t> SampleLocalPorts;
        /** @brief 本样本的本地端口；汇总取样本列表首项或零。 */
        std::uint16_t LocalPort{0};
        /** @brief 运行基准时记录的进程亲和掩码。 */
        std::uint64_t AffinityMask{0};
        /** @brief 运行基准的进程标识。 */
        std::uint32_t ProcessId{0};
    };

    /** @brief 指定 socket 采样的请求量、亲和掩码和进程标识。 */
    struct SocketSampleInput final
    {
        /** @brief 本轮请求负载的字节数。 */
        std::size_t RequestBytes{0};
        /** @brief 写入结果的进程亲和掩码。 */
        std::uint64_t AffinityMask{0};
        /** @brief 写入结果的进程标识。 */
        std::uint32_t ProcessId{0};
    };

    /**
     * @brief 将领域失败和可选原生错误格式化为诊断文本。
     * @param Failure 待格式化的领域失败。
     * @return 成功返回空文本，否则返回领域码、原生类别和值。
     */
    [[nodiscard]] inline auto FailureText(const Prism::Fault::Failure Failure)
        -> std::string
    {
        if (!Failure.Failed())
        {
            return {};
        }
        const auto Description = Prism::Fault::Describe(Failure.Code);
        auto Native = Failure.Native;
        if (!Native)
        {
            Native = Prism::Fault::ToNative(Failure);
        }
        return std::string(Description) + ":" + Native.category().name() + ":" +
            std::to_string(Native.value());
    }

    /**
     * @brief 将捕获的异常转换为诊断文本。
     * @param Failure 待转换的异常指针。
     * @return 无异常时返回空文本，否则返回标准异常文本或固定兜底文本。
     */
    [[nodiscard]] inline auto ExceptionText(const std::exception_ptr& Failure)
        -> std::string
    {
        if (!Failure)
        {
            return {};
        }
        try
        {
            std::rethrow_exception(Failure);
        }
        catch (const std::exception& Error)
        {
            return Error.what();
        }
        catch (...)
        {
            return "unknown exception";
        }
    }
} // namespace
