/**
 * @file WsBulkResult.hpp
 * @brief WebSocket 批量传输的计数与测量结果。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <cstddef>
#include <exception>
#include <string>

#include "../Tls/WsBulkAlloc.hpp"

namespace
{
    /** @brief WebSocket 批量测量的分配统计命名空间。 */
    namespace Allocation = Prism::Tests::WsBulkPerf;

    /** @brief 累计载体读写和半关闭次数及请求缓冲长度。 */
    struct IoCounters final
    {
        /** @brief 下层载体读调用数。 */
        std::size_t ReadCalls{0};
        /** @brief 下层载体写调用数。 */
        std::size_t WriteCalls{0};
        /** @brief 下层载体写半关闭调用数。 */
        std::size_t ShutdownCalls{0};
        /** @brief 读调用传入缓冲区长度之和，并非实际读得字节数。 */
        std::size_t ReadBytes{0};
        /** @brief 写调用传入缓冲区长度之和，并非实际写出字节数。 */
        std::size_t WriteBytes{0};

        /** @brief 将全部计数恢复为零。 */
        auto Reset() noexcept
            -> void
        {
            *this = {};
        }
    };

    /** @brief 汇总 WebSocket 批量回显的正确性、资源和性能结果。 */
    struct BulkResult final
    {
        /** @brief 客户端测量及返回数据、计数和错误检查是否成功。 */
        bool ClientCorrect{false};
        /** @brief 服务端回显及计数和错误检查是否成功。 */
        bool ServerCorrect{false};
        /** @brief 客户端连接关闭并排空是否成功。 */
        bool ClientRetired{false};
        /** @brief 服务端连接关闭并排空是否成功。 */
        bool ServerRetired{false};
        /** @brief 测量阶段预期处理的帧数。 */
        std::size_t Frames{0};
        /** @brief 客户端测量阶段完成的帧写入数。 */
        std::size_t ClientWrites{0};
        /** @brief 客户端测量阶段完成的帧读取数。 */
        std::size_t ClientReads{0};
        /** @brief 服务端预热和测量阶段完成的帧读取数。 */
        std::size_t ServerReads{0};
        /** @brief 服务端预热和测量阶段完成的帧写入数。 */
        std::size_t ServerWrites{0};
        /** @brief 客户端测量循环的墙钟秒数。 */
        double WallSeconds{0.0};
        /** @brief 按单向测量负载和墙钟秒数计算的 MiB/s。 */
        double ThroughputMiBPerSecond{0.0};
        /** @brief 测量循环消耗的进程 CPU 秒数。 */
        double CpuSeconds{0.0};
        /** @brief 每 GiB 单向测量负载对应的 CPU 秒数。 */
        double CpuSecondsPerGiB{0.0};
        /** @brief 单帧写入及回读耗时的第 50 百分位，单位毫秒。 */
        double LatencyP50Ms{0.0};
        /** @brief 单帧写入及回读耗时的第 95 百分位，单位毫秒。 */
        double LatencyP95Ms{0.0};
        /** @brief 单帧写入及回读耗时的第 99 百分位，单位毫秒。 */
        double LatencyP99Ms{0.0};
        /** @brief 客户端下层载体计数快照。 */
        IoCounters ClientLower;
        /** @brief 服务端下层载体计数快照。 */
        IoCounters ServerLower;
        /** @brief 测量分配窗口结束时的快照。 */
        Allocation::AllocationSnapshot Allocations;
        /** @brief 客户端载体协商到的 TLS 版本。 */
        std::string TlsVersion;
        /** @brief 客户端载体协商到的 TLS 密码套件。 */
        std::string TlsCipher;
        /** @brief 客户端最后记录的运行阶段。 */
        std::string ClientStage{"setup"};
        /** @brief 服务端最后记录的运行阶段。 */
        std::string ServerStage{"setup"};
        /** @brief 客户端操作记录的错误。 */
        Prism::Fault::Failure ClientFailure;
        /** @brief 服务端操作记录的错误。 */
        Prism::Fault::Failure ServerFailure;
        /** @brief 服务端协程完成回调收到的异常。 */
        std::exception_ptr Exception;
    };
} // namespace
