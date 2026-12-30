/**
 * @file NetDialTypes.hpp
 * @brief 拨号性能方案、参数和测量结果。
 */
#pragma once

#include <Prism/Network/Dialer/Dialer.hpp>
#include <Prism/Network/Dialer/Egress.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Dial = Prism::Network::Dialer;
    namespace Network = Prism::Network;
    using Tcp = Net::ip::tcp;

    /** @brief 指定连接延迟基准使用的拨号方案。 */
    enum class Arm
    {
        /** @brief 直接使用 TCP socket 异步连接。 */
        Raw,
        /** @brief 使用 Dialer 连接并记录底层连接耗时。 */
        Dialer,
        /** @brief 通过流出口连接并退休载体。 */
        StreamEgress,
        /** @brief 拨号后发送短请求、读取回显并关闭。 */
        ShortRequest,
    };

    /** @brief 汇总拨号方案的耗时、进程 CPU 和内存指标。 */
    struct ArmMetric final
    {
        /** @brief 本次测量采用的方案。 */
        Arm ArmValue{Arm::Raw};
        /** @brief 各测量样本耗时，单位毫秒；短请求包含回显与关闭。 */
        std::vector<double> TotalMs;
        /** @brief Dialer 底层 socket 连接的测量样本毫秒数。 */
        std::vector<double> KernelMs;
        /** @brief 进程 CPU 时间差，单位毫秒；测量区间包含预热。 */
        double CpuMs{0.0};
        /** @brief 测量区间的进程 CPU 周期数差。 */
        std::uint64_t CpuCycles{0};
        /** @brief 结束时读取的进程峰值内存指标，字节数。 */
        std::uint64_t PeakPrivateBytes{0};
    };

    /** @brief 指定短请求客户端参数；借用对象须保持至客户端协程退出。 */
    struct ShortRequestClientRequest final
    {
        /** @brief 借用的客户端拨号器。 */
        Dial::Dialer& Value;
        /** @brief 借用的目标地址。 */
        const Network::Target& Target;
        /** @brief 借用的服务端监听器；完成或连接失败时关闭。 */
        Tcp::acceptor& Acceptor;
        /** @brief 借用的样本容器，接收非预热请求耗时。 */
        std::vector<double>& Samples;
    };

    /** @brief 指定跨执行器拨号基准使用的执行方案。 */
    enum class CrossArm
    {
        /** @brief 在工作执行器上创建流出口。 */
        SameEgress,
        /** @brief 在控制执行器上创建共享流出口。 */
        SharedEgress,
        /** @brief 在控制执行器拨号并将 socket 转移到工作执行器。 */
        ManualTransfer,
    };

    /** @brief 汇总跨执行器拨号和回显的耗时与结果。 */
    struct CrossMetric final
    {
        /** @brief 本次跨执行器测量采用的方案。 */
        CrossArm ArmValue{CrossArm::SameEgress};
        /** @brief 各非预热样本从开始到取得传输的毫秒数，不含后续回显。 */
        std::vector<double> TotalMs;
        /** @brief 各非预热样本的控制执行器拨号毫秒数；非手工转移方案为零。 */
        std::vector<double> ControlDialMs;
        /** @brief 手工转移方案中总等待扣除控制拨号后的毫秒数；其他方案为零。 */
        std::vector<double> ExecutorHopMs;
        /** @brief 手工 socket 转移耗时的毫秒数；其他方案为零。 */
        std::vector<double> TransferMs;
        /** @brief 包含预热在内的成功回显次数。 */
        std::size_t Echoed{0};
        /** @brief 服务端记录的失败次数。 */
        std::size_t ServerFailures{0};
    };

    /** @brief 指定跨执行器客户端参数；借用的计数器须保持至协程退出。 */
    struct CrossClientRequest final
    {
        /** @brief 跨执行器拨号方案。 */
        CrossArm ArmValue{CrossArm::SameEgress};
        /** @brief 按值持有的目标地址。 */
        Network::Target Target;
        /** @brief 控制侧拨号或出口使用的执行器。 */
        Net::any_io_executor Control;
        /** @brief 运行客户端并接收转移 socket 的执行器。 */
        Net::any_io_executor Worker;
        /** @brief 借用的计数器，用于累计成功回显次数。 */
        std::atomic<std::size_t>& Echoed;
    };

    /** @brief 保存一次进程 CPU 时间、周期和私有内存指标。 */
    struct ProcessCost final
    {
        /** @brief 进程内核与用户 CPU 时间之和，单位为 100 纳秒。 */
        std::uint64_t Cpu100Nanoseconds{0};
        /** @brief 进程累计 CPU 周期数；查询不可用时为零。 */
        std::uint64_t CpuCycles{0};
        /** @brief Windows 的 PeakPagefileUsage 字节值；查询不可用时为零。 */
        std::uint64_t PeakPrivateBytes{0};
    };
} // namespace
