/**
 * @file TopoData.hpp
 * @brief Mux 拓扑通道与场景的测量结果。
 */
#pragma once

#include <Prism/Protocols/Multiplex/Session/TopoEgress.hpp>

#include <cstddef>
#include <optional>
#include <string>
#include <vector>

namespace Prism::Testing::MuxRealRoot
{
    /** @brief 保存一条拓扑通道的路径、CPU、场景和关闭观测。 */
    struct TopologyLaneMetric final
    {
        /** @brief 该通道的出口路径观测快照。 */
        EgressPathSnapshot Path;
        /** @brief 测量窗口内该通道线程的 CPU 时间差。 */
        ThreadCpuTime Cpu;
        /** @brief 该通道收集到的真实场景结果。 */
        RealScenarioResult Scenario;
        /** @brief 通道线程 join 结果中的异常文本。 */
        std::string ThreadFailure;
        /** @brief 回收后通道关闭存储中仍待处理的数量。 */
        std::size_t StoragePending{0};
        /** @brief 回收后通道关闭存储是否已封存。 */
        bool StorageSealed{false};
    };

    /** @brief 汇总一次真实根出口拓扑场景的资源、线程和测量结果。 */
    struct TopologyCaseResult final
    {
        /** @brief 从首个通道场景读取的根传输模式。 */
        RealRootMode Mode{RealRootMode::Smux};
        /** @brief 本次场景选用的出口拓扑方案。 */
        EgressTopologyArm Arm{EgressTopologyArm::SharedControl};
        /** @brief 本次场景请求的通道数。 */
        std::size_t Lanes{0};
        /** @brief 场景所属测量轮次。 */
        std::size_t Round{0};
        /** @brief 输出和诊断使用的测量阶段名称。 */
        std::string Phase;
        /** @brief 就绪等待完成且准备未失败时为真。 */
        bool Prepared{false};
        /** @brief 通道建立或就绪条件失败时为真。 */
        bool SetupFailed{false};
        /** @brief 就绪或场景完成等待超过截止时为真。 */
        bool DeadlineExceeded{false};
        /** @brief 采样器准备或工作状态报告失败时为真。 */
        bool SamplerFailed{false};
        /** @brief 线程创建、绑核或回收报告失败时为真。 */
        bool ThreadFailed{false};
        /** @brief 就绪等待结束时观察到的通道数。 */
        std::size_t ReadyLanes{0};
        /** @brief 准备通道时记录的失败说明。 */
        std::string SetupFailure;
        /** @brief 各通道场景报告的字节数之和。 */
        std::size_t Bytes{0};
        /** @brief 放行、等待和截止处理的墙钟秒数，不含后续线程回收。 */
        double Seconds{0.0};
        /** @brief 测量窗口内控制线程的 CPU 时间差。 */
        ThreadCpuTime ControlCpu;
        /** @brief 测量窗口内采样线程的 CPU 时间差。 */
        ThreadCpuTime SamplerCpu;
        /** @brief 测量窗口前的进程资源快照；采集失败时为空。 */
        std::optional<RealProcessMetrics> Before;
        /** @brief 测量窗口后的进程资源快照；采集失败时为空。 */
        std::optional<RealProcessMetrics> After;
        /** @brief 测量分配窗口中的普通分配调用数。 */
        std::size_t OrdinaryCalls{0};
        /** @brief 测量分配窗口中的普通分配请求字节数。 */
        std::size_t OrdinaryBytes{0};
        /** @brief 测量分配窗口中的对齐分配调用数。 */
        std::size_t AlignedCalls{0};
        /** @brief 测量分配窗口中的对齐分配请求字节数。 */
        std::size_t AlignedBytes{0};
        /** @brief 场景开始前进程关闭存储的待处理数量。 */
        std::size_t ClosingPendingBefore{0};
        /** @brief 回收线程后进程关闭存储的待处理数量。 */
        std::size_t ClosingPendingAfter{0};
        /** @brief 控制线程回收后其关闭存储的待处理数量。 */
        std::size_t ControlStoragePending{0};
        /** @brief 控制线程回收后其关闭存储是否封存。 */
        bool ControlStorageSealed{false};
        /** @brief 场景资源计划指定的核心列表。 */
        std::vector<TopologyCore> Cores;
        /** @brief 回收各通道线程后收集的指标。 */
        std::vector<TopologyLaneMetric> LaneMetrics;
    };
} // namespace Prism::Testing::MuxRealRoot
