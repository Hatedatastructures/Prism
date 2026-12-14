/**
 * @file Process.hpp
 * @brief Prism 进程资源及 worker 集合的所有者。
 * @details 析构请求停止，不等待 worker 排空。
 */

#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Memory/Pool/Models.hpp>
#include <Prism/Infra/Resource/Process.hpp>
#include <Prism/Network/Dns/Config.hpp>
#include <Prism/Runtime/Control/GenerationPublish.hpp>
#include <Prism/Runtime/Session/Trace/Model.hpp>
#include <Prism/Runtime/Worker.hpp>

#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <cstddef>
#include <expected>
#include <memory>
#include <utility>
#include <vector>

namespace Prism::Runtime
{

    namespace Net = boost::asio;
    class WorkGroup;

    /** @brief 拥有进程级运行资源和工作线程组。 */
    class Process final
    {
    public:
        /** @brief 配置进程标识、工作线程和共享运行资源。 */
        struct Options final
        {
            /** @brief 进程标识。 */
            Prism::ProcessId Id{};
            /** @brief 未提供已发布代次时使用的初始标识。 */
            Prism::GenerationId Generation{};
            /** @brief 请求创建的工作线程数。 */
            std::size_t WorkerCount{1};
            /** @brief 每个工作线程的邮箱容量。 */
            std::size_t MailboxCapacity{64};
            /** @brief 工作线程拨号服务使用的 DNS 配置。 */
            Prism::Network::Dns::Config Dns{};
            /** @brief 可选的共享代次发布器。 */
            std::shared_ptr<GenPublish> Publication;
            /** @brief 进程共享字节池的配置。 */
            Prism::Memory::BytePoolOptions Bytes{};
            /** @brief 可选的进程终态关闭资源存储。 */
            std::shared_ptr<Prism::Executor::CloseStore> Storage;
            /** @brief 出站目标 IP 地址访问策略。 */
            Prism::Network::OutboundPolicy Outbound{Prism::Network::OutboundPolicy::AllowAll};
            /** @brief 是否允许使用 IPv6 拨号候选。 */
            bool EnableIpv6{true};
        };

        /** @brief 使用默认选项创建进程资源和工作线程组。 */
        Process();

        /**
         * @brief 使用指定选项创建进程资源和工作线程组。
         * @param Value 按值接收的进程配置。
         */
        explicit Process(Options Value);

        /** @brief 请求停止工作线程，不等待正常排空。 */
        ~Process() noexcept;

        /**
         * @brief 禁止复制进程 owner。
         * @param 1 被禁止复制的进程。
         */
        Process(const Process&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的进程。
         * @return 此操作已禁用。
         */
        auto operator=(const Process&) -> Process& = delete;

        /**
         * @brief 禁止移动进程 owner。
         * @param 1 被禁止移动的进程。
         */
        Process(Process&&) = delete;

        /**
         * @brief 禁止移动赋值。
         * @param 1 被禁止移动的进程。
         * @return 此操作已禁用。
         */
        auto operator=(Process&&) -> Process& = delete;

        /**
         * @brief 查询固定进程标识。
         * @return 进程资源保存的标识。
         */
        [[nodiscard]] auto Id() const noexcept
            -> Prism::ProcessId
        {
            return Resources_.Id;
        }

        /**
         * @brief 查询当前发布代次。
         * @return 工作线程组的当前代次；没有线程组时返回初始代次。
         */
        [[nodiscard]] auto Generation() const noexcept
            -> Prism::GenerationId;

        /**
         * @brief 查询进程是否尚未请求停止。
         * @return 尚未请求停止时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRunning() const noexcept
            -> bool
        {
            return !Resources_.IsStopping();
        }

        /**
         * @brief 借用工作线程组。
         * @return 线程组引用，有效期不超过本进程。
         */
        [[nodiscard]] auto Workers() noexcept
            -> WorkGroup&;

        /**
         * @brief 借用只读工作线程组。
         * @return 线程组引用，有效期不超过本进程。
         */
        [[nodiscard]] auto Workers() const noexcept
            -> const WorkGroup&;

        /**
         * @brief 借用进程运行资源。
         * @return 资源引用，有效期不超过本进程。
         */
        [[nodiscard]] auto Resources() noexcept
            -> Prism::Resource::ProcessResource&
        {
            return Resources_;
        }

        /**
         * @brief 借用只读进程运行资源。
         * @return 资源引用，有效期不超过本进程。
         */
        [[nodiscard]] auto Resources() const noexcept
            -> const Prism::Resource::ProcessResource&
        {
            return Resources_;
        }

        /** @brief 同步停止 worker context；不声称执行 Drain，保留既有 fatal/最终关闭责任。 */
        auto Stop() noexcept
            -> void;

        /**
         * @brief 等待 worker 根任务取消、排空和退休。
         * @param Deadline 排空与资源收口共用的单调时钟截止时间。
         * @return 等待结束后返回线程组排空结果；已有排空进行且尚未完成时返回 WouldBlock，
         *         超时或其他失败返回相应首因。失败时未退休资源的 owner 继续保留。
         * @details 等待期间须保持 Process 存活。
         * @note 等待期间屏蔽协程取消。调用前关闭并排空 listener、session 和 transport；
         *       成功后仍须 Stop 并 join worker 线程。
         */
        [[nodiscard]] auto ShutdownWorkers(std::chrono::steady_clock::time_point Deadline)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 复制当前 worker 的状态快照。
         * @return 各 worker 的值快照；没有 worker 集合时返回空列表。
         */
        [[nodiscard]] auto Snapshot() const
            -> std::vector<WorkerSnapshot>;

        /**
         * @brief 按值查询当前 Process 的有界 Session 生命周期轨迹。
         * @param QueryValue 同步借用的会话轨迹查询。
         * @return worker 轨迹的合并值快照；没有 worker 集合时返回仅含进程身份的空快照。
         */
        [[nodiscard]] auto QuerySessionTrace(const SessionTraceQuery& QueryValue) const
            -> SessionTraceSnapshot;

    private:
        /** @brief 进程身份、停止状态和共享资源。 */
        Prism::Resource::ProcessResource Resources_;
        /** @brief 进程独占持有的工作线程组。 */
        std::unique_ptr<WorkGroup> WorkerGroup_;
    };

} // namespace Prism::Runtime
