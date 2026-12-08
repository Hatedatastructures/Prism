/**
 * @file WorkerMemory.hpp
 * @brief 将 worker PMR 跟踪器绑定到其 execution_context 生命周期。
 */
#pragma once

#include <Prism/Infra/Memory/Pool/TrackedResource.hpp>

#include <boost/asio/execution_context.hpp>

namespace Prism::Executor
{
    class IoContextOwner;
} // namespace Prism::Executor

namespace Prism::Resource
{
    namespace Net = boost::asio;

    /**
     * @brief 为 worker 的 PMR 跟踪器提供与 io_context 同步的生命周期。
     * @details 跟踪器由执行上下文保活。
     */
    class WorkerMemory final : public Net::execution_context::service
    {
    public:
        /** @brief Asio 服务注册使用的类型标识。 */
        inline static Net::execution_context::id id;

        /**
         * @brief 创建绑定指定上下文的内存跟踪服务。
         * @param Context 服务所属的执行上下文。
         * @param Upstream 借用的上游资源，须比跟踪器活得更久。
         */
        WorkerMemory(Net::execution_context& Context, Prism::Memory::ResourcePointer Upstream);

        /**
         * @brief 获取 PMR 跟踪器。
         * @return 由所属执行上下文保活的跟踪器引用。
         */
        [[nodiscard]] auto Tracker() noexcept
            -> Prism::Memory::TrackedResource&
        {
            return Tracker_;
        }

        /**
         * @brief 获取跟踪器的计数。
         * @return 按值返回的 PMR 分配快照。
         */
        [[nodiscard]] auto Snapshot() const noexcept
            -> Prism::Memory::AllocStats
        {
            return Tracker_.Snapshot();
        }

    private:
        friend struct WorkerResource;
        /**
         * @brief 把 PMR 跟踪服务绑定到 IoContextOwner 的执行上下文。
         * @param Owner 拥有执行上下文及上游池的对象。
         * @return 由执行上下文拥有的服务指针。
         */
        [[nodiscard]] static auto Attach(Prism::Executor::IoContextOwner& Owner)
            -> WorkerMemory*;

        /** @brief 实现 Asio 执行上下文的关闭钩子。 */
        auto shutdown()
            -> void override;

        /** @brief 借用上游资源的 PMR 请求跟踪器。 */
        Prism::Memory::TrackedResource Tracker_;
    };
} // namespace Prism::Resource
