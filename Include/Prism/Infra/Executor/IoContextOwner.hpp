/**
 * @file IoContextOwner.hpp
 * @brief 可独立保留的 executor context 与 PMR owner，不包含运行时服务、绑定或任务。
 */
#pragma once
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/FatalState.hpp>
#include <Prism/Infra/Memory/Pool/Idle.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/execution/context.hpp>
#include <boost/asio/execution_context.hpp>
#include <boost/asio/io_context.hpp>

#include <exception>
#include <memory>
#include <memory_resource>

namespace Prism::Executor
{
    namespace Net = boost::asio;
    class IoContextOwner;

    /** @brief 绑定到真实 execution_context 的生命周期关联；无协议查找、调度或强反向引用。 */
    class ContextOwnership final : public Net::execution_context::service
    {
    public:
        /** @brief Asio 服务类型标识。 */
        inline static Net::execution_context::id id;
        /**
         * @brief 创建上下文关联服务。
         * @param Context 所属执行上下文。
         */
        explicit ContextOwnership(Net::execution_context& Context);
        /** @brief 关联 owner 的弱引用。 */
        std::weak_ptr<IoContextOwner> Owner;
        /** @brief 关联关闭存储的弱引用。 */
        std::weak_ptr<CloseStore> Storage;

    private:
        /** @brief 上下文关闭时清除弱引用。 */
        auto shutdown()
            -> void override;
    };

    /**
     * @brief 独立保留执行上下文与内存池。
     * @details 使用该上下文或内存池的对象须先释放。
     */
    class IoContextOwner final
    {
    public:
        /** @brief 创建内存池和上下文，并绑定异常源；不登记 ContextOwnership 服务。 */
        IoContextOwner();

        /**
         * @brief 创建独立上下文和内存池，并关联关闭存储。
         * @param Storage 关联的关闭存储；上下文服务只保留弱引用。
         * @return 创建的共享 owner；创建失败时抛出异常。
         */
        [[nodiscard]] static auto Create(std::shared_ptr<CloseStore> Storage = CloseStore::ProcessStorage())
            -> std::shared_ptr<IoContextOwner>;

        /**
         * @brief 按执行器查找关联的 owner。
         * @param Executor 待查询的执行器；外部上下文须由调用者保活至 Drain。
         * @return 关联的 owner；未关联或已失效时返回空指针。
         */
        [[nodiscard]] static auto Find(const Net::any_io_executor& Executor)
            -> std::shared_ptr<IoContextOwner>;

        /**
         * @brief 获取上下文关联的关闭存储。
         * @param Executor 待查询的执行器。
         * @return 关联存储的共享 owner；未关联或已失效时返回进程终态存储。
         */
        [[nodiscard]] static auto Storage(const Net::any_io_executor& Executor)
            -> std::shared_ptr<CloseStore>;

        /**
         * @brief 检查上下文是否尚未停止。
         * @return 未停止时返回 true，否则返回 false；true 不表示已有线程驱动上下文。
         */
        [[nodiscard]] auto CanDispatch() const noexcept
            -> bool
        {
            return !Io.stopped();
        }

        /** @brief 供上下文关联资源使用的内存池。 */
        Prism::Memory::IdlePool Pool;
        /** @brief 拥有的异步执行上下文。 */
        Net::io_context Io;
        /** @brief 与上下文绑定的异常源。 */
        std::shared_ptr<FatalState> Fatal;
    };
} // namespace Prism::Executor

namespace Prism::Executor
{
    /**
     * @brief 在线程或进程入口绑定上下文并驱动 run。
     * @param Context 须由调用者保活至真实资源退出的上下文。
     * @return 首个原始异常；没有异常时返回空 exception_ptr。
     * @details 异常后未退休资源仍由关闭存储保留。
     * @note 绑定异常状态时发生的异常不在 run 的捕获范围内，会直接传播。
     */
    [[nodiscard]] auto RunContext(boost::asio::io_context& Context)
        -> std::exception_ptr;
} // namespace Prism::Executor
