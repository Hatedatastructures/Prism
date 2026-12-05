/** @file Child.hpp @brief Mux root 子流生命周期操作的窄接口。 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>

#include <boost/asio/awaitable.hpp>

#include <memory>

namespace Prism::Mux::Detail
{

    struct RootState;
    struct ChildState;

    /** @brief root 关闭后 retained child 的真实关闭与 Activity 排空结果。 */
    struct RetainedChildDrainReceipt final
    {
        /** @brief 保留的子流资源是否均已退休。 */
        bool Retired{true};
        /** @brief 排空期间保留的首个实质失败。 */
        Prism::Fault::Failure Failure;
    };

    /**
     * @brief 登记并启动单个子流的生命周期任务。
     * @param Root 非空的根状态。
     * @param Child 非空的子流状态。
     * @param DeferStart 为 true 时等待调用方在目录提交后放行数据面。
     * @return 任务已提交且目录登记未失败时返回 true，否则返回 false。
     * @note 返回 true 不代表子流已经准入或任务已经结束。
     */
    auto StartChild(
        std::shared_ptr<RootState> Root,
        std::shared_ptr<ChildState> Child,
        bool DeferStart = false)
        -> bool;

    /**
     * @brief 尝试向已登记子流发送数据面放行信号。
     * @param Child 待放行的子流；为空或没有等待门时不执行操作。
     */
    auto OpenChildStart(const std::shared_ptr<ChildState> &Child) noexcept
        -> void;

    /**
     * @brief 在根引擎退休后排空保留的子流。
     * @param Root 非空的根状态共享句柄，须保持有效至协程结束。
     * @param EngineRetired 根引擎是否已退休。
     * @return 等待排空尝试结束，返回退休状态及失败原因。
     */
    auto DrainRetainedChildren(
        const std::shared_ptr<RootState> &Root,
        bool EngineRetired)
        -> boost::asio::awaitable<RetainedChildDrainReceipt>;

    /**
     * @brief 合并子流排空失败，并优先保留非取消错误。
     * @param[in,out] Primary 已记录的失败，可被首个非取消错误替换。
     * @param Next 待合并的失败；成功值会被忽略。
     */
    auto PreserveChildDrainFailure(
        Prism::Fault::Failure &Primary,
        const Prism::Fault::Failure &Next) noexcept
        -> void;

}
