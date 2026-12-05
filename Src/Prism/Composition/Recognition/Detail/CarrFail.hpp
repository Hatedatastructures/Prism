/** @file CarrFail.hpp @brief TLS carrier 协议错误映射声明。 */
#pragma once

#include <boost/asio/awaitable.hpp>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Runtime/Recognition/Candidate.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Composition::Recognition::Detail
{

    /**
     * @brief 将载体协议错误转换为领域失败并保留原生值。
     * @param Value 协议错误值。
     * @return None 返回成功值；其他错误返回映射后的领域码与原生 category/value。
     */
    [[nodiscard]] auto FailureFromProtocolError(Prism::Error Value) noexcept
        -> Prism::Fault::Failure;

    /**
     * @brief 将领域失败和原生错误写入载体接入结果。
     * @param Result 调用期间借用并更新的接入结果。
     * @param Failure 调用期间借用的失败值。
     */
    auto SetCarrierFailure(Prism::Recognition::CarrierAcceptResult& Result,
                           const Prism::Fault::Failure& Failure)
        -> void;

    /**
     * @brief 尝试为被拒绝的载体准备准入 owner 并退休输入。
     * @param Inbound 按值接收的载体共享 owner，可以为空。
     * @param Cause 按值接收的拒绝原因。
     * @return 等待后返回退休尝试的失败值；载体为空或准备失败时返回原拒绝原因。
     * @note 返回原原因不证明物理关闭完成；准备失败时由底层 owner 接管未完成清理。
     */
    [[nodiscard]] auto RetireCarrierInput(Prism::SharedIoCarrier Inbound, Prism::Fault::Failure Cause)
        -> boost::asio::awaitable<Prism::Fault::Failure>;

} // namespace Prism::Composition::Recognition::Detail
