/**
 * @file Failure.hpp
 * @brief TLS 传输 协议错误映射声明。
 */
#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Runtime/Recognition/Candidate/Candidate.hpp>

#include <boost/asio/awaitable.hpp>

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
    auto SetTransportFailure(Prism::Recognition::TransportAcceptResult& Result,
        const Prism::Fault::Failure& Failure)
        -> void;

    /**
     * @brief 尝试为被拒绝的载体准备准入 owner 并退休输入。
     * @param Inbound 按值接收的载体共享 owner，可以为空。
     * @param Cause 按值接收的拒绝原因。
     * @return 等待后返回退休尝试的失败值；载体为空或准备失败时返回原拒绝原因。
     * @note 返回原原因不证明物理关闭完成；准备失败时由底层 owner 接管未完成清理。
     */
    [[nodiscard]] auto RetireTransportInput(Prism::SharedIoTransport Inbound, Prism::Fault::Failure Cause)
        -> boost::asio::awaitable<Prism::Fault::Failure>;

    /**
     * @brief 将协议完整失败原样映射到 Recognition owner 结果。
     * @param[in,out] Result 接收领域码和原生错误的接入结果。
     * @param Failure 同步借用的失败值。
     */
    auto SetTrusttunnelFailure(Prism::Recognition::TransportAcceptResult& Result,
        const Prism::Fault::Failure& Failure)
        -> void;
} // namespace Prism::Composition::Recognition::Detail
