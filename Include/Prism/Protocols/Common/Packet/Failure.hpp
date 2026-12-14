/**
 * @file Failure.hpp
 * @brief 包 pump 与退休 owner 共有的原生异常投影。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/system/error_code.hpp>

#include <exception>
#include <expected>
#include <optional>
#include <utility>

namespace Prism::Protocols
{
    /**
     * @brief 合并包操作的失败原因并转换异常。
     * @details 只投影错误，不负责关闭资源。
     */
    class DatagramFailure final
    {
    public:
        /**
         * @brief 保留已存结果，并用后续失败补全原生错误。
         * @param[in,out] First 已存结果；为空时接收首个失败，否则保留原有错误码。
         * @param Next 待合并的结果，成功结果会被忽略。
         */
        static auto Preserve(std::optional<Prism::Fault::Failure>& First, Prism::Fault::Failure Next) noexcept
            -> void;

        /**
         * @brief 判断错误是否属于可被确定性终态覆盖的瞬时生命周期失败。
         * @param Failure 待判断的错误。
         * @return 为 Canceled、WouldBlock 或 Blocked 时返回 true。
         */
        [[nodiscard]] static auto IsRetryableLifecycle(Prism::Fault::Failure Failure) noexcept
            -> bool;

        /**
         * @brief 在保留既有主错误的同时用更确定的次要失败覆盖瞬时错误。
         * @param[in,out] Primary 主结果。
         * @param Secondary 待合入的次要失败；成功时忽略。
         */
        static auto PreservePrimary(std::expected<void, Prism::Fault::Failure>& Primary,
            Prism::Fault::Failure Secondary) noexcept
            -> void;

        /**
         * @brief 识别包载体表示对端关闭的终态。
         * @param Failure 待检查的失败信息。
         * @return 分类为 IoError 且原生错误为 BrokenPipe 时返回 true。
         */
        [[nodiscard]] static auto IsPeerClose(Prism::Fault::Failure Failure) noexcept
            -> bool;

        /**
         * @brief 判断未使用的数据报通道能否跳过流量终态。
         * @param Failure 通道关闭时的原始结果。
         * @return 正常结束、取消或对端关闭时返回 true。
         * @details 调用者须先确认未收发或丢弃数据报。
         */
        [[nodiscard]] static auto IsIdleClose(Prism::Fault::Failure Failure) noexcept
            -> bool;

        /**
         * @brief 将包操作中的异常转换为失败结果。
         * @param Exception 待转换的异常，可以为空。
         * @return 系统异常返回对应错误；内存不足返回 ResourceUnavailable；其余返回 IoError。
         */
        [[nodiscard]] static auto FromException(std::exception_ptr Exception) noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 非阻塞触发单值信号通道，异常时转换失败并尽力关闭通道。
         * @tparam SignalChannel 具备 try_send 与 close 的通道类型。
         * @param Value 待唤醒的信号通道。
         * @return 发送未抛异常返回成功，否则返回转换后的失败结果。
         */
        template <typename SignalChannel>
        [[nodiscard]] static auto NotifySignal(SignalChannel& Value) noexcept
            -> Prism::Fault::Failure
        {
            try
            {
                (void)Value.try_send(boost::system::error_code{});
                return {};
            }
            catch (...)
            {
                const auto Failure = FromException(std::current_exception());
                try
                {
                    Value.close();
                }
                catch (...)
                {
                }
                return Failure;
            }
        }
    };
} // namespace Prism::Protocols
