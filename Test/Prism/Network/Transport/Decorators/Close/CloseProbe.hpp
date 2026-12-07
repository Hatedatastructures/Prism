/** @file CloseProbe.hpp @brief 关闭回执的状态与测试载体。 */
#pragma once

#include <Prism/Contracts/Io/CloseAck.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/any_io_executor.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace
{
    namespace Net = boost::asio;

    /** @brief 指定测试载体首次关闭时的结果。 */
    enum class CloseAction : std::uint8_t
    {
        /** @brief 首次关闭动作成功。 */
        Succeed,

        /** @brief 首次关闭动作返回指定故障。 */
        ReturnFailure,

        /** @brief 首次关闭动作抛出异常。 */
        Throw
    };

    /** @brief 保存注入的关闭动作、错误和调用计数。 */
    struct CloseActionState final
    {
        /** @brief 首次关闭时采用的动作。 */
        CloseAction First{CloseAction::Succeed};

        /** @brief 首次关闭需要返回的故障。 */
        Prism::Fault::Failure Failure{
            Prism::Fault::FromNative(std::make_error_code(std::errc::connection_reset))};

        /** @brief 已调用的关闭动作次数。 */
        std::atomic<std::size_t> Calls{0};

        /** @brief 成功关闭动作执行前载体是否仍打开。 */
        std::atomic<bool> Open{true};
    };

    /** @brief 按测试状态执行关闭并提供关闭回执。 */
    class CloseProbe final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 创建使用指定关闭状态的载体替身。
         * @param Executor 用于投递操作结果的执行器。
         * @param State 非空的关闭动作状态，由替身共享持有。
         */
        CloseProbe(Net::any_io_executor Executor, std::shared_ptr<CloseActionState> State)
            : Prism::IoTransport(Executor), Executor_(std::move(Executor)), State_(std::move(State))
        {
        }

        /**
         * @brief 获取替身的执行器。
         * @return 构造时绑定的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        /**
         * @brief 获取关闭回执的共享句柄。
         * @return 本载体的关闭控制状态。
         */
        [[nodiscard]] auto Receipt() const
            -> std::shared_ptr<Prism::Contract::TransportCloseAck>
        {
            return CloseReceipt();
        }

        /**
         * @brief 投递零字节及 EOF 读取结果。
         * @param 1 读取缓冲，本替身不访问。
         * @param Handler 接收读取结果的完成回调。
         */
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), {0, {Prism::Fault::Code::Eof}});
        }

        /**
         * @brief 投递零字节的成功写入结果。
         * @param 1 写入缓冲，本替身不访问。
         * @param Handler 接收写入结果的完成回调。
         */
        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), {0, {}});
        }

        /**
         * @brief 投递成功的写半关闭结果。
         * @param Handler 接收半关闭结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), {});
        }

        /**
         * @brief 查询替身的打开状态。
         * @return 状态标志仍为打开时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return State_->Open.load(std::memory_order_acquire);
        }

    protected:
        /**
         * @brief 按配置执行首次关闭，后续调用关闭载体。
         * @return 正常关闭时成功；首次配置为返回故障时返回该故障，配置为抛出时抛异常。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            const auto Call = State_->Calls.fetch_add(1, std::memory_order_acq_rel) + 1;
            if (Call == 1 && State_->First == CloseAction::ReturnFailure)
                return std::unexpected(State_->Failure);
            if (Call == 1 && State_->First == CloseAction::Throw)
                throw std::runtime_error("close action failed");
            State_->Open.store(false, std::memory_order_release);
            return {};
        }

        /**
         * @brief 接受取消动作。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 投递操作结果的执行器。 */
        Net::any_io_executor Executor_;

        /** @brief 共享持有的关闭动作和观察状态。 */
        std::shared_ptr<CloseActionState> State_;
    };
} // namespace
