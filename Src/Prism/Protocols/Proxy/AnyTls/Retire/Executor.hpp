/** @file Executor.hpp @brief AnyTLS 传输链退休的原 executor 与 Activity 层选择。 */
#pragma once

#include <Prism/Contracts/Transport/MuxSession.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/strand.hpp>
#include <boost/system/system_error.hpp>

#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <new>
#include <system_error>

namespace Prism::Anytls::Detail
{
    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;

    /**
     * @brief 将退休异常映射为完整 typed failure。
     * @param Exception 借用的待映射异常；空值表示缺少异常身份。
     * @return system error 保留原生 cause；分配失败返回 ResourceUnavailable；其它返回 IoError。
     */
    [[nodiscard]] inline auto FailureFromRetirementException(const std::exception_ptr Exception) noexcept
        -> Prism::Fault::Failure
    {
        try
        {
            if (Exception)
            {
                std::rethrow_exception(Exception);
            }
        }
        catch (const boost::system::system_error& Error)
        {
            const auto Native = static_cast<std::error_code>(Error.code());
            return {Prism::Fault::ToCode(Native), Native};
        }
        catch (const std::system_error& Error)
        {
            return {Prism::Fault::ToCode(Error.code()), Error.code()};
        }
        catch (const std::bad_alloc&)
        {
            return {Prism::Fault::Code::ResourceUnavailable};
        }
        catch (...)
        {
            return {Prism::Fault::Code::IoError};
        }
        return {Prism::Fault::Code::IoError};
    }

    /**
     * @brief 向 executor 所属 Context 发布异常并返回 typed failure。
     * @param Executor 用于查找 fatal owner 的执行器。
     * @param Exception 要发布并映射的异常。
     * @return 按异常原因生成的 failure；发布期间的异常被忽略。
     */
    [[nodiscard]] inline auto FailureFromExecutorException(const boost::asio::any_io_executor& Executor,
        const std::exception_ptr Exception) noexcept
        -> Prism::Fault::Failure
    {
        try
        {
            if (const auto Owner = Prism::Executor::IoContextOwner::Find(Executor); Owner && Owner->Fatal)
            {
                Owner->Fatal->Publish(Exception);
            }
        }
        catch (...)
        {
        }
        return FailureFromRetirementException(Exception);
    }

    /**
     * @brief 只在当前尚无失败时保留关闭失败。
     * @param Primary 借用并更新的首个失败槽位。
     * @param Next 借用的候选 failure。
     */
    inline auto PreserveRetirementFailure(Prism::Fault::Failure& Primary,
        const Prism::Fault::Failure& Next) noexcept
        -> void
    {
        if (!Primary.Failed() && Next.Failed())
        {
            Primary = Next;
        }
    }

    /**
     * @brief 合并一次关闭尝试的首个失败。
     * @param FirstFailure 借用并更新的 expected failure 槽位。
     * @param Failure 借用的候选 failure。
     * @details 已有 Native cause 不被后续失败替换。
     */
    inline auto KeepFirstRetirementFailure(std::expected<void, Prism::Fault::Failure>& FirstFailure,
        const Prism::Fault::Failure& Failure)
        -> void
    {
        if (FirstFailure)
        {
            FirstFailure = std::unexpected(Failure);
            return;
        }
        auto Primary = FirstFailure.error();
        PreserveRetirementFailure(Primary, Failure);
        FirstFailure = std::unexpected(Primary);
    }

    /**
     * @brief 向 executor 所属 Context 发布不可恢复清理异常。
     * @param Executor 用于查找 fatal owner 的执行器。
     * @param Exception 要发布的异常；空值按 owner 实现处理。
     */
    inline auto PublishRetirementFatal(const boost::asio::any_io_executor& Executor,
        const std::exception_ptr Exception) noexcept
        -> void
    {
        try
        {
            if (const auto Owner = Prism::Executor::IoContextOwner::Find(Executor); Owner && Owner->Fatal)
            {
                Owner->Fatal->Publish(Exception);
            }
        }
        catch (...)
        {
        }
    }

    /** @brief 某一轮 AnyTLS 根 mux 关闭与物理排空的共享回执状态。 */
    struct MuxRetirementAttempt final
    {
        /** @brief 本轮取消、关闭和排空的多路复用根会话。 */
        std::shared_ptr<Prism::Contract::MuxSession> Session;
        /** @brief true 表示本轮已提交取消，false 表示尚未提交。 */
        bool& CancelAttempted;
        /** @brief true 表示本轮已提交关闭，false 表示尚未提交。 */
        bool& CloseAttempted;
        /** @brief true 表示会话及 Activity 全部物理退休，false 表示未完成。 */
        bool& AllDrained;
        /** @brief 本轮及跨轮保留的首个 failure。 */
        std::expected<void, Prism::Fault::Failure>& FirstFailure;
        /** @brief 本轮及跨轮保留的首个异常身份。 */
        std::exception_ptr& FirstException;
    };

    /**
     * @brief 尝试取消、关闭并排空多路复用根会话。
     * @param[in,out] Attempt 包含非空会话及本轮回执；须保持有效至等待结束。
     * @return 等待活动排空尝试结束；退休状态和首个失败写入 Attempt。
     * @note 已尝试的取消或关闭不会在同一回执中重复提交。
     */
    [[nodiscard]] inline auto RetireMuxSession(MuxRetirementAttempt& Attempt)
        -> Net::awaitable<void>
    {
        if (!Attempt.CancelAttempted)
        {
            Attempt.CancelAttempted = true;
            try
            {
                Attempt.Session->Cancel();
            }
            catch (...)
            {
                const auto Exception = std::current_exception();
                if (!Attempt.FirstException)
                    Attempt.FirstException = Exception;
                KeepFirstRetirementFailure(Attempt.FirstFailure, FailureFromRetirementException(Exception));
            }
        }
        if (!Attempt.CloseAttempted)
        {
            Attempt.CloseAttempted = true;
            try
            {
                Attempt.Session->Close();
            }
            catch (...)
            {
                const auto Exception = std::current_exception();
                if (!Attempt.FirstException)
                    Attempt.FirstException = Exception;
                KeepFirstRetirementFailure(Attempt.FirstFailure, FailureFromRetirementException(Exception));
            }
        }

        const auto Activity = Attempt.Session->Activity();
        if (!Activity)
        {
            Attempt.AllDrained = false;
            KeepFirstRetirementFailure(Attempt.FirstFailure,
                Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            co_return;
        }
        std::expected<void, Prism::Fault::Failure> Drained;
        try
        {
            Drained = co_await Activity->Drain();
        }
        catch (...)
        {
            const auto Exception = std::current_exception();
            if (!Attempt.FirstException)
                Attempt.FirstException = Exception;
            Drained = std::unexpected(FailureFromRetirementException(Exception));
        }
        if (!Drained)
            KeepFirstRetirementFailure(Attempt.FirstFailure, Drained.error());
        if (!Activity->IsRetired() || !Attempt.Session->IsRetired())
        {
            Attempt.AllDrained = false;
            KeepFirstRetirementFailure(Attempt.FirstFailure,
                Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
    }

    /**
     * @brief 为底层传输准备退休执行器。
     * @param Transport 借用的共享传输句柄。
     * @param[in,out] Reclaimer 已有或新建的执行器回收器。
     * @return 已有回收器或创建成功时成功；否则返回参数或创建错误。
     */
    [[nodiscard]] inline auto PrepareRetirementExecutor(const SharedIoTransport& Transport,
        std::shared_ptr<Prism::Executor::ExecutorReaper>& Reclaimer) noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (Reclaimer)
            return {};
        if (!Transport)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        try
        {
            Reclaimer =
                Prism::Executor::ExecutorReaper::Create(Prism::Executor::MakeNewStrand(Transport->Executor()));
            return {};
        }
        catch (...)
        {
            return std::unexpected(FailureFromRetirementException(std::current_exception()));
        }
    }

    /**
     * @brief 按层索引取得传输链的活动句柄。
     * @param Transport 借用的传输链根句柄。
     * @param Index 从根开始的层索引。
     * @param[out] Found 指示对应层是否存在，即使该层没有活动句柄。
     * @return 对应层的共享活动句柄；层或活动缺失时为空。
     */
    [[nodiscard]] inline auto RetirementActivityAt(const SharedIoTransport& Transport,
        const std::size_t Index, bool& Found) noexcept
        -> std::shared_ptr<Prism::Contract::TransportAction>
    {
        auto* Layer = Transport.get();
        auto Remaining = Index;
        while (Layer && Remaining != 0U)
        {
            Layer = Layer->NextLayer();
            --Remaining;
        }
        Found = Layer != nullptr;
        if (!Layer)
            return {};
        return Layer->Activity();
    }
} // namespace Prism::Anytls::Detail
