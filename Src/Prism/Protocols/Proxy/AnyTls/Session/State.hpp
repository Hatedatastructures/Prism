/**
 * @file State.hpp
 * @brief AnyTLS 唯一根与每条实际 StreamLease 的 protocol-owned 状态。
 */
#pragma once

#include <Prism/Contracts/Services/Stream.hpp>
#include <Prism/Contracts/Transport/MuxSession.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Network/Transport/Relay/BufferPool.hpp>
#include <Prism/Protocols/Proxy/AnyTls/AnyTls.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Retire/Api.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Retire/Callback.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Retire/Runner.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Session/StateDispatch.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Write/Framing.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Write/StreamState.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Write/Transfer.hpp>

#include <boost/asio/dispatch.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <unordered_map>
#include <utility>
#include <vector>

namespace Prism::Anytls::Detail
{
    /** @brief 持有 AnyTLS 根会话、子流和关联任务的状态。 */
    struct State final : std::enable_shared_from_this<State>
    {
        /**
         * @brief 创建根会话、任务注册表、写泵和缓冲池。
         * @param Value 已认证共享连接；不得为空。
         * @param ServicesValue 流服务与字节池配置。
         * @param UseState 本次连接使用的 generation 状态。
         */
        State(SharedConn Value, Prism::Contract::StreamServices ServicesValue,
            std::shared_ptr<Prism::Foundation::GenerationUseState> UseState)
            : Connection(std::move(Value)), Services(std::move(ServicesValue)),
              GenerationUseState(std::move(UseState)), Executor(MakeStateExecutor(Connection->Executor())),
              Loops(std::make_shared<Prism::Lifecycle::TaskRegistry>(Executor)),
              Children(std::make_shared<Prism::Lifecycle::TaskRegistry>(Executor)),
              Writes(std::make_shared<Prism::Lifecycle::TaskRegistry>(Executor)),
              Lifetime(Loops->Reclaimer()), Writer(std::make_shared<FrameWrite>(Connection, Writes)),
              RelayBuffers(std::make_shared<Prism::Transport::BufferPool>(Services.Bytes, Executor))
        {
        }

        /**
         * @brief 标记停止并向会话执行域投递取消请求。
         * @details 重复调用无效；投递完成不代表资源已排空。
         */
        auto Stop() noexcept
            -> void
        {
            if (Stopping.exchange(true))
            {
                return;
            }
            const auto Self = shared_from_this();
            try
            {
                Net::dispatch(Executor, [Self] { Self->StopOnExecutor(); });
            }
            catch (...)
            {
                RecordTerminalFailure(StateFailureFromException(std::current_exception()));
            }
        }

        /** @brief 在会话执行域关闭写入并请求子流和任务取消。 */
        auto StopOnExecutor() noexcept
            -> void
        {
            Stopping.store(true);
            const auto WriterClosed = Writer->Close();
            if (!WriterClosed)
            {
                RecordTerminalFailure(WriterClosed.error());
            }
            const auto Failure = TerminalFailure.Load();
            for (const auto& [Id, Stream] : Streams)
            {
                (void)Id;
                if (Stream->FinSent)
                {
                    if (Failure.Failed())
                    {
                        Stream->CompleteFin(Failure);
                    }
                    else
                    {
                        Stream->CompleteFin({Prism::Fault::Code::Canceled});
                    }
                }
                Stream->Cancel();
            }
            (void)Loops->Cancel();
            (void)Children->Cancel();
            (void)Writes->Cancel();
        }

        /** @brief 保存子流排空的首个失败和未完成状态。 */
        struct ChildDrainProgress final
        {
            /** @brief 本轮排空记录的首个失败。 */
            std::expected<void, Prism::Fault::Failure> FirstFailure;
            /** @brief 是否仍有未完成退休的子流资源。 */
            bool Incomplete{false};
        };

        /**
         * @brief 记录本轮子流排空的首个失败。
         * @param[in,out] Progress 本轮排空进度。
         * @param Failure 要记录的失败。
         */
        auto RecordChildDrainFailure(ChildDrainProgress& Progress, Prism::Fault::Failure Failure) noexcept
            -> void
        {
            RecordTerminalFailure(Failure);
            if (Progress.FirstFailure)
                Progress.FirstFailure = std::unexpected(Failure);
        }

        /**
         * @brief 关闭并排空子流承载的嵌套 Mux。
         * @param Id 子流标识。
         * @param Stream 当前子流状态。
         * @param[in,out] Progress 本轮排空进度。
         * @return 等待嵌套活动退栈并返回根执行域后完成。
         * @details 返回根执行域后复核子流和嵌套身份。
         * @note 关闭或域切换异常可传播。
         */
        auto DrainNestedStream(std::uint32_t Id, const std::shared_ptr<StreamState>& Stream,
            ChildDrainProgress& Progress)
            -> Net::awaitable<void>
        {
            const auto Nested = Stream->Nested;
            if (!Nested)
                co_return;
            Nested->Close();
            std::expected<void, Prism::Fault::Failure> Result;
            const auto Activity = Nested->Activity();
            if (!Activity)
                Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            else
            {
                try
                {
                    Result = co_await Activity->Drain();
                }
                catch (...)
                {
                    Result = std::unexpected(StateFailureFromException(std::current_exception()));
                }
            }
            co_await Net::dispatch(Executor, Net::use_awaitable);
            const auto Found = Streams.find(Id);
            if (Found == Streams.end() || Found->second != Stream || Stream->Nested != Nested)
                co_return;
            if (!Nested->IsRetired())
            {
                Progress.Incomplete = true;
                if (Result)
                {
                    RecordChildDrainFailure(Progress, {Prism::Fault::Code::Blocked});
                }
                else
                {
                    RecordChildDrainFailure(Progress, Result.error());
                }
                co_return;
            }
            if (!Result)
                RecordChildDrainFailure(Progress, Result.error());
            Stream->Nested.reset();
        }

        /**
         * @brief 接管并排空子流出站载体。
         * @param Id 子流标识。
         * @param Stream 当前子流状态。
         * @param[in,out] Progress 本轮排空进度。
         * @return 等待出站退休并返回根执行域后完成。
         * @details 等待期间禁用取消，返回后复核子流身份。
         * @note 域切换异常可传播。
         */
        auto DrainOutbound(std::uint32_t Id, const std::shared_ptr<StreamState>& Stream,
            ChildDrainProgress& Progress)
            -> Net::awaitable<void>
        {
            const auto Found = Streams.find(Id);
            if (Found == Streams.end() || Found->second != Stream)
                co_return;
            if (Stream->Outbound)
            {
                if (!Stream->Retirement)
                {
                    Progress.Incomplete = true;
                    RecordChildDrainFailure(Progress, Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                    co_return;
                }
                if (!Stream->RetirementAttached)
                {
                    const auto Attached =
                        Stream->Retirement->Attach(std::move(Stream->Outbound), std::move(Stream->Lease));
                    if (!Attached)
                    {
                        Progress.Incomplete = true;
                        RecordChildDrainFailure(Progress, Attached.error());
                        co_return;
                    }
                    Stream->RetirementAttached = true;
                }
            }
            if (!Stream->RetirementAttached || !Stream->Retirement || Stream->Retirement->IsRetired())
                co_return;
            Stream->Retirement->RetainForRetry();
            std::expected<void, Prism::Fault::Failure> Result;
            try
            {
                Result = co_await Stream->Retirement->RetireAndDrain();
            }
            catch (...)
            {
                Result = std::unexpected(StateFailureFromException(std::current_exception()));
            }
            co_await Net::dispatch(Executor, Net::use_awaitable);
            const auto Current = Streams.find(Id);
            if (Current == Streams.end() || Current->second != Stream)
                co_return;
            if (!Result)
                RecordChildDrainFailure(Progress, Result.error());
            if (!Stream->Retirement->IsRetired())
            {
                Progress.Incomplete = true;
                if (Result)
                    RecordChildDrainFailure(Progress, Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
        }

        /**
         * @brief 排空子流关联任务。
         * @param Stream 当前子流状态。
         * @param[in,out] Progress 本轮排空进度。
         * @return 等待任务注册表排空尝试结束并更新进度。
         */
        auto DrainStreamTasks(const std::shared_ptr<StreamState>& Stream, ChildDrainProgress& Progress)
            -> Net::awaitable<void>
        {
            if (!Stream->Tasks)
                co_return;
            std::expected<void, Prism::Fault::Failure> Result;
            try
            {
                Result = co_await Stream->Tasks->Drain();
            }
            catch (...)
            {
                Result = std::unexpected(StateFailureFromException(std::current_exception()));
            }
            if (!Result)
                RecordChildDrainFailure(Progress, Result.error());
            const auto Stats = Stream->Tasks->Stats();
            if (Stats.Active != 0U || Stats.DrainBlocked)
            {
                Progress.Incomplete = true;
                if (Result)
                    RecordChildDrainFailure(Progress, Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
        }

        /**
         * @brief 移除已满足全部退休条件的子流。
         * @param Id 子流标识。
         * @param Stream 待移除的子流状态。
         * @details 嵌套、出站和任务均退休时才移除。
         */
        auto RemoveRetiredStream(std::uint32_t Id, const std::shared_ptr<StreamState>& Stream)
            -> void
        {
            const auto Found = Streams.find(Id);
            if (Found == Streams.end() || Found->second != Stream)
                return;
            Prism::Lifecycle::TaskStats Stats{};
            if (Stream->Tasks)
            {
                Stats = Stream->Tasks->Stats();
            }
            const bool RetirementUnknown =
                Stream->RetirementAttached && (!Stream->Retirement || !Stream->Retirement->IsRetired());
            if (Stream->Nested || Stream->Outbound || RetirementUnknown || Stats.Active != 0U ||
                Stats.DrainBlocked)
                return;
            if (Stream->Lease)
                Stream->Lease.Release();
            Stream->Retirement.reset();
            Streams.erase(Found);
        }

        /**
         * @brief 依次尝试排空和退休当前子流资源。
         * @return 等待本轮尝试结束；成功表示没有记录失败，否则返回首个失败。
         * @details 标准排空路径已禁用调用方取消。
         * @note 调用者须保持根状态存活，直到协程结束。
         * @note 子步骤异常可向上传播。
         */
        [[nodiscard]] auto DrainChildren()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_await Net::dispatch(Executor, Net::use_awaitable);
            ChildDrainProgress Progress;
            std::vector<std::pair<std::uint32_t, std::shared_ptr<StreamState>>> Pending;
            Pending.reserve(Streams.size());
            for (const auto& [Id, Stream] : Streams)
                if (Stream)
                    Pending.emplace_back(Id, Stream);
            for (const auto& [Id, Stream] : Pending)
            {
                const auto Found = Streams.find(Id);
                if (Found == Streams.end() || Found->second != Stream)
                    continue;
                co_await DrainNestedStream(Id, Stream, Progress);
                co_await DrainOutbound(Id, Stream, Progress);
                co_await DrainStreamTasks(Stream, Progress);
                const auto ControlFailure = Stream->ControlFailure.Load();
                if (ControlFailure.Failed())
                    RecordChildDrainFailure(Progress, ControlFailure);
                if (Stream->CloseFailure)
                    RecordChildDrainFailure(Progress, StateFailureFromException(Stream->CloseFailure));
                RemoveRetiredStream(Id, Stream);
            }
            ChildRetirementFailed = Progress.Incomplete;
            if (!Progress.FirstFailure)
                co_return std::unexpected(Progress.FirstFailure.error());
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /** @brief 在根执行域释放使用期资源和账户租约。 */
        auto ReleaseRetired() noexcept
            -> void
        {
            if (ResourcesRetired.load(std::memory_order_acquire))
                return;
            Streams.clear();
            Admission = {};
            Lease.Release();
            Services = {};
            GenerationUseState.reset();
            Connection.reset();
            Writer.reset();
            RelayBuffers.reset();
            GenerationLease = {};
            ParentStreamLease.Release();
            ResourcesRetired.store(true, std::memory_order_release);
        }

        /** @brief 已认证的底层共享连接。 */
        SharedConn Connection;
        /** @brief 流服务配置和字节池。 */
        Prism::Contract::StreamServices Services;
        /** @brief 根会话、子流和写任务使用的串行执行器。 */
        Net::any_io_executor Executor;
        /** @brief 根帧循环任务注册表。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Loops;
        /** @brief 子流任务注册表。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Children;
        /** @brief AnyTLS 写任务注册表。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Writes;
        /** @brief 串行跟踪根循环退栈的 Drain fence。 */
        Prism::Lifecycle::DrainFence Lifetime;
        /** @brief AnyTLS 帧写泵。 */
        std::shared_ptr<FrameWrite> Writer;
        /** @brief 中继链路使用的共享缓冲池。 */
        std::shared_ptr<Prism::Transport::BufferPool> RelayBuffers;
        /** @brief 根连接持有的账户租约。 */
        Prism::Account::AccountLease Lease;
        /** @brief 根连接持有的父流租约。 */
        Prism::Account::StreamLease ParentStreamLease;
        /** @brief 根连接使用的流准入记录。 */
        Prism::Account::StreamAdmission Admission;
        /** @brief 本次连接使用的 generation 状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState;
        /** @brief generation 的共享使用租约。 */
        Prism::Foundation::GenerationUseLease GenerationLease;
        /** @brief 根请求的父任务与路由元数据。 */
        Prism::Contract::RequestMetadata Metadata;
        /** @brief 按对端流 ID 保存的活动子流。 */
        std::unordered_map<std::uint32_t, std::shared_ptr<StreamState>> Streams;
        /** @brief 根会话是否已开始运行。 */
        std::atomic_bool Started{false};
        /** @brief 是否已请求根会话停止。 */
        std::atomic_bool Stopping{false};
        /** @brief 使用期资源和账户租约是否已释放。 */
        std::atomic_bool ResourcesRetired{false};
        /** @brief 最近一次子流排空是否仍不完整。 */
        bool ChildRetirementFailed{false};
        /** @brief 已接受的最大对端流 ID。 */
        std::uint32_t LastStreamId{0};
        /** @brief 对端声明的协议版本。 */
        std::uint32_t PeerVersion{1};
        /** @brief 是否已收到首个对端 SETTINGS。 */
        bool SettingsReceived{false};
        /** @brief 根会话过滤后的首个终止失败。 */
        Prism::Fault::FailState TerminalFailure;

        /**
         * @brief 保存根会话首个终止失败。
         * @param Failure 待记录的失败；成功值被忽略。
         */
        auto RecordTerminalFailure(const Prism::Fault::Failure& Failure) noexcept
            -> void
        {
            if (Failure.Succeeded())
                return;
            const auto Stored = TerminalFailure.TrySet(Failure);
            (void)Stored;
        }
    };
} // namespace Prism::Anytls::Detail
