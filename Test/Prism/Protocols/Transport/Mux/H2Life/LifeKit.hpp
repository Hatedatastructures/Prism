/**
 * @file LifeKit.hpp
 * @brief H2Mux 虚拟流生命周期测试的共享夹具与构造辅助。
 * @details 用于检查关闭与挂起读收口。
 * @note 历史回归场景涉及实参求值次序导致的空状态访问。
 */
#pragma once

#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/Server.hpp>

#include <boost/asio/co_composed.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <system_error>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <vector>

namespace
{

    /** @brief 测试使用的 Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;

    /** @brief 被测 H2Mux HTTP/2 服务端状态类型别名。 */
    using Prism::Mux::H2Mux::H2State;

    /** @brief 被测 H2Mux HTTP/2 虚拟流类型别名。 */
    using Prism::Mux::H2Mux::Http2Stream;

    /**
     * @brief 超时后停止事件循环，避免测试持续挂起。
     * @note 停止事件循环可能留下尚未执行的收尾回调。
     * @note 事件循环须存活至计时器取消或到期回调完成。
     */
    struct Watchdog final
    {
        /** @brief 在后台维持到期回调的测试计时器。 */
        std::shared_ptr<Net::steady_timer> Timer;

        /** @brief 到期回调设置、调用方可观察的超时标志。 */
        std::shared_ptr<bool> Timeouted{std::make_shared<bool>(false)};

        /**
         * @brief 创建并在事件循环上登记超时停止操作。
         * @param Io 到期后要被停止的事件循环。
         * @param Budget 从构造开始计算的最大等待时间。
         */
        explicit Watchdog(Net::io_context& Io, std::chrono::milliseconds Budget)
            : Timer(std::make_shared<Net::steady_timer>(Io.get_executor()))
        {
            auto TimeoutedFlag = Timeouted;
            auto TimerValue = Timer;
            auto* IoPtr = &Io;
            Timer->expires_after(Budget);
            Timer->async_wait(
                [TimeoutedFlag, TimerValue, IoPtr](const boost::system::error_code& Error)
                {
                    if (Error == Net::error::operation_aborted)
                    {
                        return;
                    }
                    *TimeoutedFlag = true;
                    IoPtr->stop();
                });
        }

        /** @brief 取消仍在等待的测试计时器。 */
        auto Cancel() const
            -> void
        {
            Timer->cancel();
        }
    };

    /**
     * @brief 请求关闭 H2 服务端并等待排空尝试。
     * @param Server 借用的服务端 owner，须保持有效至协程结束。
     * @return 等待排空操作结束；失败通过测试断言记录。
     */
    auto DrainHttp2Server(const std::shared_ptr<Prism::Mux::H2Mux::Http2Server>& Server)
        -> Net::awaitable<void>
    {
        Server->Close();
        const auto Drained = co_await Server->Drain();
        EXPECT_TRUE(Drained);
    }

    /** @brief 记录服务端运行完成、失败和退休状态。 */
    struct ServerRunObservation final
    {
        /** @brief 服务端完成回调是否已经执行。 */
        bool Completed{false};

        /** @brief 服务端完成结果是否为成功。 */
        bool Succeeded{false};

        /** @brief 完成回调是否携带异常。 */
        bool Threw{false};

        /** @brief 完成回调执行时服务端是否已退休。 */
        bool Retired{false};

        /** @brief 异常或失败结果转换后的首个失败。 */
        Prism::Fault::Failure Failure{};

        /** @brief 完成状态写入后同步调用的可选通知。 */
        std::function<void()> OnCompleted;
    };

    /** @brief 接收服务端运行完成结果并更新观察状态。 */
    struct ServerRunCompletion final
    {
        /** @brief 完成回调期间更新观察结果。 */
        std::shared_ptr<ServerRunObservation> Observation;

        /** @brief 查询退休状态时借用的服务端弱引用。 */
        std::weak_ptr<Prism::Mux::H2Mux::Http2Server> Server;

        /**
         * @brief 记录服务端运行完成状态并触发通知。
         * @param Exception 协程完成异常；存在时记录为 IoError。
         * @param Outcome 无异常时的服务端运行结果。
         */
        auto operator()(std::exception_ptr Exception,
            std::expected<void, Prism::Fault::Failure> Outcome) const
            -> void
        {
            if (const auto Value = Server.lock())
                Observation->Retired = Value->IsRetired();
            Observation->Completed = true;
            Observation->Threw = static_cast<bool>(Exception);
            if (Exception)
                Observation->Failure = {Prism::Fault::Code::IoError};
            else if (!Outcome)
                Observation->Failure = Outcome.error();
            else
                Observation->Succeeded = true;
            if (Observation->OnCompleted)
                Observation->OnCompleted();
        }
    };

    /**
     * @brief 启动服务端帧循环并记录完成结果。
     * @param Executor 启动协程的执行器。
     * @param Server 调用方须持有服务端直到完成回调执行。
     * @param Observation 按值持有的完成结果记录。
     * @note 完成回调仅持有服务端弱引用。
     */
    auto StartServerRun(Net::any_io_executor Executor, std::shared_ptr<Prism::Mux::H2Mux::Http2Server> Server,
        std::shared_ptr<ServerRunObservation> Observation)
        -> void
    {
        const auto WeakServer = std::weak_ptr<Prism::Mux::H2Mux::Http2Server>(Server);
        Net::co_spawn(Executor, Server->Run(), ServerRunCompletion{Observation, WeakServer});
    }

    /** @brief 记录活动写入次数及其峰值。 */
    struct WriteProbe final
    {
        /** @brief 当前正在执行的测试写入数。 */
        std::atomic<int> Active{0};

        /** @brief 迄今为止观察到的活动写入峰值。 */
        std::atomic<int> Maximum{0};
    };

    /** @brief 延迟写入并记录并发次数的测试载体。 */
    class DelayedWriteTransmission final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 包装底层载体并共享写入并发探针。
         * @param InnerValue 被共享持有的非空底层载体。
         * @param ProbeValue 写入活动计数使用的共享探针。
         */
        DelayedWriteTransmission(Prism::SharedIoTransport InnerValue, std::shared_ptr<WriteProbe> ProbeValue)
            : Prism::IoTransport(InnerValue->Executor()), Inner_(std::move(InnerValue)),
              Probe_(std::move(ProbeValue))
        {
        }

        /**
         * @brief 取得底层载体的执行器。
         * @return 底层执行器的类型擦除副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

        /**
         * @brief 将部分读取直接转发给底层载体。
         * @param Buffer 调用方缓冲，借用至 Handler 开始执行。
         * @param Handler 接收读取字节数和结果。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 以延迟写入工作启动一次部分写入。
         * @param Buffer 调用方只读缓冲，借用至 Handler 开始执行。
         * @param Handler 接收写入字节数和结果。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<WriteWork>(WriteInput{std::static_pointer_cast<DelayedWriteTransmission>(
                                               Prism::IoTransport::shared_from_this()),
                                    Buffer},
                std::move(Handler));
        }

        /**
         * @brief 将发送方向关闭转发给底层载体。
         * @param Handler 接收关闭结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 关闭底层载体。
         * @return 成功表示关闭请求已受理，失败时返回底层错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Inner_->Close();
        }

        /**
         * @brief 取消底层载体上的活动操作。
         * @return 成功表示取消请求已受理，失败时返回底层错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

        /**
         * @brief 查询底层载体是否仍开放。
         * @return 底层开放时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_->IsOpen();
        }

    private:
        /** @brief 保存测试写入的载体和借用缓冲。 */
        struct WriteInput final
        {
            /** @brief 在异步写入期间保持测试载体存活。 */
            std::shared_ptr<DelayedWriteTransmission> Owner;

            /** @brief 借用至完成回调执行的写入视图。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 驱动测试载体的一次异步写入。 */
        struct WriteWork final
        {
            /**
             * @brief 启动延迟写入并把结果交还组合操作。
             * @tparam State 组合异步操作的内部状态类型。
             * @param Operation 正在配置的异步操作状态。
             * @param Input 持有载体并借用写入缓冲的工作输入。
             */
            template <class State>
            auto operator()(State Operation, WriteInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                const auto Result = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->WritePartial(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        /**
         * @brief 通过 co_composed 发起测试写入。
         * @tparam Work 驱动组合操作的工作类型。
         * @tparam Input 按值移交的工作输入类型。
         * @param Value 移交给异步工作项输入。
         * @param Handler 接收部分写入结果。
         */
        template <class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        /**
         * @brief 延迟十毫秒后执行真实部分写入并更新并发峰值。
         * @param Buffer 调用方缓冲，借用至等待结束。
         * @return 等待延迟与底层写入结束，返回底层部分写入结果。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            const auto Current = Probe_->Active.fetch_add(1, std::memory_order_acq_rel) + 1;
            auto Maximum = Probe_->Maximum.load(std::memory_order_acquire);
            while (Maximum < Current &&
                !Probe_->Maximum.compare_exchange_weak(Maximum, Current, std::memory_order_acq_rel,
                    std::memory_order_acquire))
            {
            }
            Net::steady_timer Delay(Executor());
            Delay.expires_after(std::chrono::milliseconds(10));
            co_await Delay.async_wait(Net::use_awaitable);
            const auto Result = co_await Inner_->WriteSome(Buffer);
            Probe_->Active.fetch_sub(1, std::memory_order_acq_rel);
            co_return Result;
        }

        /** @brief 被共享持有的底层 I/O 载体。 */
        Prism::SharedIoTransport Inner_;

        /** @brief 写入活动计数与峰值探针。 */
        std::shared_ptr<WriteProbe> Probe_;
    };

    /** @brief 按测试设定控制写入结果的载体。 */
    class ScriptedWriteTransmission final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 包装按调用次数脚本化失败的底层载体。
         * @param InnerValue 被共享持有的非空底层载体。
         */
        explicit ScriptedWriteTransmission(Prism::SharedIoTransport InnerValue)
            : Prism::IoTransport(InnerValue->Executor()), Inner_(std::move(InnerValue))
        {
        }

        /**
         * @brief 取得底层载体的执行器。
         * @return 底层执行器的类型擦除副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

        /**
         * @brief 将部分读取直接转发给底层载体。
         * @param Buffer 调用方缓冲，借用至 Handler 开始执行。
         * @param Handler 接收读取字节数和结果。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 通过脚本化工作启动一次部分写入。
         * @param Buffer 调用方只读缓冲，借用至 Handler 开始执行。
         * @param Handler 接收写入字节数和结果。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<WriteWork>(WriteInput{std::static_pointer_cast<ScriptedWriteTransmission>(
                                               Prism::IoTransport::shared_from_this()),
                                    Buffer},
                std::move(Handler));
        }

        /**
         * @brief 将发送方向关闭转发给底层载体。
         * @param Handler 接收关闭结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 关闭底层载体。
         * @return 成功表示关闭请求已受理，失败时返回底层错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Inner_->Close();
        }

        /**
         * @brief 取消底层载体上的活动操作。
         * @return 成功表示取消请求已受理，失败时返回底层错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

        /**
         * @brief 查询底层载体是否仍开放。
         * @return 底层开放时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_->IsOpen();
        }

        /**
         * @brief 查询脚本已经调用的写入次数。
         * @return 当前写入调用计数。
         */
        [[nodiscard]] auto Writes() const noexcept
            -> std::size_t
        {
            return Writes_;
        }

    private:
        /** @brief 保存测试写入的载体和借用缓冲。 */
        struct WriteInput final
        {
            /** @brief 在异步写入期间保持测试载体存活。 */
            std::shared_ptr<ScriptedWriteTransmission> Owner;

            /** @brief 借用至完成回调执行的写入视图。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 驱动测试载体的一次异步写入。 */
        struct WriteWork final
        {
            /**
             * @brief 启动脚本化写入并把结果交还组合操作。
             * @tparam State 组合异步操作的内部状态类型。
             * @param Operation 正在配置的异步操作状态。
             * @param Input 持有载体并借用写入缓冲的工作输入。
             */
            template <class State>
            auto operator()(State Operation, WriteInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                const auto Result = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->WritePartial(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        /**
         * @brief 通过 co_composed 发起脚本化写入。
         * @tparam Work 驱动组合操作的工作类型。
         * @tparam Input 按值移交的工作输入类型。
         * @param Value 移交给异步工作项输入。
         * @param Handler 接收部分写入结果。
         */
        template <class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        /**
         * @brief 前两次真实写入，后续写入真实写一字节并报告 IoError。
         * @param Buffer 调用方缓冲，借用至等待结束。
         * @return 等待底层部分写入结束，返回实际字节数和脚本化失败。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            ++Writes_;
            if (Writes_ <= 2U)
            {
                co_return co_await Inner_->WriteSome(Buffer);
            }
            const auto Count = (std::min)(Buffer.size(), std::size_t{1});
            const auto InnerResult = co_await Inner_->WriteSome(Buffer.first(Count));
            co_return Prism::IoResult{InnerResult.Bytes,
                Prism::Fault::FromNative(std::make_error_code(std::errc::io_error))};
        }

        /** @brief 被共享持有的底层 I/O 载体。 */
        Prism::SharedIoTransport Inner_;

        /** @brief 已调用的写入次数。 */
        std::size_t Writes_{0};
    };

    /** @brief 持有写入失败测试的同步和清理状态。 */
    struct WriteFailureScenario final
    {
        /**
         * @brief 为一次写入失败场景创建完成通道和超时守卫。
         * @param Io 服务端和完成通道使用的测试事件循环。
         */
        explicit WriteFailureScenario(Net::io_context& Io)
            : ServerDone(Io.get_executor(), 1), ReadDone(Io.get_executor(), 1),
              Guard(Io, std::chrono::seconds(5))
        {
        }

        /** @brief 被测 H2Mux 服务端。 */
        std::shared_ptr<Prism::Mux::H2Mux::Http2Server> Server;

        /** @brief 客户端到服务端使用的共享载体。 */
        Prism::SharedIoTransport Client;

        /** @brief 服务端接受的被测虚拟流。 */
        std::shared_ptr<Prism::Mux::H2Mux::Http2Stream> Stream;

        /** @brief 脚本化部分写入的客户端载体。 */
        std::shared_ptr<ScriptedWriteTransmission> Transport;

        /** @brief 通知服务端 Run 已完成。 */
        Net::experimental::channel<void(boost::system::error_code)> ServerDone;

        /** @brief 通知挂起读取已真实完成。 */
        Net::experimental::channel<void(boost::system::error_code)> ReadDone;

        /** @brief 场景未正常结束时停止事件循环的守卫。 */
        Watchdog Guard;

        /** @brief 服务端 Run 完成回调携带的首个异常。 */
        std::exception_ptr Failure;

        /** @brief 服务端 Run 的失败结果。 */
        Prism::Fault::Failure RunFailure{};

        /** @brief 服务端 Run 完成回调是否已执行。 */
        bool RunCompleted{false};

        /** @brief 服务端 Run 完成回调是否携带异常。 */
        bool RunThrew{false};

        /** @brief 虚拟流写入结果对应的原生错误。 */
        std::error_code WriteError;

        /** @brief 挂起读取结果对应的原生错误。 */
        std::error_code ReadError;

        /** @brief 虚拟流写入实际报告的字节数。 */
        std::size_t Written{999};

        /** @brief 挂起读取实际报告的字节数。 */
        std::size_t ReadBytes{999};

        /** @brief 挂起读取是否已经完成。 */
        bool ReadCompleted{false};
    };

    /**
     * @brief 在虚拟流上发起一次读取并记录真实完成结果。
     * @param State 场景共享状态，须保持有效至读取完成。
     * @return 读取完成后写入字节数、错误和完成标志。
     */
    auto ReadPending(std::shared_ptr<WriteFailureScenario> State)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 16> Buffer{};
        const auto Result = co_await State->Stream->ReadSome(Buffer);
        State->ReadBytes = Result.Bytes;
        State->ReadError = Prism::Fault::ToNative(Result.Failure);
        State->ReadCompleted = true;
        (void)State->ReadDone.try_send(boost::system::error_code{});
    }

    /**
     * @brief 关闭写入失败场景的服务端并等待一次排空尝试。
     * @param State 提供服务端和完成通道的场景状态。
     * @return 等待服务端 Run 完成及 Drain 结束；失败由测试断言记录。
     */
    auto CloseWriteFailureServer(std::shared_ptr<WriteFailureScenario> State)
        -> Net::awaitable<void>
    {
        State->Server->Close();
        co_await State->ServerDone.async_receive(Net::use_awaitable);
        const auto Drained = co_await State->Server->Drain();
        EXPECT_TRUE(Drained);
    }

    /**
     * @brief 建立客户端流、触发脚本化写失败并收口读写活动。
     * @param State 保存服务端、客户端、虚拟流和全部完成状态。
     * @return 等待服务端、挂起读、活动与终止记录排空结束。
     */
    auto RunWriteFailureScenario(std::shared_ptr<WriteFailureScenario> State)
        -> Net::awaitable<void>
    {
        Net::co_spawn(State->Server->Executor(), State->Server->Run(),
            [State](std::exception_ptr Exception, std::expected<void, Prism::Fault::Failure> Outcome)
            {
                State->RunCompleted = true;
                State->RunThrew = static_cast<bool>(Exception);
                if (Exception)
                    State->RunFailure = {Prism::Fault::Code::IoError};
                else if (!Outcome)
                    State->RunFailure = Outcome.error();
                (void)State->ServerDone.try_send(boost::system::error_code{});
            });
        auto ClientSession = std::make_shared<Prism::Http2::Session>(State->Client->Executor(), false);
        ClientSession->SendSettings();
        const auto Opened = ClientSession->OpenStream(
            Prism::Http2::HeaderList{{":method", "CONNECT"}, {":authority", "example.test:443"}}, false);
        if (!Opened)
        {
            co_await CloseWriteFailureServer(State);
            State->Guard.Cancel();
            co_return;
        }
        std::vector<std::byte> Wire;
        if (!ClientSession->Collect(Wire))
        {
            co_await CloseWriteFailureServer(State);
            State->Guard.Cancel();
            co_return;
        }
        const auto WriteResult = co_await State->Client->WriteExact(Wire);
        if (WriteResult.Failure.Failed())
        {
            co_await CloseWriteFailureServer(State);
            State->Guard.Cancel();
            co_return;
        }
        State->Stream = co_await State->Server->AcceptStream();
        if (!State->Stream)
        {
            co_await CloseWriteFailureServer(State);
            State->Guard.Cancel();
            co_return;
        }
        Net::co_spawn(State->Stream->Executor(), ReadPending(State), Net::detached);
        for (int Index = 0; Index < 4; ++Index)
        {
            co_await Net::post(State->Stream->Executor(), Net::use_awaitable);
        }
        const std::array<std::byte, 8> Payload{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4},
            std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
        const auto Result = co_await State->Stream->WriteSome(Payload);
        State->Written = Result.Bytes;
        State->WriteError = Prism::Fault::ToNative(Result.Failure);
        EXPECT_TRUE(State->Stream->Close());
        State->Server->Close();
        co_await State->ServerDone.async_receive(Net::use_awaitable);
        co_await State->ReadDone.async_receive(Net::use_awaitable);
        const auto ActivityDrain = co_await State->Stream->Activity()->Drain();
        EXPECT_TRUE(ActivityDrain);
        const auto TerminationDrain = co_await State->Stream->DrainTerminations();
        EXPECT_TRUE(TerminationDrain);
        State->Guard.Cancel();
    }

    /**
     * @brief 构造仅含内存传输与 HTTP/2 会话的 H2 服务端状态。
     * @param Io 内存传输和服务端 strand 使用的事件循环。
     * @return 已绑定内存服务端载体的新 HTTP/2 状态。
     */
    auto MakeState(Net::io_context& Io)
        -> std::shared_ptr<H2State>
    {
        auto [ServerRaw, ClientRaw] = Prism::MakeMemoryPair(Io.get_executor());
        auto State = std::make_shared<H2State>(std::make_shared<Prism::MemStream>(std::move(ServerRaw)), 4U);
        State->Session = std::make_shared<Prism::Http2::Session>(State->Strand, true);
        return State;
    }

    /**
     * @brief 驱动传输关闭和活动排空。
     * @param Io 用于运行关闭协程的事件循环。
     * @param Carrier 共享持有的传输。
     * @return 关闭请求和排空均成功时返回 true，否则返回 false。
     */
    auto CloseAndDrain(Net::io_context& Io, Prism::SharedIoTransport Carrier)
        -> bool
    {
        bool CloseAccepted = false;
        bool Drained = false;
        Io.restart();
        Net::co_spawn(
            Io,
            [Carrier = std::move(Carrier), &CloseAccepted, &Drained]() -> Net::awaitable<void>
            {
                CloseAccepted = static_cast<bool>(Carrier->Close());
                const auto Result = co_await Carrier->Activity()->Drain();
                Drained = static_cast<bool>(Result);
            },
            Net::detached);
        Io.run();
        return CloseAccepted && Drained;
    }

} // namespace
