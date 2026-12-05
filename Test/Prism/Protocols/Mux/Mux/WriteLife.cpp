/**
 * @file WriteLife.cpp
 * @brief Mux 写入屏障、排队与取消生命周期测试
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/co_composed.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <Prism/Protocols/Mux/Session.hpp>
#include <Prism/Protocols/Mux/Smux/Wire/Codec.hpp>
#include <Prism/Protocols/Mux/Smux/Types.hpp>
#include <TestSupport/Prism/MockTrans.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace
{

    namespace Net = boost::asio;
    using PrismSession = Prism::Mux::Session<Prism::Mux::Smux::Detail::Codec>;
    using ErrorChannel = Net::experimental::channel<void(boost::system::error_code)>;
    using SharedErrorChannel = std::shared_ptr<ErrorChannel>;
    using SmallPayload = std::array<std::uint8_t, 2>;

    // 完成回调停止事件循环，可能留下尚未执行的收尾回调。
    auto StopWithException(Net::io_context &Ioc, std::exception_ptr &Failure,
                           std::exception_ptr Error)
        -> void
    {
        Failure = std::move(Error);
        Ioc.stop();
    }

    /** @brief 在写入时抛出异常的测试载体。 */
    class ThrowingWriteTransport final : public Prism::IoCarrier
    {
    public:
        explicit ThrowingWriteTransport(Net::any_io_executor Ex)
            : Prism::IoCarrier(Ex), Ex_(std::move(Ex)),
              ReadWake_(Ex_, 1), WriteEntered_(Ex_, 1), WriteGate_(Ex_, 1)
        {
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override { return Ex_; }

        [[nodiscard]] auto IsOpen() const
            -> bool override { return !Closed_; }

        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<ReadWork>(
                ReadInput{std::static_pointer_cast<ThrowingWriteTransport>(
                              Prism::IoCarrier::shared_from_this()),
                          Buffer},
                std::move(Handler));
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<WriteWork>(
                WriteInput{std::static_pointer_cast<ThrowingWriteTransport>(
                               Prism::IoCarrier::shared_from_this()),
                           Buffer},
                std::move(Handler));
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(
                Ex_, std::move(Handler), Prism::IoResult{0, {}});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;
            (void)ReadWake_.try_send(boost::system::error_code{});
            (void)WriteGate_.try_send(boost::system::error_code{});
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            Closed_ = true;
            return {};
        }

        [[nodiscard]] auto WaitWriteEntered()
            -> Net::awaitable<void>
        {
            co_await WriteEntered_.async_receive(Net::use_awaitable);
        }

        auto ReleaseWrite()
            -> void
        {
            (void)WriteGate_.try_send(boost::system::error_code{});
        }

    private:
        /** @brief 保存测试读取的载体和借用缓冲。 */
        struct ReadInput final
        {
            std::shared_ptr<ThrowingWriteTransport> Owner;
            std::span<std::byte> Buffer;
        };
        /** @brief 保存测试写入的载体和借用缓冲。 */
        struct WriteInput final
        {
            std::shared_ptr<ThrowingWriteTransport> Owner;
            std::span<const std::byte> Buffer;
        };
        /** @brief 驱动测试载体的一次异步读取。 */
        struct ReadWork final
        {
            template<class State>
            auto operator()(State Operation, ReadInput Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                const auto Result = co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->ReadPartial(), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        /** @brief 驱动测试载体的一次异步写入。 */
        struct WriteWork final
        {
            template <class State>
            auto operator()(State Operation, WriteInput Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                try
                {
                    const auto Result = co_await Net::co_spawn(Input.Owner->Executor(),
                        Input.Owner->WritePartial(), Net::deferred);
                    co_return std::tuple{Result};
                }
                catch (...)
                {
                    co_return std::tuple{
                        Prism::IoResult{0, Prism::Fault::Failure{Prism::Fault::Code::IoError}}};
                }
            }
        };

        template<class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()),
                Handler, std::move(Value));
        }

        [[nodiscard]] auto ReadPartial()
            -> Net::awaitable<Prism::IoResult>
        {
            boost::system::error_code WakeError;
            co_await ReadWake_.async_receive(Net::redirect_error(Net::use_awaitable, WakeError));
            co_return Prism::IoResult{
                0, Prism::Fault::FromNative(Prism::make_error_code(Prism::Error::UnexpectedEof))};
        }

        [[nodiscard]] auto WritePartial()
            -> Net::awaitable<Prism::IoResult>
        {
            if (!WriteEnteredFlag_)
            {
                WriteEnteredFlag_ = true;
                (void)WriteEntered_.try_send(boost::system::error_code{});
            }
            boost::system::error_code GateError;
            co_await WriteGate_.async_receive(Net::redirect_error(Net::use_awaitable, GateError));
            throw std::runtime_error("injected writer exception");
        }

        Net::any_io_executor Ex_;
        ErrorChannel ReadWake_;
        ErrorChannel WriteEntered_;
        ErrorChannel WriteGate_;
        bool WriteEnteredFlag_{false};
        bool Closed_{false};
    };

    /** @brief 写入可挂起的 IoCarrier 测试替身，用于验证生产者取消与关闭时序。 */
    class BlockingWriteTransport final : public Prism::IoCarrier
    {
    public:
        explicit BlockingWriteTransport(Net::any_io_executor Ex)
            : Prism::IoCarrier(Ex), Ex_(std::move(Ex)),
              ReadWake_(Ex_, 1), WriteEntered_(Ex_, 1), WriteGate_(Ex_, 1)
        {
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override { return Ex_; }

        [[nodiscard]] auto IsOpen() const
            -> bool override { return !Closed_; }

        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<ReadWork>(
                ReadInput{std::static_pointer_cast<BlockingWriteTransport>(
                              Prism::IoCarrier::shared_from_this()),
                          Buffer},
                std::move(Handler));
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<WriteWork>(
                WriteInput{std::static_pointer_cast<BlockingWriteTransport>(
                               Prism::IoCarrier::shared_from_this()),
                           Buffer},
                std::move(Handler));
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(
                Ex_, std::move(Handler), Prism::IoResult{0, {}});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;
            (void)WriteGate_.try_send(boost::system::error_code{});
            (void)ReadWake_.try_send(boost::system::error_code{});
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            (void)WriteGate_.try_send(boost::system::error_code{});
            (void)ReadWake_.try_send(boost::system::error_code{});
            return {};
        }

        [[nodiscard]] auto WaitWriteEntered()
            -> Net::awaitable<void>
        {
            co_await WriteEntered_.async_receive(Net::use_awaitable);
        }

        auto ReleaseWrite()
            -> void
        {
            (void)WriteGate_.try_send(boost::system::error_code{});
        }

        std::vector<std::uint8_t> Written;

    private:
        /** @brief 保存测试读取的载体和借用缓冲。 */
        struct ReadInput final
        {
            std::shared_ptr<BlockingWriteTransport> Owner;
            std::span<std::byte> Buffer;
        };
        /** @brief 保存测试写入的载体和借用缓冲。 */
        struct WriteInput final
        {
            std::shared_ptr<BlockingWriteTransport> Owner;
            std::span<const std::byte> Buffer;
        };
        /** @brief 驱动测试载体的一次异步读取。 */
        struct ReadWork final
        {
            template<class State>
            auto operator()(State Operation, ReadInput Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                const auto Result = co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->ReadPartial(), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        /** @brief 驱动测试载体的一次异步写入。 */
        struct WriteWork final
        {
            template<class State>
            auto operator()(State Operation, WriteInput Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                const auto Result = co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->WritePartial(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        template<class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()),
                Handler, std::move(Value));
        }

        [[nodiscard]] auto ReadPartial()
            -> Net::awaitable<Prism::IoResult>
        {
            boost::system::error_code WakeError;
            co_await ReadWake_.async_receive(Net::redirect_error(Net::use_awaitable, WakeError));
            co_return Prism::IoResult{
                0, Prism::Fault::FromNative(Prism::make_error_code(Prism::Error::UnexpectedEof))};
        }

        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (!WriteEnteredFlag_)
            {
                WriteEnteredFlag_ = true;
                (void)WriteEntered_.try_send(boost::system::error_code{});
            }
            boost::system::error_code GateError;
            co_await WriteGate_.async_receive(Net::redirect_error(Net::use_awaitable, GateError));
            if (Closed_)
            {
                co_return Prism::IoResult{
                    0, Prism::Fault::FromNative(Prism::make_error_code(Prism::Error::BrokenPipe))};
            }
            const auto *Bytes = reinterpret_cast<const std::uint8_t *>(Buffer.data());
            Written.insert(Written.end(), Bytes, Bytes + Buffer.size());
            co_return Prism::IoResult{Buffer.size(), {}};
        }

        Net::any_io_executor Ex_;
        ErrorChannel ReadWake_;
        ErrorChannel WriteEntered_;
        ErrorChannel WriteGate_;
        bool WriteEnteredFlag_{false};
        bool Closed_{false};
    };

    using SharedBlockingWriteTransport = std::shared_ptr<BlockingWriteTransport>;

    /**
     * @brief 按数组遍历顺序尝试匹配字节序列中的三个帧。
     * @param Wire 待检查的字节序列。
     * @param Frames 需要各出现一次的帧。
     * @return 逐帧匹配并恰好耗尽 Wire 时为 true，否则为 false。
     */
    [[nodiscard]] auto FramesAreConcatenated(
        const std::vector<std::uint8_t> &Wire,
        const std::array<std::vector<std::uint8_t>, 3> &Frames)
        -> bool
    {
        std::array<bool, 3> Used{};
        std::size_t Offset = 0;
        for (std::size_t Count = 0; Count < Frames.size(); ++Count)
        {
            bool Found = false;
            for (std::size_t Index = 0; Index < Frames.size(); ++Index)
            {
                if (Used[Index] || Frames[Index].size() > Wire.size() - Offset)
                {
                    continue;
                }
                if (!std::equal(Frames[Index].begin(), Frames[Index].end(), Wire.begin() + Offset))
                {
                    continue;
                }
                Used[Index] = true;
                Offset += Frames[Index].size();
                Found = true;
                break;
            }
            if (!Found)
            {
                return false;
            }
        }
        return Offset == Wire.size();
    }

    /**
     * @brief 保存推送数据及完成通知的测试输入。
     * @tparam Size 测试负载的字节数。
     */
    template <std::size_t Size>
    struct PushSignalRequest final
    {
        std::shared_ptr<PrismSession> Session;
        std::uint32_t StreamId;
        std::array<std::uint8_t, Size> Payload;
        SharedErrorChannel Done;
    };

    template <std::size_t Size>
    auto RunPushAndSignal(PushSignalRequest<Size> Request)
        -> Net::awaitable<void>
    {
        (void)Request.Done->try_send(
            co_await Request.Session->PushData(Request.StreamId, Request.Payload));
    }

    /**
     * @brief 保存推送数据和借用结果位置的测试输入。
     * @tparam Size 测试负载的字节数。
     */
    template <std::size_t Size>
    struct PushStoreRequest final
    {
        std::shared_ptr<PrismSession> Session;
        std::uint32_t StreamId;
        std::array<std::uint8_t, Size> Payload;
        /// 借用的结果存储，须在写入协程完成前保持有效。
        Prism::ProtocolEc *Result;
        SharedErrorChannel Done;
    };

    template <std::size_t Size>
    auto RunPushAndStore(PushStoreRequest<Size> Request)
        -> Net::awaitable<void>
    {
        *Request.Result = co_await Request.Session->PushData(Request.StreamId, Request.Payload);
        (void)Request.Done->try_send(boost::system::error_code{});
    }

    auto RunSendFinAndSignal(
        std::shared_ptr<PrismSession> Session,
        SharedErrorChannel Done)
        -> Net::awaitable<void>
    {
        co_await Session->SendFin(1);
        (void)Done->try_send(boost::system::error_code{});
    }

    auto RunSendRstAndSignal(
        std::shared_ptr<PrismSession> Session,
        SharedErrorChannel Done)
        -> Net::awaitable<void>
    {
        co_await Session->SendRst(3);
        (void)Done->try_send(boost::system::error_code{});
    }

    auto RunCloseAfterSignals(
        std::shared_ptr<PrismSession> Session,
        SharedErrorChannel Done,
        const std::size_t SignalCount)
        -> Net::awaitable<void>
    {
        for (std::size_t Index = 0; Index < SignalCount; ++Index)
        {
            (void)co_await Done->async_receive(Net::use_awaitable);
        }
        co_await Session->Close();
    }

    auto RunCanceledProducer(std::shared_ptr<PrismSession> Session,
                             SmallPayload Payload, SharedErrorChannel Done)
        -> Net::awaitable<void>
    {
        try
        {
            (void)co_await Session->PushData(1, Payload);
        }
        catch (...)
        {
            // 让测试继续检查被取消的生产者是否阻塞后续写入。
        }
        (void)Done->try_send(boost::system::error_code{});
    }

    auto RunSecondPush(std::shared_ptr<PrismSession> Session,
                       SharedErrorChannel Done, SmallPayload Payload)
        -> Net::awaitable<void>
    {
        const auto Ec = co_await Session->PushData(3, Payload);
        (void)Done->try_send(Ec);
    }

    /** @brief 保存取消并释放写入测试的会话和门控。 */
    struct CancelAndReleaseRequest final
    {
        Net::io_context &Ioc;
        std::shared_ptr<PrismSession> Session;
        SharedBlockingWriteTransport Transport;
        std::shared_ptr<Net::cancellation_signal> CancelSignal;
        SharedErrorChannel CanceledDone;
        SharedErrorChannel SecondDone;
        SmallPayload SecondPayload;
    };

    auto RunCancelAndRelease(CancelAndReleaseRequest Request)
        -> Net::awaitable<void>
    {
        co_await Request.Transport->WaitWriteEntered();
        Net::co_spawn(Request.Ioc,
                      RunSecondPush(Request.Session, Request.SecondDone, Request.SecondPayload),
                      Net::detached);
        // 让第二个 producer 把请求排入 writer 队列。
        co_await Net::post(Request.Ioc, Net::use_awaitable);
        co_await Net::post(Request.Ioc, Net::use_awaitable);
        Request.CancelSignal->emit(Net::cancellation_type::all);
        co_await Net::post(Request.Ioc, Net::use_awaitable);
        (void)co_await Request.CanceledDone->async_receive(Net::use_awaitable);
        Request.Transport->ReleaseWrite();
        Request.Transport->ReleaseWrite();

        Net::steady_timer Deadline(Request.Ioc);
        Deadline.expires_after(std::chrono::milliseconds(200));
        using Net::experimental::awaitable_operators::operator||;
        auto Completion = Request.SecondDone->async_receive(Net::use_awaitable) ||
                          Deadline.async_wait(Net::use_awaitable);
        const auto Result = co_await std::move(Completion);
        EXPECT_EQ(Result.index(), 0U) << "writer waited for canceled producer Consumed";
        co_await Request.Session->Close();
    }

    /** @brief 保存首个预算写入测试的会话和结果位置。 */
    struct BudgetFirstRequest final
    {
        std::shared_ptr<PrismSession> Session;
        SmallPayload Payload;
        Prism::ProtocolEc *Result;
        SharedErrorChannel Done;
    };

    auto RunBudgetFirstPush(BudgetFirstRequest Request)
        -> Net::awaitable<void>
    {
        *Request.Result = co_await Request.Session->PushData(1, Request.Payload);
        (void)Request.Done->try_send(boost::system::error_code{});
    }

    /** @brief 保存第二个预算写入测试的载体和同步状态。 */
    struct BudgetSecondRequest final
    {
        std::shared_ptr<PrismSession> Session;
        SharedBlockingWriteTransport Transport;
        SharedErrorChannel FirstDone;
        Prism::ProtocolEc *FirstResult;
        SmallPayload Payload;
    };

    auto RunBudgetSecondPush(BudgetSecondRequest Request)
        -> Net::awaitable<void>
    {
        co_await Request.Transport->WaitWriteEntered();
        const auto Second = co_await Request.Session->PushData(3, Request.Payload);
        EXPECT_EQ(Second, Prism::make_error_code(Prism::Error::BadLength));

        Request.Transport->ReleaseWrite();
        co_await Request.FirstDone->async_receive(Net::use_awaitable);
        EXPECT_FALSE(*Request.FirstResult);
        co_await Request.Session->Close();
    }

    /** @brief 保存写入异常测试的会话、载体和完成通知。 */
    struct WriterExceptionRequest final
    {
        Net::io_context &Ioc;
        std::shared_ptr<PrismSession> Session;
        std::shared_ptr<ThrowingWriteTransport> Transport;
        SharedErrorChannel Done;
        SmallPayload FirstPayload;
        SmallPayload SecondPayload;
        bool &TimedOut;
        std::array<Prism::ProtocolEc, 2> &Results;
    };

    /// 验证 writer 异常后排队请求都收到失败结果并完成关闭。
    auto RunWriterExceptionScenario(WriterExceptionRequest Request)
        -> Net::awaitable<void>
    {
        Net::co_spawn(Request.Ioc,
                      RunPushAndStore(PushStoreRequest{
                          Request.Session, 1, Request.FirstPayload,
                          &Request.Results[0], Request.Done}),
                      Net::detached);
        Net::co_spawn(Request.Ioc,
                      RunPushAndStore(PushStoreRequest{
                          Request.Session, 3, Request.SecondPayload,
                          &Request.Results[1], Request.Done}),
                      Net::detached);

        co_await Request.Transport->WaitWriteEntered();
        co_await Net::post(Request.Ioc, Net::use_awaitable);
        co_await Net::post(Request.Ioc, Net::use_awaitable);
        Request.Transport->ReleaseWrite();

        using Net::experimental::awaitable_operators::operator||;
        Net::steady_timer Deadline(Request.Ioc);
        Deadline.expires_after(std::chrono::milliseconds(200));
        auto First = co_await (Request.Done->async_receive(Net::use_awaitable) ||
                               Deadline.async_wait(Net::use_awaitable));
        if (First.index() != 0U)
        {
            Request.TimedOut = true;
            co_await Request.Session->Close();
            co_return;
        }
        Deadline.expires_after(std::chrono::milliseconds(200));
        auto Second = co_await (Request.Done->async_receive(Net::use_awaitable) ||
                                Deadline.async_wait(Net::use_awaitable));
        if (Second.index() != 0U)
        {
            Request.TimedOut = true;
            co_await Request.Session->Close();
            co_return;
        }
        co_await Request.Session->Close();
    }

    TEST(MuxWriteContract, SerializesConcurrentStreamFrames)
    {
        Net::io_context Ioc;
        auto Transport = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
        Transport->MaxWrite = 2;
        auto Session = PrismSession::Create(Transport, {});
        auto Done = std::make_shared<ErrorChannel>(Ioc.get_executor(), 2);
        const std::array<std::uint8_t, 3> FirstPayload{0xA1, 0xA2, 0xA3};
        const SmallPayload SecondPayload{0xB1, 0xB2};

        Net::co_spawn(Ioc, RunPushAndSignal(PushSignalRequest{Session, 1, FirstPayload, Done}), Net::detached);
        Net::co_spawn(Ioc, RunPushAndSignal(PushSignalRequest{Session, 3, SecondPayload, Done}), Net::detached);

        std::exception_ptr Failure;
        Net::co_spawn(Ioc, RunCloseAfterSignals(Session, Done, 2),
                      [&](std::exception_ptr Error)
                      { StopWithException(Ioc, Failure, Error); });
        Ioc.run();

        ASSERT_FALSE(Failure);
        const auto First = Prism::Mux::Smux::Detail::Codec::BuildData(1, FirstPayload);
        const auto Second = Prism::Mux::Smux::Detail::Codec::BuildData(3, SecondPayload);
        std::vector<std::uint8_t> FirstThenSecond = First;
        FirstThenSecond.insert(FirstThenSecond.end(), Second.begin(), Second.end());
        std::vector<std::uint8_t> SecondThenFirst = Second;
        SecondThenFirst.insert(SecondThenFirst.end(), First.begin(), First.end());
        EXPECT_TRUE(Transport->Written == FirstThenSecond || Transport->Written == SecondThenFirst);
    }


    TEST(MuxWriteContract, SerializesConcurrentDataFinAndRstFrames)
    {
        Net::io_context Ioc;
        auto Transport = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
        Transport->MaxWrite = 2;
        auto Session = PrismSession::Create(Transport, {});
        auto Done = std::make_shared<ErrorChannel>(Ioc.get_executor(), 3);
        const std::array<std::uint8_t, 3> Payload{0x11, 0x12, 0x13};

        Net::co_spawn(Ioc, RunPushAndSignal(PushSignalRequest{Session, 1, Payload, Done}), Net::detached);
        Net::co_spawn(Ioc, RunSendFinAndSignal(Session, Done), Net::detached);
        Net::co_spawn(Ioc, RunSendRstAndSignal(Session, Done), Net::detached);

        std::exception_ptr Failure;
        Net::co_spawn(Ioc, RunCloseAfterSignals(Session, Done, 3),
                      [&](std::exception_ptr Error)
                      { StopWithException(Ioc, Failure, Error); });
        Ioc.run();

        ASSERT_FALSE(Failure);
        const auto Data = Prism::Mux::Smux::Detail::Codec::BuildData(1, Payload);
        const auto Fin = Prism::Mux::Smux::Detail::Codec::BuildFin(1);
        const auto Rst = Prism::Mux::Smux::Detail::Codec::BuildRst(3);
        EXPECT_TRUE(FramesAreConcatenated(Transport->Written, {Data, Fin, Rst}));
    }


    TEST(MuxWriteContract, CanceledProducerDoesNotBlockFollowingWrites)
    {
        // P-H17：首个 producer 在 writer 已开始写入时被取消，writer 不能再等待
        // 一个永远不会到达的 Consumed 确认；后续排队帧必须在释放底层写入后完成。
        Net::io_context Ioc;
        auto Transport = std::make_shared<BlockingWriteTransport>(Ioc.get_executor());
        auto Session = PrismSession::Create(Transport, {});
        auto CancelSignal = std::make_shared<Net::cancellation_signal>();
        auto CanceledDone = std::make_shared<ErrorChannel>(Ioc.get_executor(), 1);
        auto SecondDone = std::make_shared<ErrorChannel>(Ioc.get_executor(), 1);

        const SmallPayload FirstPayload{0xA1, 0xA2};
        const SmallPayload SecondPayload{0xB1, 0xB2};
        Net::co_spawn(Ioc, RunCanceledProducer(Session, FirstPayload, CanceledDone),
                      Net::bind_cancellation_slot(CancelSignal->slot(), Net::detached));

        std::exception_ptr Failure;
        Net::co_spawn(Ioc,
                      RunCancelAndRelease(CancelAndReleaseRequest{
                          Ioc, Session, Transport, CancelSignal, CanceledDone, SecondDone, SecondPayload}),
                      [&](std::exception_ptr Error)
                      { StopWithException(Ioc, Failure, Error); });
        Ioc.run();
        ASSERT_FALSE(Failure);
    }

    TEST(MuxWriteContract, RejectsQueuedWritesBeyondSessionBudget)
    {
        Net::io_context Ioc;
        auto Transport = std::make_shared<BlockingWriteTransport>(Ioc.get_executor());
        Prism::Mux::SessOpts Options{};
        Options.MaxPendingWriteBytes = Prism::Mux::Smux::FrameHdrsize + 2;
        auto Session = PrismSession::Create(Transport, Options);
        auto FirstDone = std::make_shared<ErrorChannel>(Ioc.get_executor(), 1);
        Prism::ProtocolEc FirstResult;

        const SmallPayload FirstPayload{0xC1, 0xC2};
        const SmallPayload SecondPayload{0xD1, 0xD2};
        Net::co_spawn(Ioc,
                      RunBudgetFirstPush(BudgetFirstRequest{Session, FirstPayload, &FirstResult, FirstDone}),
                      Net::detached);

        std::exception_ptr Failure;
        Net::co_spawn(Ioc,
                      RunBudgetSecondPush(BudgetSecondRequest{
                          Session, Transport, FirstDone, &FirstResult, SecondPayload}),
                      [&](std::exception_ptr Error)
                      { StopWithException(Ioc, Failure, Error); });
        Ioc.run();

        EXPECT_FALSE(Failure);
    }

    TEST(MuxWriteContract, CompletesQueuedWritesAfterTransportException)
    {
        Net::io_context Ioc;
        auto Transport = std::make_shared<ThrowingWriteTransport>(Ioc.get_executor());
        auto Session = PrismSession::Create(Transport, {});
        auto Done = std::make_shared<ErrorChannel>(Ioc.get_executor(), 2);
        const SmallPayload FirstPayload{0xE1U, 0xE2U};
        const SmallPayload SecondPayload{0xF1U, 0xF2U};
        bool TimedOut = false;
        std::array<Prism::ProtocolEc, 2> Results{};

        std::exception_ptr Failure;
        Net::co_spawn(Ioc, RunWriterExceptionScenario(WriterExceptionRequest{
                          Ioc, Session, Transport, Done, FirstPayload, SecondPayload,
                          TimedOut, Results}),
                      [&](std::exception_ptr Error)
                      { StopWithException(Ioc, Failure, Error); });
        Ioc.run();

        ASSERT_FALSE(Failure);
        EXPECT_FALSE(TimedOut);
        EXPECT_EQ(Results[0], Prism::make_error_code(Prism::Error::IoError));
        EXPECT_EQ(Results[1], Prism::make_error_code(Prism::Error::IoError));
        EXPECT_FALSE(Session->IsOpen());
    }

} // namespace
