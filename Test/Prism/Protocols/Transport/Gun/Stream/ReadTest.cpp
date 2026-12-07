/**
 * @file ReadTest.cpp
 * @brief gRPC read completion 在 HTTP/2 帧处理后的 EOF 与 native 终态契约。
 */

#include <Prism/Contracts/Io/Result.hpp>
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Http/V2/Types.hpp>
#include <Prism/Protocols/Http/V2/Wire/Frame.hpp>
#include <Prism/Protocols/Transport/Gun/Detail/Action.hpp>
#include <Prism/Protocols/Transport/Gun/Detail/Driver.hpp>
#include <Prism/Protocols/Transport/Gun/GrpcApi.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "FrameScan.hpp"

namespace
{
    namespace H2 = Prism::Http2;
    namespace Grpc = Prism::Gun::Grpc;

    using ReadSignal = boost::asio::experimental::channel<void(boost::system::error_code)>;

    /** @brief 交付读取结果并通知测试等待者。 */
    class ReadDelivery final
        : public Prism::Transport::Detail::AssociatedCompletion<Prism::IoTransport::Completion>
    {
    public:
        ReadDelivery(Prism::IoTransport::Completion Handler, std::shared_ptr<ReadSignal> Signal)
            : AssociatedCompletion(std::move(Handler)), Signal_(std::move(Signal))
        {
        }

        auto operator()(Prism::IoResult Value)
            -> void
        {
            std::move(Handler_)(std::move(Value));
            (void)Signal_->try_send(boost::system::error_code{});
        }

    private:
        std::shared_ptr<ReadSignal> Signal_;
    };

    /** @brief 提供尾部字节和终态的测试载体。 */
    class TailCarrier final : public Prism::IoTransport
    {
    public:
        TailCarrier(ExecutorType Executor, std::vector<std::byte> Bytes, Prism::Fault::Failure End)
            : IoTransport(std::move(Executor)), Bytes_(std::move(Bytes)), End_(End),
              PendingReadNotify_(this->Executor(), 1), DataWriteNotify_(this->Executor(), 1)
        {
        }

        [[nodiscard]] auto CloseCount() const noexcept
            -> std::size_t
        {
            return CloseCount_;
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return CloseCount_ == 0U;
        }

        auto HoldNextReadForInjection()
            -> void
        {
            HoldAfterInput_ = true;
        }

        [[nodiscard]] auto Written() const noexcept
            -> const std::vector<std::byte>&
        {
            return Written_;
        }

        [[nodiscard]] auto WaitForDataWrite()
            -> boost::asio::awaitable<bool>
        {
            co_await boost::asio::dispatch(Executor(), boost::asio::use_awaitable);
            while (!DataWriteSeen_)
            {
                boost::system::error_code Error;
                co_await DataWriteNotify_.async_receive(
                    boost::asio::redirect_error(boost::asio::use_awaitable, Error));
                if (Error)
                    co_return false;
            }
            co_return true;
        }

        [[nodiscard]] auto WaitForPendingRead()
            -> boost::asio::awaitable<bool>
        {
            co_await boost::asio::dispatch(Executor(), boost::asio::use_awaitable);
            while (!PendingRead_)
            {
                boost::system::error_code Error;
                co_await PendingReadNotify_.async_receive(
                    boost::asio::redirect_error(boost::asio::use_awaitable, Error));
                if (Error)
                    co_return false;
            }
            co_return true;
        }

        /** @brief 模拟底层 completion 误报字节数，不访问越界缓冲。 */
        [[nodiscard]] auto InjectInvalidReadCount()
            -> bool
        {
            if (!PendingRead_)
                return false;
            auto Handler = std::move(*PendingRead_);
            PendingRead_.reset();
            HoldAfterInput_ = false;
            PostResult(Executor(), std::move(Handler), {PendingReadCapacity_ + 1U, {}});
            return true;
        }

        [[nodiscard]] auto InjectInvalidReadCountAndWait()
            -> boost::asio::awaitable<bool>
        {
            if (!PendingRead_)
                co_return false;
            auto Handler = std::move(*PendingRead_);
            PendingRead_.reset();
            HoldAfterInput_ = false;
            auto Signal = std::make_shared<ReadSignal>(Executor(), 1);
            Completion Delivery(ReadDelivery(std::move(Handler), Signal));
            PostResult(Executor(), std::move(Delivery), {PendingReadCapacity_ + 1U, {}});
            boost::system::error_code Error;
            co_await Signal->async_receive(boost::asio::redirect_error(boost::asio::use_awaitable, Error));
            co_return !Error;
        }

    private:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (Offset_ == Bytes_.size() && HoldAfterInput_)
            {
                PendingReadCapacity_ = Buffer.size();
                PendingRead_.emplace(std::move(Handler));
                (void)PendingReadNotify_.try_send(boost::system::error_code{});
                return;
            }
            const auto Count = (std::min)(Buffer.size(), Bytes_.size() - Offset_);
            std::copy_n(Bytes_.begin() + static_cast<std::ptrdiff_t>(Offset_), Count, Buffer.begin());
            Offset_ += Count;
            const auto Failure = SelectTerminalFailure(Offset_ == Bytes_.size(), End_);
            PostResult(Executor(), std::move(Handler), {Count, Failure});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Written_.insert(Written_.end(), Buffer.begin(), Buffer.end());
            if (HasStreamFrame(Buffer, H2::Detail::FrameType::Data, 0))
            {
                DataWriteSeen_ = true;
                (void)DataWriteNotify_.try_send(boost::system::error_code{});
            }
            PostResult(Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            ++CloseCount_;
            if (PendingRead_)
            {
                auto Handler = std::move(*PendingRead_);
                PendingRead_.reset();
                PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::Canceled}});
            }
            PendingReadNotify_.close();
            DataWriteNotify_.close();
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

        std::vector<std::byte> Bytes_;
        Prism::Fault::Failure End_;
        std::size_t Offset_{0};
        std::size_t CloseCount_{0};
        std::optional<Completion> PendingRead_;
        std::size_t PendingReadCapacity_{0};
        boost::asio::experimental::channel<void(boost::system::error_code)> PendingReadNotify_;
        boost::asio::experimental::channel<void(boost::system::error_code)> DataWriteNotify_;
        std::vector<std::byte> Written_;
        bool HoldAfterInput_{false};
        bool DataWriteSeen_{false};
    };

    /** @brief 记录尾部读取和载体关闭排空结果。 */
    struct TailOutcome final
    {
        bool Accepted{false};
        Prism::Fault::Failure AcceptFailure{};
        std::string Payload;
        Prism::IoResult First{};
        Prism::IoResult Terminal{};
        Prism::IoResult Sticky{};
        bool Closed{false};
        bool Drained{false};
        bool Retired{false};
        bool Injected{false};
        Prism::IoResult ResponseWrite{};
        Prism::Fault::Failure DrainFailure{};
    };

    [[nodiscard]] auto MakeTailWire(boost::asio::io_context& Io, const TailKind Kind)
        -> std::vector<std::byte>
    {
        H2::Session Sender(Io.get_executor(), false);
        const bool IsAfterEof =
            Kind == TailKind::InjectedAfterEof || Kind == TailKind::InjectedAfterEofPending;
        const bool IsInjected =
            Kind == TailKind::InjectedReadCount || Kind == TailKind::InjectedEmpty || IsAfterEof;
        if (IsInjected)
        {
            std::uint32_t Window = 0U;
            if (Kind == TailKind::InjectedAfterEof)
            {
                Window = 65535U;
            }
            else if (Kind == TailKind::InjectedAfterEofPending)
            {
                Window = 5U;
            }
            const std::array<H2::SettingsEntry, 1> Settings{{{H2::SettingsInitialWindowSize, Window}}};
            Sender.SendSettings(Settings);
        }
        else
            Sender.SendSettings();
        const auto Stream = Sender.OpenStream(Grpc::MakeRequestHeaders("/GunService/Tun", "gun"), false);
        if (!Stream)
            return {};
        constexpr std::string_view Text{"complete-before-bad-tail"};
        const bool HasNoCompleteMessage = Kind == TailKind::OnlyPartial || Kind == TailKind::InjectedEmpty;
        auto Data = EncodeTailData(HasNoCompleteMessage, Text);
        if (Kind == TailKind::Malformed)
            Data.insert(Data.end(), {std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}});
        else if (!IsInjected)
            Data.insert(Data.end(), {std::byte{0}, std::byte{0}});
        const bool EndStream = Kind == TailKind::StreamEnd || Kind == TailKind::OnlyPartial || IsAfterEof;
        if (Kind != TailKind::InjectedEmpty)
        {
            if (Sender.SubmitData(*Stream, Data, EndStream) != H2::SubmitDataStatus::Accepted)
                return {};
        }
        std::vector<std::byte> Wire;
        if (!Sender.Collect(Wire))
            return {};
        return Wire;
    }

    auto ReadTail(std::shared_ptr<TailCarrier> Carrier)
        -> boost::asio::awaitable<TailOutcome>
    {
        TailOutcome Result;
        auto Accepted = co_await Grpc::GrpcStream::Accept(Carrier, Grpc::Config{});
        if (!Accepted)
        {
            Result.AcceptFailure = Accepted.error();
            co_return Result;
        }
        Result.Accepted = true;
        auto Stream = std::move(*Accepted);
        std::array<std::byte, 128> Buffer{};
        Result.First = co_await Stream->ReadSome(Buffer);
        if (Result.First.Bytes <= Buffer.size())
            Result.Payload.assign(reinterpret_cast<const char*>(Buffer.data()), Result.First.Bytes);
        Result.Terminal = co_await Stream->ReadSome(Buffer);
        Result.Sticky = co_await Stream->ReadSome(Buffer);
        Result.Closed = static_cast<bool>(Stream->Close());
        const auto Drain = co_await Stream->Activity()->Drain();
        Result.Drained = static_cast<bool>(Drain);
        if (!Drain)
            Result.DrainFailure = Drain.error();
        Result.Retired = Stream->Activity()->IsRetired();
        co_return Result;
    }

    /** @brief 记录 EOF 与关闭失败场景的结果。 */
    struct EofFailureOutcome final
    {
        bool Accepted{false};
        bool DataSeen{false};
        bool ShutdownPending{false};
        bool Injected{false};
        bool LaterShutdownSucceeded{false};
        bool Closed{false};
        bool Drained{false};
        bool Retired{false};
        std::string Payload;
        Prism::Fault::Failure AcceptFailure{};
        Prism::Fault::Failure RecordedFailure{};
        Prism::Fault::Failure LaterShutdownFailure{};
        Prism::Fault::Failure DrainFailure{};
        Prism::IoResult FirstRead{};
        Prism::IoResult Eof{};
        Prism::IoResult Sticky{};
        Prism::IoResult PendingWrite{};
        Prism::IoResult PendingFin{};
        Prism::IoResult PendingFinAgain{};
        Prism::IoResult LaterWrite{};
        std::size_t WriteCompletions{0};
        std::size_t FinCompletions{0};
        std::size_t FinAgainCompletions{0};
    };

    auto ReadAfterPublishedEof(std::shared_ptr<TailCarrier> Carrier, const bool HasPending)
        -> boost::asio::awaitable<EofFailureOutcome>
    {
        EofFailureOutcome Result;
        auto Accepted = co_await Grpc::GrpcStream::Accept(Carrier, Grpc::Config{});
        if (!Accepted)
        {
            Result.AcceptFailure = Accepted.error();
            co_return Result;
        }
        Result.Accepted = true;
        auto Stream = std::move(*Accepted);
        std::array<std::byte, 128> Buffer{};
        Result.FirstRead = co_await Stream->ReadSome(Buffer);
        if (Result.FirstRead.Bytes <= Buffer.size())
            Result.Payload.assign(reinterpret_cast<const char*>(Buffer.data()), Result.FirstRead.Bytes);
        Result.Eof = co_await Stream->ReadSome(Buffer);

        using ResultChannel =
            boost::asio::experimental::channel<void(boost::system::error_code, Prism::IoResult)>;
        auto Write = std::make_shared<ResultChannel>(Stream->Executor(), 1);
        auto Fin = std::make_shared<ResultChannel>(Stream->Executor(), 1);
        auto FinAgain = std::make_shared<ResultChannel>(Stream->Executor(), 1);
        auto WriteCount = std::make_shared<std::size_t>(0);
        auto FinCount = std::make_shared<std::size_t>(0);
        auto FinAgainCount = std::make_shared<std::size_t>(0);
        const std::array<std::byte, 2> Response{std::byte{'o'}, std::byte{'k'}};
        const bool ReadPending = co_await Carrier->WaitForPendingRead();
        if (ReadPending && HasPending)
        {
            Stream->WriteSome(Response,
                [Write, WriteCount](Prism::IoResult Value)
                {
                    ++*WriteCount;
                    (void)Write->try_send(boost::system::error_code{}, Value);
                });
            Result.DataSeen = co_await Carrier->WaitForDataWrite();
            if (Result.DataSeen)
            {
                Stream->WriteShutdown(
                    [Fin, FinCount](Prism::IoResult Value)
                    {
                        ++*FinCount;
                        (void)Fin->try_send(boost::system::error_code{}, Value);
                    });
                Stream->WriteShutdown(
                    [FinAgain, FinAgainCount](Prism::IoResult Value)
                    {
                        ++*FinAgainCount;
                        (void)FinAgain->try_send(boost::system::error_code{}, Value);
                    });
                co_await boost::asio::post(Stream->Executor(), boost::asio::use_awaitable);
                Result.ShutdownPending = !Fin->ready() && !FinAgain->ready();
            }
        }
        if (ReadPending && (!HasPending || Result.DataSeen))
        {
            Result.Injected = co_await Carrier->InjectInvalidReadCountAndWait();
            const auto Activity = std::dynamic_pointer_cast<Grpc::Detail::GrpcAction>(Stream->Activity());
            if (Activity)
                Result.RecordedFailure = Activity->Failure();
            if (Result.Injected && HasPending)
            {
                Result.PendingWrite = co_await Write->async_receive(boost::asio::use_awaitable);
                Result.PendingFin = co_await Fin->async_receive(boost::asio::use_awaitable);
                Result.PendingFinAgain = co_await FinAgain->async_receive(boost::asio::use_awaitable);
            }
            if (Result.Injected)
            {
                Result.LaterWrite = co_await Stream->WriteSome(Response);
                const auto LaterFin = co_await Stream->WriteShutdown();
                Result.LaterShutdownSucceeded = static_cast<bool>(LaterFin);
                if (!LaterFin)
                    Result.LaterShutdownFailure = LaterFin.error();
                Result.Sticky = co_await Stream->ReadSome(Buffer);
            }
        }
        Result.Closed = static_cast<bool>(Stream->Close());
        const auto Drained = co_await Stream->Activity()->Drain();
        Result.Drained = static_cast<bool>(Drained);
        if (!Drained)
            Result.DrainFailure = Drained.error();
        Result.Retired = Stream->Activity()->IsRetired();
        Result.WriteCompletions = *WriteCount;
        Result.FinCompletions = *FinCount;
        Result.FinAgainCompletions = *FinAgainCount;
        co_return Result;
    }

    auto ReadAfterInjectedFailure(std::shared_ptr<TailCarrier> Carrier)
        -> boost::asio::awaitable<TailOutcome>
    {
        TailOutcome Result;
        auto Accepted = co_await Grpc::GrpcStream::Accept(Carrier, Grpc::Config{});
        if (!Accepted)
        {
            Result.AcceptFailure = Accepted.error();
            co_return Result;
        }
        Result.Accepted = true;
        auto Stream = std::move(*Accepted);
        const std::array<std::byte, 2> Response{std::byte{'o'}, std::byte{'k'}};
        if (co_await Carrier->WaitForPendingRead())
        {
            using CompletionChannel =
                boost::asio::experimental::channel<void(boost::system::error_code, Prism::IoResult)>;
            auto Written = std::make_shared<CompletionChannel>(Stream->Executor(), 1);
            // 零发送窗口使写回执成为故障已被读驱动处理的同步信号。
            boost::asio::co_spawn(Stream->Executor(), Stream->WriteSome(Response),
                [Written](std::exception_ptr Error, Prism::IoResult Value)
                {
                    if (Error)
                        Value.Failure = {Prism::Fault::Code::IoError};
                    (void)Written->try_send(boost::system::error_code{}, Value);
                });
            Result.Injected = Carrier->InjectInvalidReadCount();
            if (Result.Injected)
                Result.ResponseWrite = co_await Written->async_receive(boost::asio::use_awaitable);
        }
        if (Result.Injected)
        {
            std::array<std::byte, 128> Buffer{};
            Result.First = co_await Stream->ReadSome(Buffer);
            if (Result.First.Bytes <= Buffer.size())
                Result.Payload.assign(reinterpret_cast<const char*>(Buffer.data()), Result.First.Bytes);
            Result.Terminal = co_await Stream->ReadSome(Buffer);
            Result.Sticky = co_await Stream->ReadSome(Buffer);
        }
        Result.Closed = static_cast<bool>(Stream->Close());
        const auto Drain = co_await Stream->Activity()->Drain();
        Result.Drained = static_cast<bool>(Drain);
        if (!Drain)
            Result.DrainFailure = Drain.error();
        Result.Retired = Stream->Activity()->IsRetired();
        co_return Result;
    }
} // namespace

TEST(GunGrpcContract, ReadDriverConsumesFramesBeforeEof)
{
    boost::asio::io_context Io;
    const auto Input = MakeGrpcSettingsWire(Io);
    ASSERT_FALSE(Input.empty());

    H2::Session Server(Io.get_executor(), true);
    const Grpc::Detail::GrpcReadCompletion Completion{std::span<const std::byte>(Input),
        Prism::IoResult{Input.size(), {Prism::Fault::Code::Eof}}};

    const auto Step = Grpc::Detail::ProcessGrpcReadCompletion(Server, Completion);
    const auto SettingsAckSeen = CountSettingsAcknowledgments(Server);

    EXPECT_TRUE(Step.Terminal);
    EXPECT_EQ(Step.Failure.Code, Prism::Fault::Code::Eof);
    EXPECT_EQ(SettingsAckSeen, 1U);
}

TEST(GunGrpcContract, ReadDriverConsumesFramesBeforeNativeFailure)
{
    boost::asio::io_context Io;
    const auto Input = MakeGrpcSettingsWire(Io);
    ASSERT_FALSE(Input.empty());

    H2::Session Server(Io.get_executor(), true);
    const auto Native = std::make_error_code(std::errc::connection_reset);
    const Grpc::Detail::GrpcReadCompletion Completion{std::span<const std::byte>(Input),
        Prism::IoResult{Input.size(), Prism::Fault::FromNative(Native)}};

    const auto Step = Grpc::Detail::ProcessGrpcReadCompletion(Server, Completion);
    const auto SettingsAckSeen = CountSettingsAcknowledgments(Server);

    EXPECT_TRUE(Step.Terminal);
    EXPECT_EQ(Step.Failure.Native, Native);
    EXPECT_EQ(SettingsAckSeen, 1U);
}

TEST(GunGrpcContract, CompleteMessagePrecedesMalformedOrIncompleteTail)
{
    for (const auto Kind : {TailKind::Malformed, TailKind::StreamEnd, TailKind::CarrierEof})
    {
        SCOPED_TRACE(static_cast<int>(Kind));
        boost::asio::io_context Io;
        auto Wire = MakeTailWire(Io, Kind);
        ASSERT_FALSE(Wire.empty());
        const auto End = SelectTailEnd(Kind == TailKind::CarrierEof);
        auto Carrier = std::make_shared<TailCarrier>(Io.get_executor(), std::move(Wire), End);
        std::optional<TailOutcome> Result;
        std::exception_ptr Exception;
        boost::asio::co_spawn(Io, ReadTail(Carrier),
            [&Result, &Exception](std::exception_ptr Error, TailOutcome Value)
            {
                Exception = std::move(Error);
                if (!Exception)
                    Result.emplace(std::move(Value));
            });
        Io.run();
        if (Exception)
            std::rethrow_exception(Exception);
        ASSERT_TRUE(Result);
        ASSERT_TRUE(Result->Accepted) << static_cast<int>(Result->AcceptFailure.Code);
        EXPECT_EQ(Result->Payload, "complete-before-bad-tail");
        EXPECT_EQ(Result->First.Bytes, Result->Payload.size());
        EXPECT_FALSE(Result->First.Failure.Failed());
        EXPECT_EQ(Result->Terminal.Failure.Code, Prism::Fault::Code::ProtocolError);
        EXPECT_EQ(Result->Sticky.Failure.Code, Prism::Fault::Code::ProtocolError);
        EXPECT_EQ(Result->Terminal.Bytes, 0U);
        EXPECT_EQ(Result->Sticky.Bytes, 0U);
        EXPECT_TRUE(Result->Closed);
        EXPECT_FALSE(Result->Drained);
        EXPECT_EQ(Result->DrainFailure.Code, Prism::Fault::Code::ProtocolError);
        EXPECT_TRUE(Result->Retired);
        EXPECT_EQ(Carrier->CloseCount(), 1U);
    }
}

TEST(GunGrpcContract, IncompleteMessageWithoutPrefixRejectsAdmission)
{
    boost::asio::io_context Io;
    auto Wire = MakeTailWire(Io, TailKind::OnlyPartial);
    ASSERT_FALSE(Wire.empty());
    auto Carrier = std::make_shared<TailCarrier>(Io.get_executor(), std::move(Wire), Prism::Fault::Failure{});
    std::optional<TailOutcome> Result;
    std::exception_ptr Exception;
    boost::asio::co_spawn(Io, ReadTail(Carrier),
        [&Result, &Exception](std::exception_ptr Error, TailOutcome Value)
        {
            Exception = std::move(Error);
            if (!Exception)
                Result.emplace(std::move(Value));
        });
    Io.run();
    if (Exception)
        std::rethrow_exception(Exception);
    ASSERT_TRUE(Result);
    EXPECT_FALSE(Result->Accepted);
    EXPECT_EQ(Result->AcceptFailure.Code, Prism::Fault::Code::ProtocolError);
    EXPECT_EQ(Carrier->CloseCount(), 1U);
    EXPECT_TRUE(Carrier->Activity()->IsRetired());
}

TEST(GunGrpcContract, AcceptedMessagePrecedesInjectedReadProcessingFailure)
{
    for (const auto Kind : {TailKind::InjectedReadCount, TailKind::InjectedEmpty})
    {
        SCOPED_TRACE(static_cast<int>(Kind));
        boost::asio::io_context Io;
        auto Wire = MakeTailWire(Io, Kind);
        ASSERT_FALSE(Wire.empty());
        auto Carrier =
            std::make_shared<TailCarrier>(Io.get_executor(), std::move(Wire), Prism::Fault::Failure{});
        Carrier->HoldNextReadForInjection();
        std::optional<TailOutcome> Result;
        std::exception_ptr Exception;
        boost::asio::co_spawn(Io, ReadAfterInjectedFailure(Carrier),
            [&Result, &Exception](std::exception_ptr Error, TailOutcome Value)
            {
                Exception = std::move(Error);
                if (!Exception)
                    Result.emplace(std::move(Value));
            });
        Io.run();
        if (Exception)
            std::rethrow_exception(Exception);
        ASSERT_TRUE(Result);
        ASSERT_TRUE(Result->Accepted) << static_cast<int>(Result->AcceptFailure.Code);
        ASSERT_TRUE(Result->Injected);
        EXPECT_EQ(Result->ResponseWrite.Failure.Code, Prism::Fault::Code::IoError);
        if (Kind == TailKind::InjectedReadCount)
        {
            EXPECT_EQ(Result->Payload, "complete-before-bad-tail");
            EXPECT_EQ(Result->First.Bytes, Result->Payload.size());
            EXPECT_FALSE(Result->First.Failure.Failed());
        }
        else
        {
            EXPECT_EQ(Result->First.Bytes, 0U);
            EXPECT_EQ(Result->First.Failure.Code, Prism::Fault::Code::IoError);
        }
        EXPECT_EQ(Result->Terminal.Bytes, 0U);
        EXPECT_EQ(Result->Terminal.Failure.Code, Prism::Fault::Code::IoError);
        EXPECT_EQ(Result->Sticky.Bytes, 0U);
        EXPECT_EQ(Result->Sticky.Failure.Code, Result->Terminal.Failure.Code);
        EXPECT_EQ(Result->Sticky.Failure.Native, Result->Terminal.Failure.Native);
        EXPECT_TRUE(Result->Closed);
        EXPECT_FALSE(Result->Drained);
        EXPECT_EQ(Result->DrainFailure.Code, Prism::Fault::Code::IoError);
        EXPECT_TRUE(Result->Retired);
        EXPECT_EQ(Carrier->CloseCount(), 1U);
    }
}

TEST(GunGrpcContract, PublishedEofKeepsReadTerminalAndFailsWritesAfterProcessingError)
{
    for (const auto Kind : {TailKind::InjectedAfterEof, TailKind::InjectedAfterEofPending})
    {
        SCOPED_TRACE(static_cast<int>(Kind));
        boost::asio::io_context Io;
        auto Wire = MakeTailWire(Io, Kind);
        ASSERT_FALSE(Wire.empty());
        auto Carrier =
            std::make_shared<TailCarrier>(Io.get_executor(), std::move(Wire), Prism::Fault::Failure{});
        Carrier->HoldNextReadForInjection();
        std::optional<EofFailureOutcome> Result;
        std::exception_ptr Exception;
        const bool HasPending = Kind == TailKind::InjectedAfterEofPending;
        boost::asio::co_spawn(Io, ReadAfterPublishedEof(Carrier, HasPending),
            [&Result, &Exception](std::exception_ptr Error, EofFailureOutcome Value)
            {
                Exception = std::move(Error);
                if (!Exception)
                    Result.emplace(std::move(Value));
            });
        Io.run();
        if (Exception)
            std::rethrow_exception(Exception);
        ASSERT_TRUE(Result);
        ASSERT_TRUE(Result->Accepted) << static_cast<int>(Result->AcceptFailure.Code);
        ASSERT_TRUE(Result->Injected);
        EXPECT_EQ(Result->Payload, "complete-before-bad-tail");
        EXPECT_EQ(Result->FirstRead.Bytes, Result->Payload.size());
        EXPECT_FALSE(Result->FirstRead.Failure.Failed());
        EXPECT_EQ(Result->Eof.Bytes, 0U);
        EXPECT_EQ(Result->Eof.Failure.Code, Prism::Fault::Code::Eof);
        EXPECT_EQ(Result->RecordedFailure.Code, Prism::Fault::Code::IoError);
        if (HasPending)
        {
            EXPECT_TRUE(Result->DataSeen);
            EXPECT_TRUE(Result->ShutdownPending);
            EXPECT_EQ(Result->PendingWrite.Bytes, 0U);
            EXPECT_EQ(Result->PendingWrite.Failure.Code, Prism::Fault::Code::IoError);
            EXPECT_EQ(Result->PendingFin.Failure.Code, Prism::Fault::Code::IoError);
            EXPECT_EQ(Result->PendingFinAgain.Failure.Code, Prism::Fault::Code::IoError);
            EXPECT_EQ(Result->WriteCompletions, 1U);
            EXPECT_EQ(Result->FinCompletions, 1U);
            EXPECT_EQ(Result->FinAgainCompletions, 1U);
        }
        EXPECT_EQ(Result->LaterWrite.Bytes, 0U);
        EXPECT_EQ(Result->LaterWrite.Failure.Code, Prism::Fault::Code::IoError);
        EXPECT_FALSE(Result->LaterShutdownSucceeded);
        EXPECT_EQ(Result->LaterShutdownFailure.Code, Prism::Fault::Code::IoError);
        EXPECT_EQ(Result->Sticky.Bytes, 0U);
        EXPECT_EQ(Result->Sticky.Failure.Code, Prism::Fault::Code::Eof);
        EXPECT_FALSE(
            HasStreamFrame(Carrier->Written(), H2::Detail::FrameType::Headers, H2::Detail::FlagEndStream));
        EXPECT_TRUE(Result->Closed);
        EXPECT_FALSE(Result->Drained);
        EXPECT_EQ(Result->DrainFailure.Code, Prism::Fault::Code::IoError);
        EXPECT_TRUE(Result->Retired);
        EXPECT_EQ(Carrier->CloseCount(), 1U);
    }
}
