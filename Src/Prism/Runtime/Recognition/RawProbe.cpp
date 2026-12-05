/** @file RawProbe.cpp @brief 单端口入口明文与 TLS 探测实现。 */
#include <Prism/Runtime/Recognition/RawProbe.hpp>

#include <Prism/Foundation/Fault/Handling.hpp>
#include <Prism/Runtime/Recognition/ProbeBuf.hpp>
#include <Prism/Runtime/Recognition/TlsLimits.hpp>

#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <cstddef>
#include <chrono>
#include <memory>
#include <span>
#include <system_error>
#include <utility>

namespace Prism::Recognition
{
    namespace
    {
        /** @brief 检查 0x16 后的 TLS 主版本字节是否与 TLS record 头一致。 */
        [[nodiscard]] auto HasTlsVersionMismatch(const std::span<const std::byte> Data) noexcept
            -> bool
        {
            return Data.size() >= 2U && std::to_integer<unsigned char>(Data[1]) != 0x03U;
        }

        /** @brief 检查 TLS record 头的类型、版本主字节和载荷边界。 */
        [[nodiscard]] auto HasPlausibleTlsRecordHeader(const std::span<const std::byte> Data) noexcept
            -> bool
        {
            if (Data.size() < TlsRecordHeaderSize)
            {
                return false;
            }
            const auto PayloadSize =
                (std::to_integer<unsigned char>(Data[3]) << 8U) | std::to_integer<unsigned char>(Data[4]);
            return Data[0] == std::byte{0x16} && Data[1] == std::byte{0x03} && PayloadSize != 0U &&
                PayloadSize <= MaxTlsRecordPayload;
        }

        /**
         * @brief 期限到达时请求取消和关闭载体，再让竞速汇合读取。
         * @param Timer 借用的期限计时器，须活到等待结束。
         * @param Transport 按值持有的入站载体。
         * @return 等待期限或取消；期限到达时返回首先发生的提交错误。
         * @note 取消受理不代表底层取消成功，关闭必须独立提交；取消计时器会传播等待异常。
         */
        [[nodiscard]] auto CancelOnTimeout(Net::steady_timer& Timer, Prism::SharedIoCarrier Transport)
            -> Net::awaitable<Prism::IoCarrier::ControlResult>
        {
            co_await Timer.async_wait(Net::use_awaitable);
            const auto Cancelled = Transport->Cancel();
            const auto Closed = Transport->Close();
            if (!Cancelled)
            {
                co_return Cancelled;
            }
            co_return Closed;
        }

        /**
         * @brief 附加预读回放；失败时保留原载体与先发生的错误。
         * @param Buffer 同步借用的预读缓冲。
         * @param Result 按值接收的探测结果和载体。
         * @return 附加回放后的结果，失败时返回拒绝结果。
         */
        [[nodiscard]] auto ReplayResult(ProbeBuf& Buffer, RawIngressProbeResult Result)
            -> RawIngressProbeResult
        {
            auto Replay = Buffer.Replay(Result.Transport);
            if (Replay)
            {
                Result.Transport = std::move(*Replay);
                return Result;
            }

            const auto Failure = Replay.error();
            auto PriorCode = Prism::Fault::Code::Success;
            if (Result.NativeError)
            {
                PriorCode = Prism::Fault::ToCode(Result.NativeError);
            }
            if (Result.Code == Prism::Fault::Code::Success)
            {
                const bool HasPriorFailure =
                    PriorCode != Prism::Fault::Code::Success && PriorCode != Prism::Fault::Code::Eof;
                if (HasPriorFailure)
                {
                    Result.Code = PriorCode;
                }
                else
                {
                    Result.Code = Failure.Code;
                    Result.NativeError = Failure.Native;
                }
            }
            Result.Kind = RawIngressKind::Rejected;
            return Result;
        }
    } // namespace

    auto RawProbe::Run(RawIngressProbeRequest Request)
        -> Net::awaitable<RawIngressProbeResult>
    {
        if (!Request.Transport)
        {
            co_return Rejected(RejectedInput{{},
                                             Prism::Fault::Code::InvalidArgument,
                                             std::make_error_code(std::errc::bad_file_descriptor)});
        }

        if (!Request.Bytes)
        {
            const auto Inbound = std::move(Request.Transport);
            if (Inbound)
            {
                (void)Inbound->Close();
            }
            co_return Rejected(RejectedInput{{},
                                             Prism::Fault::Code::InvalidArgument,
                                             std::make_error_code(std::errc::invalid_argument)});
        }

        auto Buffer = std::make_shared<ProbeBuf>(MaxTlsClientHelloBytes, std::move(Request.Bytes));
        if (Request.Timeout <= std::chrono::milliseconds::zero())
        {
            co_return co_await Inspect(Request.Transport, std::move(Buffer));
        }

        Net::steady_timer Timer(Request.Transport->Executor());
        Timer.expires_after(Request.Timeout);
        using Net::experimental::awaitable_operators::operator||;
        auto Race = co_await (Inspect(Request.Transport, Buffer) || CancelOnTimeout(Timer, Request.Transport));
        if (Race.index() == 0)
        {
            co_return std::get<0>(std::move(Race));
        }

        const auto Cancelled = std::get<1>(std::move(Race));
        if (!Cancelled)
        {
            const auto Failure = Cancelled.error();
            co_return Rejected(RejectedInput{
                std::move(Request.Transport), Failure.Code, Prism::Fault::ToNative(Failure)});
        }
        co_return ReplayResult(*Buffer, Rejected(RejectedInput{
            std::move(Request.Transport), Prism::Fault::Code::Timeout,
            std::make_error_code(std::errc::timed_out)}));
    }

    auto RawProbe::Inspect(Prism::SharedIoCarrier Transport, std::shared_ptr<ProbeBuf> Buffer)
        -> Net::awaitable<RawIngressProbeResult>
    {
        const auto Fill = co_await Buffer->ReadSomeWithTerminal(*Transport, 1U);
        const auto Data = Buffer->Data();
        if (Data.empty())
        {
            co_return ReplayResult(*Buffer, Rejected(RejectedInput{std::move(Transport),
                MapFill(Fill.Status, Fill.Failure), Prism::Fault::ToNative(Fill.Failure)}));
        }

        if (std::to_integer<unsigned char>(Data.front()) != 0x16U)
        {
            co_return ReplayResult(*Buffer, RawIngressProbeResult{RawIngressKind::Cleartext,
                Prism::Fault::Code::Success, Prism::Fault::ToNative(Fill.Failure),
                Prism::Error::None, std::move(Transport), {}});
        }
        if (Fill.Status != RecognitionStatus::Accepted)
        {
            co_return ReplayResult(*Buffer, Rejected(RejectedInput{std::move(Transport),
                MapFill(Fill.Status, Fill.Failure), Prism::Fault::ToNative(Fill.Failure)}));
        }

        auto PrefixFill = co_await Buffer->ReadSomeWithTerminal(*Transport, 1U);
        auto PrefixData = Buffer->Data();
        if (HasTlsVersionMismatch(PrefixData))
        {
            co_return ReplayResult(*Buffer, RawIngressProbeResult{RawIngressKind::Cleartext,
                Prism::Fault::Code::Success, Prism::Fault::ToNative(PrefixFill.Failure),
                Prism::Error::None, std::move(Transport), {}});
        }
        if (PrefixFill.Status != RecognitionStatus::Accepted)
        {
            co_return ReplayResult(*Buffer, Rejected(RejectedInput{std::move(Transport),
                MapFill(PrefixFill.Status, PrefixFill.Failure), Prism::Fault::ToNative(PrefixFill.Failure)}));
        }

        while (PrefixData.size() < TlsRecordHeaderSize)
        {
            PrefixFill =
                co_await Buffer->ReadSomeWithTerminal(*Transport, TlsRecordHeaderSize - PrefixData.size());
            PrefixData = Buffer->Data();
            if (PrefixData.size() < TlsRecordHeaderSize)
            {
                if (PrefixFill.Status != RecognitionStatus::Accepted)
                {
                    co_return ReplayResult(*Buffer, Rejected(RejectedInput{std::move(Transport),
                        MapFill(PrefixFill.Status, PrefixFill.Failure),
                        Prism::Fault::ToNative(PrefixFill.Failure)}));
                }
            }
        }
        if (!HasPlausibleTlsRecordHeader(PrefixData))
        {
            co_return ReplayResult(*Buffer, RawIngressProbeResult{RawIngressKind::Cleartext,
                Prism::Fault::Code::Success, Prism::Fault::ToNative(PrefixFill.Failure),
                Prism::Error::None, std::move(Transport), {}});
        }

        auto [Error, Features] = co_await ReadClientHello(*Transport, *Buffer);
        if (Error != Prism::Error::None)
        {
            co_return ReplayResult(*Buffer, Rejected(RejectedInput{std::move(Transport),
                Prism::Fault::ToCode(Prism::make_error_code(Error)), {}, Error}));
        }

        co_return ReplayResult(*Buffer, RawIngressProbeResult{RawIngressKind::Tls,
            Prism::Fault::Code::Success, {}, Prism::Error::None, std::move(Transport),
            std::move(Features)});
    }

    auto RawProbe::Rejected(RejectedInput Input)
        -> RawIngressProbeResult
    {
        return RawIngressProbeResult{RawIngressKind::Rejected,     Input.Code,
                                     std::move(Input.NativeError), Input.ProtocolError,
                                     std::move(Input.Transport),   {}};
    }

    auto RawProbe::MapFill(const RecognitionStatus Status,
                                  const Prism::Fault::Failure& Failure) noexcept
        -> Prism::Fault::Code
    {
        if (Status == RecognitionStatus::EndOfStream)
        {
            return Prism::Fault::Code::Eof;
        }
        if (Status == RecognitionStatus::BudgetExceeded)
        {
            return Prism::Fault::Code::ProtocolError;
        }
        if (Status == RecognitionStatus::TimedOut)
        {
            return Prism::Fault::Code::Timeout;
        }
        if (Status == RecognitionStatus::Polluted)
        {
            return Prism::Fault::Code::ProtocolError;
        }
        if (Failure.Failed())
        {
            auto Code = Failure.Code;
            if (Code == Prism::Fault::Code::Success)
            {
                Code = Prism::Fault::ToCode(Failure.Native);
            }
            if (Code == Prism::Fault::Code::Success)
            {
                return Prism::Fault::Code::IoError;
            }
            return Code;
        }
        return Prism::Fault::Code::IoError;
    }
}
