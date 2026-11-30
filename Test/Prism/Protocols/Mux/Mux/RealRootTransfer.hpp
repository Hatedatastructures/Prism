#pragma once

/**
 * @file RealRootTransfer.hpp
 * @brief 真实 Mux 矩阵的固定块传输与可选进度记录。
 */

#include "RealRootFixture.hpp"

namespace Prism::Testing::MuxRealRoot
{
    /** @brief 固定块逐字节校验真实 root 回包，并可选记录传输阶段与进度。 */
    inline auto MeasureRealStream(const std::shared_ptr<RealRootState>& State,
        const Prism::SharedTransmission& Stream) -> Net::awaitable<Prism::BenchReport>
    {
        std::vector<std::byte> Payload(RealBlockBytes, std::byte{0x5a});
        std::vector<std::byte> Response(RealBlockBytes);
        std::vector<double> Latencies;
        Latencies.reserve(RealTotalBytes / RealBlockBytes);
        const auto Started = std::chrono::steady_clock::now();
        std::size_t Sent = 0;
        while (Sent < RealTotalBytes)
        {
            const auto BlockStarted = std::chrono::steady_clock::now();
            SetRealTransferStage(State, RealTransferStage::Writing);
            const auto Written = co_await Stream->WriteExact(Payload);
            if (Written.Failure.Failed() || Written.Bytes != Payload.size())
            {
                State->FailureMessage = "real root transfer write failed at=" + std::to_string(Sent) +
                    " bytes=" + std::to_string(Written.Bytes) +
                    " code=" + std::to_string(static_cast<unsigned int>(Written.Failure.Code)) +
                    " native=" + std::to_string(Written.Failure.Native.value());
                break;
            }
            if (State->Trace.Enabled)
            {
                State->Trace.WriteBytes.fetch_add(Written.Bytes, std::memory_order_relaxed);
            }
            SetRealTransferStage(State, RealTransferStage::Reading);
            const auto Read = co_await Stream->ReadExact(Response);
            if (Read.Failure.Failed() || Read.Bytes != Response.size() || Response != Payload)
            {
                State->FailureMessage = "real root transfer read failed at=" + std::to_string(Sent) +
                    " bytes=" + std::to_string(Read.Bytes) +
                    " code=" + std::to_string(static_cast<unsigned int>(Read.Failure.Code)) +
                    " native=" + std::to_string(Read.Failure.Native.value()) +
                    " mismatch=" + std::to_string(Response != Payload);
                break;
            }
            if (State->Trace.Enabled)
            {
                State->Trace.ReadBytes.fetch_add(Read.Bytes, std::memory_order_relaxed);
            }
            Sent += RealBlockBytes;
            Latencies.push_back(
                std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - BlockStarted)
                    .count());
        }
        if (Sent == RealTotalBytes)
        {
            SetRealTransferStage(State, RealTransferStage::Complete);
        }
        co_return FinishRealReport(Sent, Started, Latencies);
    }
} // namespace Prism::Testing::MuxRealRoot
