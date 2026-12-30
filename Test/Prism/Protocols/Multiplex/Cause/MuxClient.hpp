/**
 * @file MuxClient.hpp
 * @brief 真实 Mux 根会话客户端的连接与测量流程。
 */
#pragma once

#include <array>
#include <cstddef>
#include <memory>

#include "../State/RootStats.hpp"
#include "../State/RootWork.hpp"
#include "../State/RootXfer.hpp"
#include "MatrixCtrl.hpp"

namespace Prism::Testing::MuxRealRoot
{

    /**
     * @brief 连接真实 Mux 客户端并执行请求、测量和关闭流程。
     * @tparam Client 使用的多路复用客户端类型。
     * @param State 借用的根状态 owner，须保持有效至协程结束。
     * @param Mode 连接所使用的多路复用模式。
     * @return 等待客户端流程结束；连接或测量失败记录在状态中。
     */
    template <typename Client>
    inline auto RunRealMuxClient(const std::shared_ptr<RootState>& State, const Prism::Mux::Mode Mode)
        -> Net::awaitable<void>
    {
        auto ClientValue = co_await RootFixture::Connect<Client>(State->Peer, Mode);
        if (!ClientValue)
        {
            State->FailureMessage = "real root mux client construction failed";
            co_return;
        }
        MarkRealDiagnosticStage(State, RealDiagnosticStage::Connect);
        auto Stream = co_await ClientValue->OpenStream();
        if (!Stream)
        {
            State->FailureMessage = "real root mux child open failed";
            if (!State->Harness->Reports.empty())
            {
                const auto& Report = State->Harness->Reports.back();
                State->FailureMessage += " reports=" + std::to_string(State->Harness->Reports.size()) +
                    " relay=" + std::to_string(static_cast<unsigned int>(Report.Relay.Failure.Code)) +
                    " upload=" +
                    std::to_string(static_cast<unsigned int>(Report.Relay.DirectionFailure[0].Code)) +
                    " download=" +
                    std::to_string(static_cast<unsigned int>(Report.Relay.DirectionFailure[1].Code));
            }
            co_return;
        }
        MarkRealDiagnosticStage(State, RealDiagnosticStage::Open);
        if (!co_await WriteRealLiteralRequest(State, Stream))
        {
            if (State->FailureMessage.empty())
            {
                State->FailureMessage = "real root mux literal request failed";
            }
            co_return;
        }
        MarkRealDiagnosticStage(State, RealDiagnosticStage::Literal);
        EXPECT_EQ(State->Harness->UseState->Outstanding(), 2U);
        if (State->Window)
        {
            if (!co_await AwaitRealMeasureStart(State))
            {
                co_return;
            }
            if (State->FailurePoint == RealMatrixFailurePoint::Transfer)
            {
                InjectRealFailure(State, "real root transfer failure injection", true);
                co_return;
            }
            State->Report = co_await MeasureRealStream(State, Stream);
            const auto Complete = State->Report.Bytes == RealTotalBytes &&
                State->Report.Samples == RealTotalBytes / RealBlockBytes;
            if (Complete)
            {
                MarkRealDiagnosticStage(State, RealDiagnosticStage::TransferComplete);
                MarkRealMeasureComplete(State);
            }
            else
            {
                if (State->FailureMessage.empty())
                    State->FailureMessage = "real mux throughput exchange failed";
                MarkRealMeasureFailure(State);
            }
            if (State->FailurePoint == RealMatrixFailurePoint::End)
            {
                InjectRealFailure(State, "real root end-gate failure injection", true);
                (void)co_await AwaitRealMeasureEnd(State);
            }
            else
            {
                (void)co_await AwaitRealMeasureEnd(State);
            }
        }
        else
        {
            PrismMuxPerfAllocation::Scope AllocationScope;
            State->Report = co_await MeasureRealStream(State, Stream);
            RecordRealReportAllocations(State);
            PrismMuxPerfAllocation::DumpStackSamples();
        }
        (void)co_await Stream->WriteShutdown();
        std::array<std::byte, 1> Tail{};
        const auto TailRead = co_await Stream->ReadSome(Tail);
        State->ClientPeerClosed = TailRead.Bytes == 0U && TailRead.Failure.Code == Code::Eof;
        if (State->FailurePoint == RealMatrixFailurePoint::Close)
        {
            InjectRealFailure(State, "real root close failure injection", false);
        }
        (void)Stream->Close();
        co_await ClientValue->Session()->Close();
        (void)State->Peer->Client->Close();
    }

} // namespace Prism::Testing::MuxRealRoot
