/** @file AbortLog.hpp @brief TLS 写取消探针的阶段和回执输出。 */
#pragma once

#include "AbortState.hpp"

#include <iostream>
#include <optional>

namespace
{
    /**
     * @brief 输出已观察到的场景阶段和写入状态。
     * @param State 调用期间借用的探针状态。
     * @param Stage 调用期间借用的阶段名称。
     */
    auto LogWitness(const AbortState& State, const char* Stage)
        -> void
    {
        const char* ModeText = "partial";
        if (State.Mode == WriteMode::Full)
        {
            ModeText = "full";
        }
        std::cout << "[TlsFullWriteCancellation] stage=" << Stage
                  << " requestedMode=" << ModeText
                  << " modeBefore=" << State.ModeBefore << " modeAfter=" << State.ModeAfter
                  << " peerMode=" << State.PeerMode << " cipher=" << State.Cipher
                  << " peerCipher=" << State.PeerCipher << " serverVersion=" << State.ServerVersion
                  << " peerVersion=" << State.PeerVersion << " handshake=" << State.HandshakeComplete
                  << " peerVerified=" << State.PeerVerified
                  << " socketStarts=" << State.Gate->ProbeWriteStarts()
                  << " firstGateRequest=" << State.Gate->ProbeFirstRequestBytes()
                  << " socketCompletions=" << State.Gate->ProbeWriteCompletions()
                  << " socketBytes=" << State.Gate->ProbeWriteBytes()
                  << " held=" << State.Gate->ProbeHasHeld() << " heldBytes=" << State.HeldBytes
                  << " heldTotalBytes=" << State.HeldTotalBytes
                  << " heldFailure=" << static_cast<unsigned>(State.HeldResult.Failure.Code) << ':'
                  << State.HeldResult.Failure.Native.category().name() << ':'
                  << State.HeldResult.Failure.Native.value() << " peerBytes=" << State.PeerBytes
                  << " peerError=" << State.PeerError.category().name() << ':' << State.PeerError.value()
                  << " prefixMatched=" << State.PrefixMatched << " upperCalls=" << State.UpperCalls
                  << " upperBytes=" << State.UpperBytes
                  << " upperError=" << State.WriteError.category().name() << ':' << State.WriteError.value()
                  << " handlerReturned=" << State.UpperReturned
                  << " prefixWhileHeld=" << State.PrefixWhileHeld
                  << " slotInstalled=" << State.CancellationSlotInstalled
                  << " cancelEmitted=" << State.CancellationEmitted
                  << " originalReleased=" << State.ReleasedOriginal
                  << " preCancelBeforeLaunch=" << State.PreCancelBeforeLaunch
                  << " timedOut=" << State.TimedOut << '\n'
                  << std::flush;
    }

    /**
     * @brief 输出一个关闭或排空回执的观察结果。
     * @param Name 调用期间借用的回执名称。
     * @param Result 调用期间借用的可选回执；空值表示尚未观察。
     */
    auto LogReceipt(const char* Name, const std::optional<Prism::IoCarrier::ControlResult>& Result)
        -> void
    {
        std::cout << ' ' << Name << '=';
        if (!Result)
            std::cout << "unobserved";
        else if (Result->has_value())
            std::cout << "ok";
        else
            std::cout << static_cast<unsigned>(Result->error().Code) << ':'
                      << Result->error().Native.category().name() << ':' << Result->error().Native.value();
    }

    /**
     * @brief 输出探针记录的关闭、派发与排空回执。
     * @param State 调用期间借用的探针状态。
     */
    auto LogReceipts(const AbortState& State)
        -> void
    {
        std::cout << "[TlsFullWriteCancellation] receipts";
        LogReceipt("serverClose", State.ServerClose);
        LogReceipt("peerClose", State.PeerClose);
        LogReceipt("gateDispatch", State.GateDispatch);
        LogReceipt("serverLeafDispatch", State.ServerLeafDispatch);
        LogReceipt("peerDispatch", State.PeerDispatch);
        LogReceipt("serverTlsDrain", State.ServerTlsDrain);
        LogReceipt("peerTlsDrain", State.PeerTlsDrain);
        LogReceipt("gateDrain", State.GateDrain);
        LogReceipt("serverLeafDrain", State.ServerLeafDrain);
        LogReceipt("peerDrain", State.PeerDrain);
        std::cout << " safelyDrained=" << State.SafelyDrained() << '\n' << std::flush;
    }

} // namespace
