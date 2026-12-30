/**
 * @file LaneWork.cpp
 * @brief 直通字节流移交、RelayLane 运行与会话退休编排实现。
 */
#include <Prism/Network/Relay/State.hpp>

#include <Prism/Network/Transport/Relay/Lane.hpp>

#include <boost/asio/this_coro.hpp>

#include <array>
#include <cstddef>
#include <memory>
#include <optional>
#include <utility>

namespace Prism::Network::Relay::Detail
{
    namespace
    {
        /** @brief 表示原生直通流准备阶段的处理结果。 */
        enum class RawPreparation
        {
            /** @brief 两端已准备就绪，可以提交移交。 */
            Ready,
            /** @brief 准备失败但已安全归还预约，可回退通用双泵。 */
            Fallback,
            /** @brief 准备或回滚失败，须关闭整条连接。 */
            Failed
        };

        /**
         * @brief 准备失败时归还已登记的两端预约，再允许通用泵使用原载体。
         * @param Owner 持有两端退休所有者的中继状态。
         * @param Lifetime 两端共享的连接生命周期。
         * @return 准备成功、可回退或必须失败的状态。
         */
        [[nodiscard]] auto PrepareRaw(const std::shared_ptr<RelayState>& Owner,
            const std::shared_ptr<Transport::ConnLifetime>& Lifetime)
            -> RawPreparation
        {
            bool Ready = true;
            for (auto& Retirement : Owner->Retirement)
            {
                if (!Retirement->Session()->PrepareStream(Lifetime))
                {
                    Ready = false;
                    break;
                }
            }
            if (Ready)
                return RawPreparation::Ready;
            bool Released = true;
            for (std::size_t Direction = 0; Direction < Owner->Retirement.size(); ++Direction)
            {
                auto& Retirement = Owner->Retirement[Direction];
                const auto Finished = Retirement->ReleaseUncommitted();
                if (!Finished)
                {
                    Owner->Record(Direction, Finished.error());
                    Released = false;
                }
                if (!Retirement->IsRetired())
                    Released = false;
                else
                    Retirement.reset();
            }
            if (Released)
            {
                return RawPreparation::Fallback;
            }
            return RawPreparation::Failed;
        }

        /**
         * @brief 原生出站和两端均无 TLS 时可回退未提交预约。
         * @param Owner 中继状态。
         * @return 满足无 TLS 原生回滚条件时为 true，否则为 false。
         */
        [[nodiscard]] auto CanRollbackRaw(const RelayState& Owner) noexcept
            -> bool
        {
            return Owner.RawOutbound && !Owner.Direct[0]->HasTls() && !Owner.Direct[1]->HasTls();
        }

        /** @brief 保存字节流转发的生命周期、方向预约和两端流。 */
        struct ByteLaneWork final
        {
            /** @brief 两端流共用的连接生命周期。 */
            std::shared_ptr<Transport::ConnLifetime> Lifetime;
            /** @brief 待移交的方向生命周期预约。 */
            std::optional<Transport::ConnLifetime::Directions> Directions;
            /** @brief 两端移交后得到的独占字节流。 */
            std::array<std::unique_ptr<Transport::ByteStream>, 2> Streams;
        };

        /**
         * @brief 激活 TLS、创建退休所有者、提交独占流并驱动 RelayLane。
         * @param Owner 共享的中继状态。
         * @param[in,out] Work 承载生命周期、预约与两端流的暂存结构。
         * @param LaneBuffer 本次中继使用的单向缓冲上限。
         * @return 已进入或完成移交路径时返回 true，安全回退通用双泵时返回 false。
         */
        [[nodiscard]] auto PrepareAndRunLane(const std::shared_ptr<RelayState>& Owner, ByteLaneWork& Work,
            const std::size_t LaneBuffer)
            -> Net::awaitable<bool>
        {
            auto& Lifetime = Work.Lifetime;
            auto& Directions = Work.Directions;
            auto& Streams = Work.Streams;
            Lifetime = std::make_shared<Transport::ConnLifetime>(Owner->Input.Inbound->Executor());
            Directions = Lifetime->AcquireDirections();
            bool Prepared = Directions.has_value();
            if (!Prepared)
                Owner->Record(0, {Fault::Code::Canceled});
            const bool CanRollback = CanRollbackRaw(*Owner);
            for (std::size_t Direction = 0; Prepared && !CanRollback && Direction < Owner->Direct.size();
                ++Direction)
            {
                const auto Activated = co_await Owner->Direct[Direction]->ActivateTls();
                if (!Activated)
                {
                    Owner->Record(Direction, Activated.error());
                    Prepared = false;
                }
            }
            for (std::size_t Direction = 0; Direction < Owner->Direct.size(); ++Direction)
            {
                if (!Prepared)
                    break;
                if (!Owner->Direct[Direction])
                    continue;
                auto Retirement = Transport::RelaySessionRetirement::Create(Owner->Direct[Direction]);
                if (Retirement)
                {
                    Owner->Retirement[Direction] = std::move(*Retirement);
                    if (Owner->Input.Register)
                    {
                        Registration Item{.Retirement = Owner->Retirement[Direction], .Direction = Direction};
                        const auto Registered = Owner->Input.Register(Item);
                        if (!Registered)
                        {
                            Owner->Record(Direction, Registered.error());
                            Prepared = false;
                            break;
                        }
                    }
                }
                else
                {
                    Owner->Record(Direction, Retirement.error());
                    Prepared = false;
                    break;
                }
            }
            if (Prepared && CanRollback)
            {
                const auto Preparation = PrepareRaw(Owner, Lifetime);
                if (Preparation != RawPreparation::Ready)
                {
                    Directions.reset();
                    if (Preparation == RawPreparation::Fallback)
                        co_return false;
                    Prepared = false;
                }
            }
            if (Prepared && !CanRollback)
            {
                for (std::size_t Direction = 0; Direction < Owner->Retirement.size(); ++Direction)
                {
                    if (!Owner->Retirement[Direction])
                        continue;
                    const auto Result = Owner->Retirement[Direction]->Session()->PrepareStream(Lifetime);
                    if (Result)
                        continue;
                    Owner->Record(Direction, Result.error());
                    Prepared = false;
                    break;
                }
            }
            if (Prepared)
            {
                for (std::size_t Direction = 0; Direction < Owner->Direct.size(); ++Direction)
                {
                    if (!Owner->Retirement[Direction])
                        continue;
                    auto Result = Owner->Retirement[Direction]->Session()->CommitStream();
                    if (!Result)
                    {
                        Owner->Record(Direction, Result.error());
                        Prepared = false;
                        break;
                    }
                    Streams[Direction] = std::move(*Result);
                }
            }
            if (Prepared && Streams[0] && Streams[1])
            {
                const auto Output = co_await Transport::RelayLane::Run(
                    Transport::RelayLaneInput{.First = std::move(Streams[0]),
                        .Second = std::move(Streams[1]),
                        .Buffers = Owner->Input.RelayBuffers.get(),
                        .Lifetime = Lifetime,
                        .Directions = std::move(Directions),
                        .BufferSize = LaneBuffer,
                        .Observation = Owner->Input.Observation,
                        .FirstTransfer = MakeFirstTransferHandler(Owner->Input.FirstTransfer),
                        .IdleTimeout = Owner->Input.IdleTimeout});
                Owner->Output = Result{Output.Failure, Output.Total, Output.DirectionFailure};
            }
            co_return true;
        }
    } // namespace

    auto FinishByteRelay(const std::shared_ptr<RelayState> Owner)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        std::array<bool, 2> Pending{};
        for (std::size_t Direction = 0; Direction < Owner->Direct.size(); ++Direction)
        {
            auto& Session = Owner->Direct[Direction];
            auto& Retirement = Owner->Retirement[Direction];
            try
            {
                if (Retirement)
                {
                    const auto Finished = co_await Retirement->Retire();
                    if (Finished.Failure.Failed())
                        Owner->Record(Direction, Finished.Failure);
                    Pending[Direction] = !Finished.Retired;
                    if (Pending[Direction])
                    {
                        if (Finished.Failure.Succeeded())
                            Owner->Record(Direction, {Fault::Code::Blocked});
                    }
                }
                else if (Session)
                {
                    const auto Finished = Session->Finish();
                    if (!Finished)
                        Owner->Record(Direction, Finished.error());
                    Pending[Direction] = Session->HasPendingRetirement();
                }
            }
            catch (...)
            {
                Owner->Record(Direction, CurrentFailure());
                Pending[Direction] = true;
            }
        }
        for (std::size_t Direction = 0; Direction < Owner->Retirement.size(); ++Direction)
        {
            const auto& Retirement = Owner->Retirement[Direction];
            if (!Pending[Direction] || !Retirement)
                continue;
            const auto Receipt = Retirement->RequestRetirementReceipt();
            if (!Receipt)
                Owner->Record(Direction, Receipt.error());
        }
        for (std::size_t Direction = 0; Direction < Owner->Direct.size(); ++Direction)
        {
            const auto& Retirement = Owner->Retirement[Direction];
            if (Pending[Direction] && Retirement)
                Pending[Direction] = !Retirement->IsRetired();
            if (Pending[Direction])
            {
                Owner->Output.RetirementPending = true;
                Owner->Record(Direction, {Fault::Code::Blocked});
                continue;
            }
            try
            {
                const auto Activity = Owner->Source(Direction)->Activity();
                if (!Activity)
                {
                    Owner->Record(Direction, {Fault::Code::Blocked});
                    continue;
                }
                const auto Drained = co_await Activity->Drain();
                if (!Drained)
                    Owner->Record(Direction, Drained.error());
            }
            catch (...)
            {
                Owner->Record(Direction, CurrentFailure());
            }
        }
    }

    auto RunByteRelay(const std::shared_ptr<RelayState> Owner)
        -> Net::awaitable<bool>
    {
        // 混合链继续使用已经预约的直接端点和通用端点。
        if (!Owner->Direct[0] || !Owner->Direct[1])
            co_return false;
        auto LaneBuffer = Owner->Input.BufferSize;
        if (!Owner->Input.ReadLimit && CanRollbackRaw(*Owner) && Owner->Input.NativeBufferSize != 0)
            LaneBuffer = Owner->Input.NativeBufferSize;
        auto Limit = Transport::BufferPool::BlockSize;
        if (Owner->RawOutbound)
        {
            Limit = Transport::RelayLaneInput::MaxBufferSize;
        }
        if (!Owner->Input.RelayBuffers || LaneBuffer < 2U || LaneBuffer > Limit)
        {
            co_return false;
        }
        ByteLaneWork Work;
        auto& Lifetime = Work.Lifetime;
        auto& Directions = Work.Directions;
        auto& Streams = Work.Streams;
        try
        {
            if (!co_await PrepareAndRunLane(Owner, Work, LaneBuffer))
                co_return false;
        }
        catch (...)
        {
            Owner->Record(0, CurrentFailure());
        }

        // 准备开始后无论是否提交，均关闭两端并等待退休，保留真实失败。
        if (Lifetime)
            Lifetime->Cancel();
        Directions.reset();
        for (auto& Stream : Streams)
            Stream.reset();
        Owner->Close();
        for (std::size_t Direction = 0; Direction < Owner->Retirement.size(); ++Direction)
        {
            const auto& Retirement = Owner->Retirement[Direction];
            if (Retirement && !Retirement->Arm())
                Owner->Record(Direction, {Fault::Code::Blocked});
        }
        try
        {
            co_await FinishByteRelay(Owner);
        }
        catch (...)
        {
            Owner->Record(0, CurrentFailure());
            for (std::size_t Direction = 0; Direction < Owner->Retirement.size(); ++Direction)
            {
                try
                {
                    if (Owner->Retirement[Direction])
                    {
                        if (!Owner->Retirement[Direction]->IsRetired())
                            Owner->Output.RetirementPending = true;
                        Owner->Retirement[Direction]->RequestRetirement();
                    }
                }
                catch (...)
                {
                    Owner->Record(Direction, CurrentFailure());
                }
            }
        }
        co_return true;
    }
} // namespace Prism::Network::Relay::Detail
