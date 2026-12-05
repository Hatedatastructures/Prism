/**
 * @file ClientIo.hpp
 * @brief TrustTunnel client accepted H2 stream 的 typed close 回执前门。
 */
#pragma once

#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/CarrierAct.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <chrono>
#include <cstddef>
#include <memory>
#include <span>
#include <utility>

namespace Prism::Trusttunnel::Detail
{
    /**
     * @brief 为已接收的客户端 H2 stream 持有承载及活动回执。
     * @tparam Owner 管理底层传输和关闭的类型。
     * @details 远端 END_STREAM 只封止接收方向。
     */
    template <class Owner>
    class ClientIo final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 持有底层承载并建立关闭活动回执。
         * @param Value 非空的底层承载 owner。
         */
        explicit ClientIo(std::shared_ptr<Owner> Value)
            : Prism::IoCarrier(Value->Executor()), Executor_(Value->Executor()), Owner_(std::move(Value)),
              Activity_(std::make_shared<CarrierAct<Owner>>(Prism::IoCarrier::Activity(), Owner_,
                                                                         CloseReceipt()))
        {
        }

        /**
         * @brief 查询前门和底层承载使用的执行器。
         * @return 构造时绑定的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        /**
         * @brief 查询组合底层 owner 与外层活动的生命周期回执。
         * @return 共享的组合活动状态。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct> override
        {
            return Activity_;
        }

        /**
         * @brief 查询关闭回执是否由外层 IoCarrier 分派。
         * @return 恒为 true，真实回执由 Activity Drain 交付。
         */
        [[nodiscard]] auto RequiresExternalCloseReceipt() const noexcept
            -> bool override
        {
            return true;
        }

        /**
         * @brief 从底层 CONNECT 传输读取数据。
         * @param[out] Buffer 接收数据，须保持有效至 Handler 开始执行。
         * @param Handler 接收字节数和终态的回调。
         * @details 传输缺失时异步交付 Canceled。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!Owner_->Transport)
            {
                Prism::IoCarrier::PostResult(Executor_, std::move(Handler),
                                             {0, {Prism::Fault::Code::Canceled}});
                return;
            }
            Owner_->Transport->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 向底层 CONNECT 传输写入数据。
         * @param Buffer 输入数据，须保持有效且不变至 Handler 开始执行。
         * @param Handler 接收字节数和终态的回调。
         * @details 传输缺失时异步交付 Canceled。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!Owner_->Transport)
            {
                Prism::IoCarrier::PostResult(Executor_, std::move(Handler),
                                             {0, {Prism::Fault::Code::Canceled}});
                return;
            }
            Owner_->Transport->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 提交底层 CONNECT 传输的写半关闭。
         * @param Handler 接收半关闭结果的回调。
         * @details 传输缺失时异步交付 Canceled。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (!Owner_->Transport)
            {
                Prism::IoCarrier::PostResult(Executor_, std::move(Handler),
                                             {0, {Prism::Fault::Code::Canceled}});
                return;
            }
            Owner_->Transport->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 封止外层活动并关闭底层 owner。
         * @return 底层关闭命令的接管结果。
         * @details 真实关闭回执由 Activity Drain 交付。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Activity_->Seal();
            return Owner_->Close();
        }

        /**
         * @brief 可重复请求取消底层 owner 的操作。
         * @return 取消命令的接管结果；不宣称底层已关闭。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Owner_->Cancel();
        }

        /**
         * @brief 设置底层传输操作超时。
         * @param Timeout 超时值。
         */
        auto SetTimeout(std::chrono::milliseconds Timeout)
            -> void override
        {
            if (Owner_->Transport)
                Owner_->Transport->SetTimeout(Timeout);
        }

        /**
         * @brief 查询底层 owner 是否未退休且传输仍开放。
         * @return owner 未退休且传输开放时返回 true。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Owner_->IsRetired() && Owner_->Transport && Owner_->Transport->IsOpen();
        }

        /**
         * @brief 借用底层 CONNECT 传输。
         * @return 当前下层指针；无下层时为空，指针不保活下层。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier* override
        {
            return Owner_->Transport.get();
        }

        /**
         * @brief 借用底层 CONNECT 传输。
         * @return 当前只读下层指针；无下层时为空，指针不保活下层。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier* override
        {
            return Owner_->Transport.get();
        }

    private:
        /** @brief 前门和底层承载共用的执行器。 */
        ExecutorType Executor_;
        /** @brief 管理 CONNECT 传输、wire 和退休状态的 owner。 */
        std::shared_ptr<Owner> Owner_;
        /** @brief 聚合前门和底层 owner 的关闭活动。 */
        std::shared_ptr<CarrierAct<Owner>> Activity_;
    };
}
