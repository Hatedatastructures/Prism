/** @file CloseProbe.hpp @brief 应用装配测试使用的首次关闭失败载体。 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <atomic>
#include <expected>
#include <memory>
#include <span>
#include <TestSupport/Prism/Ingress/MockTrans.hpp>
#include <utility>

#include "../Shutdown/StartHelp.hpp"

namespace
{
    /** @brief 首次关闭返回失败的测试传输封装。 */
    class CloseProbe final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 持有测试载体与共享关闭尝试计数。
         * @param Inner 非空底层测试载体。
         * @param CloseAttempts 非空的共享关闭计数。
         */
        CloseProbe(std::shared_ptr<Prism::MockTrans> Inner,
            std::shared_ptr<std::atomic<unsigned>> CloseAttempts)
            : Prism::IoTransport(Inner->Executor()), Inner_(std::move(Inner)),
              CloseAttempts_(std::move(CloseAttempts))
        {
        }

        /**
         * @brief 读取底层载体执行器。
         * @return 底层测试载体的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

        /**
         * @brief 将读取请求转交底层载体。
         * @param[out] Buffer 借用的接收缓冲，须保持有效至完成处理返回。
         * @param Handler 接收底层读取完成结果的回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 将写入请求转交底层载体。
         * @param Buffer 借用的发送缓冲，须保持有效且不变至完成处理返回。
         * @param Handler 接收底层写入完成结果的回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 将写半关闭请求转交底层载体。
         * @param Handler 接收底层半关闭结果的回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 记录关闭尝试并关闭底层载体。
         * @return 首次尝试固定返回 IoError；后续返回底层关闭结果。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            if (CloseAttempts_->fetch_add(1, std::memory_order_acq_rel) == 0)
            {
                (void)Inner_->Close();
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            }
            return Inner_->Close();
        }

        /**
         * @brief 请求底层取消并忽略其结果。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            (void)Inner_->Cancel();
            return {};
        }

    private:
        /** @brief 被转发操作及关闭请求的底层载体。 */
        std::shared_ptr<Prism::MockTrans> Inner_;
        /** @brief 与测试共享的关闭尝试次数。 */
        std::shared_ptr<std::atomic<unsigned>> CloseAttempts_;
    };
} // namespace
