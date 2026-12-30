/**
 * @file GunCountIo.hpp
 * @brief Gun 测量所用的计数传输。
 */
#pragma once

#include <Prism/Network/Transport/Activity/Owner.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/async_result.hpp>
#include <boost/asio/co_composed.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <tuple>
#include <utility>

namespace
{
    /** @brief 累计载体读、写和写半关闭的调用次数。 */
    struct IoCounters final
    {
        /** @brief 启动的下层读取调用数。 */
        std::uint64_t ReadCalls{0};
        /** @brief 启动的下层写入调用数。 */
        std::uint64_t WriteCalls{0};
        /** @brief 转发的下层写半关闭调用数。 */
        std::uint64_t ShutdownCalls{0};
    };

    /**
     * @brief 转发载体操作并统计 Gun 测量的 I/O 调用。
     * @note 计数器没有内部同步，访问时须避免数据竞争。
     */
    class CountIo final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 包装底层载体并共享计数器。
         * @param Inner 共享持有的非空底层载体。
         * @param Counters 共享持有的非空计数器。
         * @note 本对象须由共享指针管理，以保活异步读写。
         */
        CountIo(Prism::SharedIoTransport Inner, std::shared_ptr<IoCounters> Counters)
            : Prism::IoTransport(Inner->Executor()), Inner_(std::move(Inner)), Counters_(std::move(Counters)),
              Activity_(
                  Prism::Transport::MakeActivityGroup(Prism::IoTransport::Activity(), {Inner_->Activity()}))
        {
        }

        /**
         * @brief 获取下层载体的执行器。
         * @return 下层存在时返回其执行器，否则返回空执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            if (Inner_)
            {
                return Inner_->Executor();
            }
            return {};
        }

        /**
         * @brief 获取本层与下层组成的活动组。
         * @return 共享持有的活动组句柄。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        /**
         * @brief 查询下层传输类型。
         * @return 下层载体报告的类型。
         */
        [[nodiscard]] auto TransportType() const noexcept
            -> Type override
        {
            return Inner_->TransportType();
        }

        /**
         * @brief 将超时设置转交下层载体。
         * @param Timeout 要转交的超时时长。
         */
        auto SetTimeout(const std::chrono::milliseconds Timeout)
            -> void override
        {
            Inner_->SetTimeout(Timeout);
        }

        /**
         * @brief 查询下层是否打开。
         * @return 下层非空且报告打开时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_ && Inner_->IsOpen();
        }

        /**
         * @brief 借用可变的下层载体。
         * @return 下层指针；不转移所有权，有效期不超过本对象对下层的持有期。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return Inner_.get();
        }

        /**
         * @brief 借用只读的下层载体。
         * @return 下层指针；不转移所有权，有效期不超过本对象对下层的持有期。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return Inner_.get();
        }

        /**
         * @brief 在载体执行器上启动计数读取。
         * @param[out] Buffer 借用的接收缓冲，须保持有效至完成处理返回。
         * @param Handler 接收下层读取字节数和错误的完成回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            auto Owner = std::static_pointer_cast<CountIo>(Prism::IoTransport::shared_from_this());
            boost::asio::async_initiate<Completion, void(Prism::IoResult)>(
                boost::asio::co_composed<void(Prism::IoResult)>(ReadWork{}, Executor()), Handler,
                ReadInput{std::move(Owner), Buffer});
        }

        /**
         * @brief 在载体执行器上启动计数写入。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至完成处理返回。
         * @param Handler 接收下层写入字节数和错误的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            auto Owner = std::static_pointer_cast<CountIo>(Prism::IoTransport::shared_from_this());
            boost::asio::async_initiate<Completion, void(Prism::IoResult)>(
                boost::asio::co_composed<void(Prism::IoResult)>(WriteWork{}, Executor()), Handler,
                WriteInput{std::move(Owner), Buffer});
        }

        /**
         * @brief 累计写半关闭调用并转发给下层。
         * @param Handler 接收下层半关闭结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            ++Counters_->ShutdownCalls;
            Inner_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 将关闭请求转交下层。
         * @return 下层关闭调用返回的控制结果，不表示活动已排空。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Inner_->Close();
        }

        /**
         * @brief 将取消请求转交下层。
         * @return 下层取消调用返回的控制结果。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        /** @brief 读取期间保活包装器；借用缓冲须保持至读取完成。 */
        struct ReadInput final
        {
            /** @brief 读取期间保活的计数包装器。 */
            std::shared_ptr<CountIo> Owner;
            /** @brief 借用的读取缓冲，须保持至完成处理返回。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 写入期间保活包装器；借用缓冲须保持有效且不变至写入完成。 */
        struct WriteInput final
        {
            /** @brief 写入期间保活的计数包装器。 */
            std::shared_ptr<CountIo> Owner;
            /** @brief 借用的写入缓冲，须保持有效且不变至完成处理返回。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 在组合操作中统计并转发一次读取。 */
        struct ReadWork final
        {
            /**
             * @brief 配置取消状态，计数并等待下层读取结果。
             * @tparam State Asio 组合操作状态类型。
             * @param Operation 按值接收的组合操作状态。
             * @param Input 按值接收的包装器和借用缓冲。
             */
            template <class State>
            auto operator()(State Operation, ReadInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                ++Input.Owner->Counters_->ReadCalls;
                const auto Result = co_await boost::asio::co_spawn(Input.Owner->Executor(),
                    Input.Owner->Inner_->ReadSome(Input.Buffer), boost::asio::deferred);
                co_return std::tuple{Result};
            }
        };

        /** @brief 在组合操作中统计并转发一次写入。 */
        struct WriteWork final
        {
            /**
             * @brief 配置取消状态，计数并等待下层写入结果。
             * @tparam State Asio 组合操作状态类型。
             * @param Operation 按值接收的组合操作状态。
             * @param Input 按值接收的包装器和借用缓冲。
             */
            template <class State>
            auto operator()(State Operation, WriteInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                ++Input.Owner->Counters_->WriteCalls;
                const auto Result = co_await boost::asio::co_spawn(Input.Owner->Executor(),
                    Input.Owner->Inner_->WriteSome(Input.Buffer), boost::asio::deferred);
                co_return std::tuple{Result};
            }
        };

        /** @brief 共享持有的下层载体。 */
        Prism::SharedIoTransport Inner_;
        /** @brief 共享持有的读写及半关闭计数。 */
        std::shared_ptr<IoCounters> Counters_;
        /** @brief 本层与下层活动组成的共享活动组。 */
        std::shared_ptr<Prism::Contract::TransportAction> Activity_;
    };

} // namespace
