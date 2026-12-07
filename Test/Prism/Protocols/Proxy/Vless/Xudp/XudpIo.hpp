/** @file XudpIo.hpp @brief XUDP 发送测试的脚本化载体。 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/async_result.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_composed.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <memory>
#include <span>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

namespace
{
    /** @brief 本辅助头使用的 Boost.Asio 命名别名。 */
    namespace Net = boost::asio;

    /** @brief 配置测试传输的写入长度、错误和阻塞行为。 */
    struct WriterScript final
    {
        /** @brief 按写入调用序号指定本次最多写入的字节数。 */
        std::vector<std::size_t> Chunks;
        /** @brief 按写入调用序号指定本次返回的错误。 */
        std::vector<std::error_code> Errors;
        /** @brief 为 true 时首次写入等待显式释放。 */
        bool Block{false};
    };

    /** @brief 按脚本返回部分写入结果并记录已写字节。 */
    class ScriptedTransmission final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 复制执行器并按值接管写入脚本。
         * @param Ex 载体、组合操作和信号使用的执行器。
         * @param Script 按值接管的写入长度、错误与阻塞脚本。
         */
        ScriptedTransmission(Net::any_io_executor Ex, WriterScript Script)
            : Prism::IoTransport(Ex), Started_(Ex, 1), Executor_(std::move(Ex)),
              Chunks_(std::move(Script.Chunks)), Errors_(std::move(Script.Errors)), Block_(Script.Block),
              Release_(Executor_, 1)
        {
        }

        /**
         * @brief 获取辅助载体保存的执行器。
         * @return 构造时复制保存的执行器。
         */
        auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        /**
         * @brief 发起一次由脚本定义的读取。
         * @param Buffer 接收数据的缓冲，须保持有效至完成处理返回。
         * @param Handler 接收读取结果的完成处理函数。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<ReadWork>(ReadInput{std::static_pointer_cast<ScriptedTransmission>(
                                             Prism::IoTransport::shared_from_this()),
                                   Buffer},
                std::move(Handler));
        }

        /**
         * @brief 发起一次由脚本定义的写入。
         * @param Buffer 输入缓冲，须保持有效且不变至完成处理返回。
         * @param Handler 接收写入结果的完成处理函数。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<WriteWork>(WriteInput{std::static_pointer_cast<ScriptedTransmission>(
                                               Prism::IoTransport::shared_from_this()),
                                    Buffer},
                std::move(Handler));
        }

        /**
         * @brief 通过原执行器异步交付零字节半关闭成功。
         * @param Handler 接收半关闭结果的完成处理函数。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), Prism::IoResult{0, {}});
        }

        /**
         * @brief 标记载体已关闭并尝试唤醒阻塞写入。
         * @return 默认成功；当前实现不返回关闭错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;
            (void)Release_.try_send(boost::system::error_code{});
            return {};
        }

        /**
         * @brief 标记载体已取消并尝试唤醒阻塞写入。
         * @return 默认成功；当前实现不返回取消错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            Canceled_ = true;
            (void)Release_.try_send(boost::system::error_code{});
            return {};
        }

        /**
         * @brief 查询 OnClose 是否执行过。
         * @return OnClose 已执行时为 true，否则为 false。
         */
        [[nodiscard]] auto Closed() const noexcept
            -> bool
        {
            return Closed_;
        }

        /**
         * @brief 查询 OnCancel 是否执行过。
         * @return OnCancel 已执行时为 true，否则为 false。
         */
        [[nodiscard]] auto Canceled() const noexcept
            -> bool
        {
            return Canceled_;
        }

        /**
         * @brief 读取写入调用次数。
         * @return 已进入 WritePartial 的调用累计数。
         */
        [[nodiscard]] auto Calls() const noexcept
            -> std::size_t
        {
            return Calls_;
        }

        /**
         * @brief 借用当前已捕获的写入字节。
         * @return 写入字节的只读引用；后续写入或对象销毁后失效。
         */
        [[nodiscard]] auto Bytes() const noexcept
            -> const std::vector<std::byte>&
        {
            return Bytes_;
        }

        /**
         * @brief 标记成功释放并尝试唤醒首次阻塞写入。
         * @details try_send 失败被忽略，不再清除成功标记。
         */
        auto ReleaseFirstWrite()
            -> void
        {
            ReleaseSuccessful_ = true;
            (void)Release_.try_send(boost::system::error_code{});
        }

        /** @brief 每次开始脚本写入时尝试投递的通知。 */
        Net::experimental::channel<void(boost::system::error_code)> Started_;

    private:
        /** @brief 携带测试传输异步读取的所有者和借用缓冲。 */
        struct ReadInput final
        {
            /** @brief 保持辅助载体活到组合读取结束。 */
            std::shared_ptr<ScriptedTransmission> Owner;
            /** @brief 直接借用的调用方读取缓冲。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 携带测试传输异步写入的所有者和借用缓冲。 */
        struct WriteInput final
        {
            /** @brief 保持辅助载体活到组合写入结束。 */
            std::shared_ptr<ScriptedTransmission> Owner;
            /** @brief 直接借用的调用方写入缓冲。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 在测试传输执行器上执行读取。 */
        struct ReadWork final
        {
            /**
             * @brief 在原执行域执行脚本读取。
             * @tparam State 当前组合操作状态类型。
             * @param Operation 当前组合操作状态。
             * @param Input 拥有辅助载体并借用读取缓冲的输入。
             */
            template <class State>
            auto operator()(State Operation, ReadInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                const auto Result = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->ReadPartial(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        /** @brief 在测试传输执行器上执行写入。 */
        struct WriteWork final
        {
            /**
             * @brief 在原执行域执行脚本写入。
             * @tparam State 当前组合操作状态类型。
             * @param Operation 当前组合操作状态。
             * @param Input 拥有辅助载体并借用写入缓冲的输入。
             */
            template <class State>
            auto operator()(State Operation, WriteInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                const auto Result = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->WritePartial(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        /**
         * @brief 以组合操作发起脚本读写。
         * @tparam Work 负责在原执行域启动操作的组合函数类型。
         * @tparam Input 持有载体所有权和借用缓冲的输入类型。
         * @param Value 按值移入组合操作的状态。
         * @param Handler 接收最终读取或写入结果的完成处理函数。
         */
        template <class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        /**
         * @brief 返回一次零字节取消读取结果。
         * @param 1 调用方读取缓冲；当前实现不使用。
         * @return 等待结束返回零字节和 operation_canceled。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte>)
            -> Net::awaitable<Prism::IoResult>
        {
            co_return Prism::IoResult{0,
                Prism::Fault::FromNative(std::make_error_code(std::errc::operation_canceled))};
        }

        /**
         * @brief 按当前调用序号执行一次脚本写入。
         * @param Buffer 调用期间借用的输入字节，须保持至完成处理返回。
         * @return 等待释放和脚本处理结束后返回写入字节数及错误。
         * @details 首次调用可选阻塞，释放失败按取消返回。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            const auto Call = Calls_++;
            (void)Started_.try_send(boost::system::error_code{});
            if (Block_ && Call == 0)
            {
                boost::system::error_code Ignored;
                co_await Release_.async_receive(Net::redirect_error(Net::use_awaitable, Ignored));
                if (!ReleaseSuccessful_)
                    co_return Prism::IoResult{0,
                        Prism::Fault::FromNative(std::make_error_code(std::errc::operation_canceled))};
            }
            auto Limit = Buffer.size();
            if (Call < Chunks_.size())
            {
                Limit = Chunks_[Call];
            }
            const auto Count = (std::min)(Limit, Buffer.size());
            Bytes_.insert(Bytes_.end(), Buffer.begin(), Buffer.begin() + static_cast<std::ptrdiff_t>(Count));
            std::error_code Error;
            if (Call < Errors_.size())
            {
                Error = Errors_[Call];
            }
            co_return Prism::IoResult{Count, Prism::Fault::FromNative(Error)};
        }

        /** @brief 本载体及组合操作使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 按调用序号覆盖写入上限的脚本。 */
        std::vector<std::size_t> Chunks_;
        /** @brief 按调用序号返回的错误脚本。 */
        std::vector<std::error_code> Errors_;
        /** @brief 已捕获写入字节的拥有型副本。 */
        std::vector<std::byte> Bytes_;
        /** @brief 控制首次阻塞写入继续或取消的通道。 */
        Net::experimental::channel<void(boost::system::error_code)> Release_;
        /** @brief 进入 WritePartial 的累计调用数。 */
        std::size_t Calls_{0};
        /** @brief 是否让首次写入等待 Release_。 */
        bool Block_{false};
        /** @brief OnClose 是否执行过。 */
        bool Closed_{false};
        /** @brief OnCancel 是否执行过。 */
        bool Canceled_{false};
        /** @brief 当前释放是否应让阻塞写入成功继续。 */
        bool ReleaseSuccessful_{false};
    };
} // namespace
