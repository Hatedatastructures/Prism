/** @file WriteIo.hpp @brief AnyTLS 写入场景使用的短写与门控载体。 */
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
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <memory>
#include <span>
#include <system_error>
#include <tuple>
#include <utility>

namespace
{
    /** @brief AnyTLS 写入辅助器使用的 Boost.Asio 命名别名。 */
    namespace Net = boost::asio;

    /** @brief 模拟部分写入的测试载体。 */
    class PartialWriter final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 包装实际载体并借用其执行器。
         * @param Next 实际读写载体；须非空并由本对象共享持有。
         */
        explicit PartialWriter(Prism::SharedIoTransport Next)
            : Prism::IoTransport(Next->Executor()), Next_(std::move(Next))
        {
        }

        /**
         * @brief 返回实际载体的执行器。
         * @return Next_ 提供的执行器。
         */
        auto Executor() const
            -> Net::any_io_executor override
        {
            return Next_->Executor();
        }

        /**
         * @brief 启动一次短读测试操作。
         * @param Buffer 接收数据的借用缓冲，须保持到 Handler 开始执行。
         * @param Handler 接收一次读取结果的完成回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(ReadWork{}, Executor()), Handler,
                ReadInput{std::static_pointer_cast<PartialWriter>(Prism::IoTransport::shared_from_this()),
                    Buffer});
        }

        /**
         * @brief 启动一次最多写入一字节的测试操作。
         * @param Buffer 借用待写字节，须保持到 Handler 开始执行。
         * @param Handler 接收一次写入结果的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(WriteWork{}, Executor()), Handler,
                WriteInput{std::static_pointer_cast<PartialWriter>(Prism::IoTransport::shared_from_this()),
                    Buffer});
        }

        /**
         * @brief 把写半关闭原样转交实际内层载体。
         * @param Handler 接收真实 shutdown 结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Next_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 查询实际内层载体是否开放。
         * @return 内层开放时返回 true，否则返回 false。
         */
        auto IsOpen() const
            -> bool override
        {
            return Next_->IsOpen();
        }

        /**
         * @brief 调用内层关闭并返回包装器的默认成功结果。
         * @return 默认成功；不传播内层 Close 的失败或原生错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            (void)Next_->Close();
            return {};
        }

        /**
         * @brief 调用内层取消并返回包装器的默认成功结果。
         * @return 默认成功；不传播内层 Cancel 的失败或原生错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            (void)Next_->Cancel();
            return {};
        }

    private:
        /** @brief 持有短写测试载体并借用读取缓冲区。 */
        struct ReadInput final
        {
            /** @brief 保持 PartialWriter 活到异步读取完成。 */
            std::shared_ptr<PartialWriter> Owner;
            /** @brief 直接借用调用方的读取缓冲。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 持有短写测试载体并借用写入缓冲区。 */
        struct WriteInput final
        {
            /** @brief 保持 PartialWriter 活到异步写入完成。 */
            std::shared_ptr<PartialWriter> Owner;
            /** @brief 直接借用调用方的写入字节。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 原协程体原位保留，新前门一次性映射正式结果。 */
        struct ReadWork final
        {
            /**
             * @brief 在原执行域执行短读并组装完成结果。
             * @tparam State 当前 composed operation 的状态类型。
             * @param Operation 当前 composed operation 状态。
             * @param Input 拥有 owner 并借用缓冲的读取输入。
             */
            template <class State>
            auto operator()(State Operation, ReadInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                std::error_code Error;
                const auto Count = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->ReadPartial(Input.Buffer, Error), Net::deferred);
                co_return std::tuple{Prism::IoResult{Count, Prism::Fault::FromNative(Error)}};
            }
        };

        /** @brief 在短写测试载体的执行器上启动写入。 */
        struct WriteWork final
        {
            /**
             * @brief 在原执行域执行短写并组装完成结果。
             * @tparam State 当前 composed operation 的状态类型。
             * @param Operation 当前 composed operation 状态。
             * @param Input 拥有 owner 并借用字节的写入输入。
             */
            template <class State>
            auto operator()(State Operation, WriteInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                std::error_code Error;
                const auto Count = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->WritePartial(Input.Buffer, Error), Net::deferred);
                co_return std::tuple{Prism::IoResult{Count, Prism::Fault::FromNative(Error)}};
            }
        };

        /**
         * @brief 从实际内层读取一次并把失败转换为 native error。
         * @param Bytes 接收数据的借用缓冲，须保持至协程结束。
         * @param[out] Error 接收转换后的 native 错误。
         * @return 等待读取结束；返回实际读取字节数。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Bytes, std::error_code& Error)
            -> Net::awaitable<std::size_t>
        {
            const auto Read = co_await Next_->ReadSome(Bytes);
            Error = Prism::Fault::ToNative(Read.Failure);
            co_return Read.Bytes;
        }

        /**
         * @brief 先让出执行域，再向实际内层写入最多一字节。
         * @param Bytes 借用待写字节，须保持至协程结束。
         * @param[out] Error 接收转换后的 native 错误。
         * @return 等待写入结束；返回实际写入的零或一字节。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Bytes, std::error_code& Error)
            -> Net::awaitable<std::size_t>
        {
            co_await Net::post(Net::use_awaitable);
            const auto Write =
                co_await Next_->WriteSome(Bytes.first((std::min)(Bytes.size(), std::size_t{1})));
            Error = Prism::Fault::ToNative(Write.Failure);
            co_return Write.Bytes;
        }

        /** @brief 持有被包装的实际读写载体。 */
        Prism::SharedIoTransport Next_;
    };

    /** @brief 按测试门控延迟写入的载体。 */
    class PendingWriter final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 包装实际载体并创建 started 与 release 门控通道。
         * @param Next 实际读写载体；须非空并由本对象共享持有。
         */
        explicit PendingWriter(Prism::SharedIoTransport Next)
            : Prism::IoTransport(Next->Executor()), Next_(std::move(Next)), Started_(Next_->Executor(), 1),
              Gate_(Next_->Executor(), 1)
        {
        }

        /**
         * @brief 返回实际载体的执行器。
         * @return Next_ 提供的执行器。
         */
        auto Executor() const
            -> Net::any_io_executor override
        {
            return Next_->Executor();
        }

        /**
         * @brief 启动一次读取并把终态映射为 native error。
         * @param Buffer 接收数据的借用缓冲，须保持到 Handler 开始执行。
         * @param Handler 接收一次读取结果的完成回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(ReadWork{}, Executor()), Handler,
                ReadInput{std::static_pointer_cast<PendingWriter>(Prism::IoTransport::shared_from_this()),
                    Buffer});
        }

        /**
         * @brief 启动一次等待测试门控的写入。
         * @param Buffer 借用待写字节，须保持到 Handler 开始执行。
         * @param Handler 接收门控后写入结果的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(WriteWork{}, Executor()), Handler,
                WriteInput{std::static_pointer_cast<PendingWriter>(Prism::IoTransport::shared_from_this()),
                    Buffer});
        }

        /**
         * @brief 等待一次写入操作发出 started 通知。
         * @return 等待 started channel 交付结束后完成；channel 错误向上传播。
         */
        auto WaitStarted()
            -> Net::awaitable<void>
        {
            co_await Started_.async_receive(Net::use_awaitable);
        }

        /**
         * @brief 查询实际内层载体是否开放。
         * @return 内层开放时返回 true，否则返回 false。
         */
        auto IsOpen() const
            -> bool override
        {
            return Next_->IsOpen();
        }

        /**
         * @brief 关闭写入 gate、唤醒等待者并调用内层关闭。
         * @return 默认成功；不传播内层 Close 的失败或原生错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Gate_.close();
            (void)Next_->Close();
            return {};
        }

        /**
         * @brief 标记取消、关闭写入 gate 并调用内层取消。
         * @return 默认成功；不传播内层 Cancel 的失败或原生错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            Canceled_ = true;
            Gate_.close();
            (void)Next_->Cancel();
            return {};
        }

        /**
         * @brief 把写半关闭原样转交实际内层载体。
         * @param Handler 接收真实 shutdown 结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Next_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 查询本测试载体是否收到取消。
         * @return OnCancel 已执行时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Canceled() const noexcept
            -> bool
        {
            return Canceled_;
        }

    private:
        /** @brief 持有门控测试载体并借用读取缓冲区。 */
        struct ReadInput final
        {
            /** @brief 保持 PendingWriter 活到异步读取完成。 */
            std::shared_ptr<PendingWriter> Owner;
            /** @brief 直接借用调用方的读取缓冲。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 持有门控测试载体并借用写入缓冲区。 */
        struct WriteInput final
        {
            /** @brief 保持 PendingWriter 活到异步写入完成。 */
            std::shared_ptr<PendingWriter> Owner;
            /** @brief 直接借用调用方的写入字节。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 原协程体原位保留，新前门一次性映射正式结果。 */
        struct ReadWork final
        {
            /**
             * @brief 在原执行域执行一次读取并组装完成结果。
             * @tparam State 当前 composed operation 的状态类型。
             * @param Operation 当前 composed operation 状态。
             * @param Input 拥有 owner 并借用缓冲的读取输入。
             */
            template <class State>
            auto operator()(State Operation, ReadInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                std::error_code Error;
                const auto Count = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->ReadPartial(Input.Buffer, Error), Net::deferred);
                co_return std::tuple{Prism::IoResult{Count, Prism::Fault::FromNative(Error)}};
            }
        };

        /** @brief 在门控测试载体的执行器上启动写入。 */
        struct WriteWork final
        {
            /**
             * @brief 在原执行域等待门控后执行一次写入。
             * @tparam State 当前 composed operation 的状态类型。
             * @param Operation 当前 composed operation 状态。
             * @param Input 拥有 owner 并借用字节的写入输入。
             */
            template <class State>
            auto operator()(State Operation, WriteInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                std::error_code Error;
                const auto Count = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->WritePartial(Input.Buffer, Error), Net::deferred);
                co_return std::tuple{Prism::IoResult{Count, Prism::Fault::FromNative(Error)}};
            }
        };

        /**
         * @brief 从实际内层读取一次并把失败转换为 native error。
         * @param Bytes 接收数据的借用缓冲，须保持至协程结束。
         * @param[out] Error 接收转换后的 native 错误。
         * @return 等待读取结束；返回实际读取字节数。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Bytes, std::error_code& Error)
            -> Net::awaitable<std::size_t>
        {
            const auto Read = co_await Next_->ReadSome(Bytes);
            Error = Prism::Fault::ToNative(Read.Failure);
            co_return Read.Bytes;
        }

        /**
         * @brief 发出 started 通知并等待 release 或 gate 关闭。
         * @param Bytes 借用待写字节，须保持至协程结束。
         * @param[out] Error 接收 gate 或底层写入错误。
         * @return 等待写入结束；gate 关闭时返回零，否则返回底层写入字节数。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Bytes, std::error_code& Error)
            -> Net::awaitable<std::size_t>
        {
            (void)Started_.try_send(boost::system::error_code{});
            boost::system::error_code GateError;
            co_await Gate_.async_receive(Net::redirect_error(Net::use_awaitable, GateError));
            if (GateError)
            {
                Error = std::make_error_code(std::errc::operation_canceled);
                co_return 0;
            }
            const auto Write = co_await Next_->WriteSome(Bytes);
            Error = Prism::Fault::ToNative(Write.Failure);
            co_return Write.Bytes;
        }

        /** @brief 持有被包装的实际读写载体。 */
        Prism::SharedIoTransport Next_;
        /** @brief 在写入第一次等待 gate 前通知测试。 */
        Net::experimental::channel<void(boost::system::error_code)> Started_;
        /** @brief 控制 pending write 继续的所有权通道。 */
        Net::experimental::channel<void(boost::system::error_code)> Gate_;
        /** @brief OnCancel 是否已经执行。 */
        bool Canceled_{false};
    };
} // namespace
