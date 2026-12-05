/** @file ConnIo.hpp @brief Hysteria2 错误矩阵使用的可编程测试载体。 */
#pragma once

#include <Prism/Foundation/Error.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/async_result.hpp>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_composed.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <span>
#include <stdexcept>
#include <tuple>
#include <utility>
#include <vector>

namespace
{
    /** @brief 本辅助头使用的 Boost.Asio 命名别名。 */
    namespace Net = boost::asio;

    /** @brief 可编程传输桩：注入读取数据、捕获写入、按需模拟读写错误与写入限额。 */
    class ScriptedTransmission final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 以指定执行器创建 UDP 测试载体。
         * @param Executor 载体与组合操作使用的执行器。
         */
        explicit ScriptedTransmission(Net::any_io_executor Executor)
            : Prism::IoCarrier(Executor), Executor_(std::move(Executor))
        {
        }

        /**
         * @brief 获取测试载体保存的执行器。
         * @return 构造时复制保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        /**
         * @brief 获取测试载体模拟的传输类型。
         * @return 始终返回 Type::Udp。
         */
        [[nodiscard]] auto TransportType() const noexcept
            -> Type override
        {
            return Type::Udp;
        }

        /**
         * @brief 发起一次由字段脚本控制的读取。
         * @param Buffer 接收数据的缓冲，须保持有效至完成处理返回。
         * @param Handler 接收读取结果的完成处理函数。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<ReadWork>(
                ReadInput{std::static_pointer_cast<ScriptedTransmission>(
                              Prism::IoCarrier::shared_from_this()),
                          Buffer},
                std::move(Handler));
        }

        /**
         * @brief 发起一次由字段脚本控制的写入。
         * @param Buffer 输入缓冲，须保持有效且不变至完成处理返回。
         * @param Handler 接收写入结果的完成处理函数。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<WriteWork>(
                WriteInput{std::static_pointer_cast<ScriptedTransmission>(
                               Prism::IoCarrier::shared_from_this()),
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
            Prism::IoCarrier::PostResult(
                Executor_, std::move(Handler), Prism::IoResult{0, {}});
        }

        /**
         * @brief 标记测试载体已关闭。
         * @return 默认成功；当前实现不返回关闭错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed = true;
            return {};
        }

        /**
         * @brief 接受取消但不改变测试字段。
         * @return 默认成功；当前实现不记录或返回取消错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

        /** @brief 后续读取依次交付的拥有型源字节。 */
        std::vector<std::uint8_t> ToRead;
        /** @brief 成功进入脚本写入路径时捕获的字节副本。 */
        std::vector<std::uint8_t> Written;
        /** @brief 为 true 时写入立即返回 IoError。 */
        bool WriteFail{false};
        /** @brief 为 true 时写协程抛出 runtime_error。 */
        bool WriteThrow{false};
        /** @brief 允许成功捕获的最大写入次数。 */
        std::size_t WriteLimit{std::numeric_limits<std::size_t>::max()};
        /** @brief 已成功捕获的写入次数。 */
        std::size_t WritesDone{0};
        /** @brief 从一计数的读取失败阈值。 */
        std::size_t ReadFailAt{std::numeric_limits<std::size_t>::max()};
        /** @brief 复制最后源字节后是否附带一次 IoError。 */
        bool ReadFailureWithBytesAtEnd{false};
        /** @brief 已执行的读取调用次数。 */
        std::size_t ReadsDone{0};
        /** @brief 为 true 时读取返回超过缓冲容量的字节数。 */
        bool OverreportRead{false};
        /** @brief 为 true 时写入返回超过输入长度的字节数。 */
        bool OverreportWrite{false};
        /** @brief 为 true 时源字节耗尽返回 Eof，否则返回零成功。 */
        bool EofOnDrain{false};
        /** @brief OnClose 是否执行过。 */
        bool Closed{false};

        /**
         * @brief 读取已消费的源字节数。
         * @return 当前读取位置，单位为字节。
         */
        [[nodiscard]] auto ReadPosition() const noexcept
            -> std::size_t
        {
            return ReadPosition_;
        }

    private:
        /** @brief 持有测试读取的传输桩并借用输出缓冲区。 */
        struct ReadInput final
        {
            /** @brief 保持测试载体活到组合读取结束。 */
            std::shared_ptr<ScriptedTransmission> Owner;
            /** @brief 直接借用的调用方读取缓冲。 */
            std::span<std::byte> Buffer;
        };
        /** @brief 持有测试写入的传输桩并借用输入缓冲区。 */
        struct WriteInput final
        {
            /** @brief 保持测试载体活到组合写入结束。 */
            std::shared_ptr<ScriptedTransmission> Owner;
            /** @brief 直接借用的调用方写入缓冲。 */
            std::span<const std::byte> Buffer;
        };
        /** @brief 在测试传输执行器启动一次读取。 */
        struct ReadWork final
        {
            /**
             * @brief 在原执行域执行一次脚本读取。
             * @tparam State 当前组合操作状态类型。
             * @param Operation 当前组合操作状态。
             * @param Input 拥有测试载体并借用读取缓冲的输入。
             */
            template<class State>
            auto operator()(State Operation, ReadInput Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                const auto Result = co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->ReadPartial(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };
        /** @brief 在测试传输执行器启动一次写入并映射异常。 */
        struct WriteWork final
        {
            /**
             * @brief 在原执行域执行写入并把异常映射为 IoError。
             * @tparam State 当前组合操作状态类型。
             * @param Operation 当前组合操作状态。
             * @param Input 拥有测试载体并借用写入缓冲的输入。
             */
            template<class State>
            auto operator()(State Operation, WriteInput Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                auto [Exception, Result] = co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->WritePartial(Input.Buffer),
                    Net::as_tuple(Net::deferred));
                if (Exception)
                {
                    co_return std::tuple{Prism::IoResult{
                        0, Prism::Fault::FromNative(
                            Prism::make_error_code(Prism::Error::IoError))}};
                }
                co_return std::tuple{Result};
            }
        };
        /**
         * @brief 以组合操作发起脚本读写。
         * @tparam Work 负责在原执行域启动操作的组合函数类型。
         * @tparam Input 持有测试载体所有权和借用缓冲的输入类型。
         * @param Value 按值移入组合操作的状态。
         * @param Handler 接收最终读取或写入结果的完成处理函数。
         */
        template<class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()),
                Handler, std::move(Value));
        }

        /**
         * @brief 按读取阈值和源字节执行一次读取。
         * @param Buffer 调用期间借用的输出缓冲，须保持至完成处理返回。
         * @return 等待执行器让出后返回脚本字节数及错误；超报模式返回容量加一。
         * @details 最后字节可同时携带 IoError。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            co_await Net::post(Executor_, Net::use_awaitable);
            ++ReadsDone;
            if (ReadsDone >= ReadFailAt)
            {
                co_return Prism::IoResult{
                    0, Prism::Fault::FromNative(Prism::make_error_code(Prism::Error::IoError))};
            }
            if (OverreportRead)
            {
                co_return Prism::IoResult{Buffer.size() + 1, {}};
            }
            if (ReadPosition_ >= ToRead.size())
            {
                Prism::Fault::Failure Failure;
                if (EofOnDrain)
                {
                    Failure = Prism::Fault::Failure{Prism::Fault::Code::Eof};
                }
                co_return Prism::IoResult{0, Failure};
            }
            const auto Count = std::min(Buffer.size(), ToRead.size() - ReadPosition_);
            std::memcpy(Buffer.data(), ToRead.data() + ReadPosition_, Count);
            ReadPosition_ += Count;
            if (ReadFailureWithBytesAtEnd && ReadPosition_ == ToRead.size())
            {
                ReadFailureWithBytesAtEnd = false;
                co_return Prism::IoResult{
                    Count, Prism::Fault::FromNative(
                        Prism::make_error_code(Prism::Error::IoError))};
            }
            co_return Prism::IoResult{Count, {}};
        }

        /**
         * @brief 按字段脚本捕获一次写入。
         * @param Buffer 调用期间借用的输入字节，须保持至完成处理返回。
         * @return 成功返回输入长度；超报模式返回长度加一，失败返回零和 IoError。
         * @details WriteThrow 直接抛异常，由组合层映射。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (WriteThrow)
            {
                throw std::runtime_error("Scripted write throw");
            }
            if (WriteFail || WritesDone >= WriteLimit)
            {
                co_return Prism::IoResult{
                    0, Prism::Fault::FromNative(Prism::make_error_code(Prism::Error::IoError))};
            }
            const auto *Source = reinterpret_cast<const std::uint8_t *>(Buffer.data());
            Written.insert(Written.end(), Source, Source + Buffer.size());
            ++WritesDone;
            if (OverreportWrite)
            {
                co_return Prism::IoResult{Buffer.size() + 1, {}};
            }
            co_return Prism::IoResult{Buffer.size(), {}};
        }

        /** @brief 本载体及组合操作使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief ToRead 中下一次交付的字节位置。 */
        std::size_t ReadPosition_{0};
    };
} // namespace
