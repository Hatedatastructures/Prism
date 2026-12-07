/**
 * @file Layer.hpp
 * @brief 传输接口测试共用的叶子和装饰器替身。
 */
#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Category.hpp>
#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <cstddef>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    /** @brief 返回零填充数据并记录关闭和取消的叶子传输。 */
    class LeafTransmission final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 创建返回零填充数据的叶子载体。
         * @param Ex 用于载体操作和排队回调的执行器。
         */
        explicit LeafTransmission(Net::any_io_executor Ex) : Prism::IoTransport(Ex), Ex_(std::move(Ex))
        {
        }

        /**
         * @brief 获取载体使用的执行器。
         * @return 构造时提供的执行器。
         */
        auto Executor() const
            -> ExecutorType override
        {
            return Ex_;
        }

        /**
         * @brief 将缓冲全部填零并同步交付读取结果。
         * @param Buffer 接收零填充数据的缓冲，须在回调返回前保持有效。
         * @param Handler 接收缓冲大小及成功结果的回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            std::error_code OperationFailure;
            std::memset(Buffer.data(), 0, Buffer.size());
            OperationFailure.clear();
            {
                std::move(Handler)(
                    Prism::IoResult{Buffer.size(), Prism::Fault::FromNative(OperationFailure)});
                return;
            }
        }

        /**
         * @brief 同步报告整个写入缓冲已被处理。
         * @param Buffer 用于确定写入字节数的缓冲，须在回调返回前保持有效。
         * @param Handler 接收缓冲大小及成功结果的回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            std::error_code OperationFailure;
            (void)Buffer;
            OperationFailure.clear();
            {
                std::move(Handler)(
                    Prism::IoResult{Buffer.size(), Prism::Fault::FromNative(OperationFailure)});
                return;
            }
        }

        /**
         * @brief 记录关闭请求已交付给替身。
         * @return 始终返回成功。
         */
        auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;

            return {};
        }

        /**
         * @brief 记录取消请求已交付给替身。
         * @return 始终返回成功。
         */
        auto OnCancel()
            -> ControlResult override
        {
            Canceled_ = true;

            return {};
        }

        /** @brief 是否已调用关闭处理函数。 */
        bool Closed_{false};
        /** @brief 是否已调用取消处理函数。 */
        bool Canceled_{false};

    private:
        /** @brief 保存构造时提供的执行器。 */
        Net::any_io_executor Ex_;

        /**
         * @brief 将半关闭请求交给下层；无下层时排队交付成功。
         * @param Handler 接收下层结果，或零字节和成功结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (auto* Inner = NextLayer())
            {
                Inner->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), Prism::IoResult{0, {}});
        }
    };

    /** @brief 可配置读写结果的装饰器替身；Inner 为借用指针。 */
    class MockTransmission : public Prism::IoTransport
    {
    public:
        /**
         * @brief 创建读写结果可配置的装饰器替身。
         * @param Ex 用于载体操作和排队回调的执行器。
         * @param Inner 借用的下层载体，可为空；使用时须保持有效。
         */
        explicit MockTransmission(Net::any_io_executor Ex, Prism::IoTransport* Inner = nullptr)
            : Prism::IoTransport(Ex), Ex_(std::move(Ex)), Inner_(Inner)
        {
        }

        /**
         * @brief 获取载体使用的执行器。
         * @return 构造时提供的执行器。
         */
        auto Executor() const
            -> ExecutorType override
        {
            return Ex_;
        }

        /**
         * @brief 同步交付配置的读错误、EOF 或预读数据。
         * @param Buffer 接收读取数据的缓冲，须在回调返回前保持有效。
         * @param Handler 接收读取字节数及结果的回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            std::error_code OperationFailure;
            if (ReadErr_)
            {
                OperationFailure = *ReadErr_;
                {
                    std::move(Handler)(Prism::IoResult{0, Prism::Fault::FromNative(OperationFailure)});
                    return;
                }
            }
            if (ReadBuf_.empty())
            {
                OperationFailure.clear();
                {
                    std::move(Handler)(Prism::IoResult{0, {Prism::Fault::Code::Eof}});
                    return;
                } // EOF
            }
            const auto ByteCount = std::min(Buffer.size(), std::min(ReadBuf_.size(), ReadMax_));
            std::memcpy(Buffer.data(), ReadBuf_.data(), ByteCount);
            ReadBuf_.erase(ReadBuf_.begin(), ReadBuf_.begin() + static_cast<std::ptrdiff_t>(ByteCount));
            OperationFailure.clear();
            {
                std::move(Handler)(Prism::IoResult{ByteCount, Prism::Fault::FromNative(OperationFailure)});
                return;
            }
        }

        /**
         * @brief 同步交付配置的写错误、零进度或限长写入结果。
         * @param Buffer 用于确定写入字节数的缓冲，须在回调返回前保持有效。
         * @param Handler 接收写入字节数及结果的回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            std::error_code OperationFailure;
            if (WriteErr_)
            {
                OperationFailure = *WriteErr_;
                {
                    std::move(Handler)(Prism::IoResult{0, Prism::Fault::FromNative(OperationFailure)});
                    return;
                }
            }
            if (WriteZero_)
            {
                OperationFailure.clear();
                {
                    std::move(Handler)(Prism::IoResult{0, Prism::Fault::FromNative(OperationFailure)});
                    return;
                }
            }
            const auto ByteCount = std::min(Buffer.size(), WriteMax_);
            Written_ += ByteCount;
            OperationFailure.clear();
            {
                std::move(Handler)(Prism::IoResult{ByteCount, Prism::Fault::FromNative(OperationFailure)});
                return;
            }
        }

        /**
         * @brief 记录关闭请求已交付给替身。
         * @return 始终返回成功。
         */
        auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;

            return {};
        }

        /**
         * @brief 记录取消请求已交付给替身。
         * @return 始终返回成功。
         */
        auto OnCancel()
            -> ControlResult override
        {
            Canceled_ = true;

            return {};
        }

        /**
         * @brief 获取借用的下层载体。
         * @return 构造时的下层指针，未提供时为空。
         */
        auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return Inner_;
        }

        /**
         * @brief 以只读方式获取借用的下层载体。
         * @return 构造时的下层指针，未提供时为空。
         */
        auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return Inner_;
        }

        /**
         * @brief 取走预先配置的释放结果。
         * @return 配置的共享载体；未配置或已取走时为空。
         */
        auto Release()
            -> std::shared_ptr<Prism::IoTransport> override
        {
            auto ReadCarrier = std::move(Released_);
            Released_.reset();
            return ReadCarrier;
        }

        /**
         * @brief 替换后续读取使用的数据。
         * @param Data 转入替身的预读数据。
         */
        auto SetReadData(std::vector<std::byte> Data)
            -> void
        {
            ReadBuf_ = std::move(Data);
        }

        /**
         * @brief 设置单次读取的字节上限。
         * @param Maximum 最多读取的字节数，零表示不读取数据。
         */
        auto SetReadMax(std::size_t Maximum)
            -> void
        {
            ReadMax_ = Maximum;
        }

        /**
         * @brief 设置读取时优先交付的错误。
         * @param Error 替代预读数据和 EOF 结果的原生错误码。
         */
        auto SetReadError(std::error_code Error)
            -> void
        {
            ReadErr_ = Error;
        }

        /**
         * @brief 设置单次写入的字节上限。
         * @param Maximum 最多写入的字节数，零表示不写入数据。
         */
        auto SetWriteMax(std::size_t Maximum)
            -> void
        {
            WriteMax_ = Maximum;
        }

        /**
         * @brief 配置写入是否返回零字节且无错误。
         * @param Enabled 为 true 时启用零进度结果；另设写错误时先交付该错误。
         */
        auto SetWriteZero(bool Enabled)
            -> void
        {
            WriteZero_ = Enabled;
        }

        /**
         * @brief 设置写入时优先交付的错误。
         * @param Error 替代写入结果的原生错误码。
         */
        auto SetWriteError(std::error_code Error)
            -> void
        {
            WriteErr_ = Error;
        }

        /**
         * @brief 配置下一次释放操作交付的载体。
         * @param Transmission 转入替身的共享载体，可为空。
         */
        auto SetRelease(std::shared_ptr<Prism::IoTransport> Transmission)
            -> void
        {
            Released_ = std::move(Transmission);
        }

        /** @brief 已报告写入的累计字节数。 */
        std::size_t Written_{0};
        /** @brief 是否已调用关闭处理函数。 */
        bool Closed_{false};
        /** @brief 是否已调用取消处理函数。 */
        bool Canceled_{false};

    private:
        /** @brief 保存构造时提供的执行器。 */
        Net::any_io_executor Ex_;
        /** @brief 借用的下层载体，不负责延长其寿命。 */
        Prism::IoTransport* Inner_{nullptr};
        /** @brief 尚未交付的预读数据。 */
        std::vector<std::byte> ReadBuf_;
        /** @brief 已配置的读取错误；有值时优先于预读数据。 */
        std::optional<std::error_code> ReadErr_;
        /** @brief 单次读取最多交付的字节数。 */
        std::size_t ReadMax_{SIZE_MAX};
        /** @brief 单次写入最多报告的字节数。 */
        std::size_t WriteMax_{SIZE_MAX};
        /** @brief 是否在没有写错误时交付零进度。 */
        bool WriteZero_{false};
        /** @brief 已配置的写入错误；有值时优先于其他结果。 */
        std::optional<std::error_code> WriteErr_;
        /** @brief 等待 Release 取走的共享载体。 */
        std::shared_ptr<Prism::IoTransport> Released_;

        /**
         * @brief 将半关闭请求交给下层；无下层时排队交付成功。
         * @param Handler 接收下层结果，或零字节和成功结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (auto* Inner = NextLayer())
            {
                Inner->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), Prism::IoResult{0, {}});
        }
    };

    /** @brief 通过返回 UDP 类型验证装饰器类型识别。 */
    class UdpDecorator final : public MockTransmission
    {
    public:
        using MockTransmission::MockTransmission;

        /**
         * @brief 获取测试装饰器声明的传输类型。
         * @return 始终返回 UDP 类型。
         */
        auto TransportType() const noexcept
            -> Type override
        {
            return Type::Udp;
        }
    };

    /** @brief 提供非 final 的中间载体，供默认实现和虚调用测试使用。 */
    class IntermediateTransmission : public Prism::IoTransport
    {
    public:
        /**
         * @brief 创建用于默认实现测试的中间载体。
         * @param Ex 用于载体操作和排队回调的执行器。
         */
        explicit IntermediateTransmission(Net::any_io_executor Ex)
            : Prism::IoTransport(Ex), Ex_(std::move(Ex))
        {
        }

        /**
         * @brief 获取载体使用的执行器。
         * @return 构造时提供的执行器。
         */
        auto Executor() const
            -> ExecutorType override
        {
            return Ex_;
        }

        /**
         * @brief 将缓冲全部填零并同步交付读取结果。
         * @param Buffer 接收零填充数据的缓冲，须在回调返回前保持有效。
         * @param Handler 接收缓冲大小及成功结果的回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            std::error_code OperationFailure;
            std::memset(Buffer.data(), 0, Buffer.size());
            OperationFailure.clear();
            {
                std::move(Handler)(
                    Prism::IoResult{Buffer.size(), Prism::Fault::FromNative(OperationFailure)});
                return;
            }
        }

        /**
         * @brief 同步报告整个写入缓冲已被处理。
         * @param Buffer 用于确定写入字节数的缓冲，须在回调返回前保持有效。
         * @param Handler 接收缓冲大小及成功结果的回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            std::error_code OperationFailure;
            (void)Buffer;
            OperationFailure.clear();
            {
                std::move(Handler)(
                    Prism::IoResult{Buffer.size(), Prism::Fault::FromNative(OperationFailure)});
                return;
            }
        }

        /**
         * @brief 接收关闭请求。
         * @return 始终返回成功。
         */
        auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        /**
         * @brief 接收取消请求。
         * @return 始终返回成功。
         */
        auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 保存构造时提供的执行器。 */
        Net::any_io_executor Ex_;

        /**
         * @brief 将半关闭请求交给下层；无下层时排队交付成功。
         * @param Handler 接收下层结果，或零字节和成功结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (auto* Inner = NextLayer())
            {
                Inner->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), Prism::IoResult{0, {}});
        }
    };

    /** @brief 在操作中注入异常的测试载体。 */
    class ThrowingTransmission final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 创建在读写时抛出异常的测试载体。
         * @param Ex 用于载体操作和排队回调的执行器。
         */
        explicit ThrowingTransmission(Net::any_io_executor Ex) : Prism::IoTransport(Ex), Ex_(std::move(Ex))
        {
        }

        /**
         * @brief 获取载体使用的执行器。
         * @return 构造时提供的执行器。
         */
        auto Executor() const
            -> ExecutorType override
        {
            return Ex_;
        }

        /**
         * @brief 不交付结果，直接抛出读取异常。
         * @param 1 未使用的读取缓冲。
         * @param Handler 未调用的完成回调。
         */
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            throw std::runtime_error("read failure");
        }

        /**
         * @brief 不交付结果，直接抛出写入异常。
         * @param 1 未使用的写入缓冲。
         * @param Handler 未调用的完成回调。
         */
        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            throw std::runtime_error("write failure");
        }

        /**
         * @brief 接收关闭请求。
         * @return 始终返回成功。
         */
        auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        /**
         * @brief 接收取消请求。
         * @return 始终返回成功。
         */
        auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 保存构造时提供的执行器。 */
        Net::any_io_executor Ex_;

        /**
         * @brief 将半关闭请求交给下层；无下层时排队交付成功。
         * @param Handler 接收下层结果，或零字节和成功结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (auto* Inner = NextLayer())
            {
                Inner->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), Prism::IoResult{0, {}});
        }
    };

} // namespace
