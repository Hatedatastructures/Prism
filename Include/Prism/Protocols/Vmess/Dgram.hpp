/**
 * @file Dgram.hpp
 * @brief VMess UDP 包连接对象（IoCarrier 装饰器）
 * @details 将固定目标的数据分块暴露为数据报。
 */

#pragma once
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>
#include <cstdint>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Contract/Io/PktXferRes.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Protocols/Vmess/Connection/Conn.hpp>

namespace Prism::Vmess
{

    /**
     * @class Dgram
     * @brief VMess UDP 包连接对象（IoCarrier 装饰器）
     * @tparam Memory 底层 VMess 连接的会话内存策略。
     * @details 共享持有底层流连接，目标由握手确定。
     * @note 对象禁止复制和移动；数据报操作期间调用方须保持本对象有效。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<1024>>
    class Dgram : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 构造函数（工厂调用）
         * @param Stream 已握手的底层流连接；接管传入的共享引用。
         */
        explicit Dgram(SharedIoCarrier Stream)
            : Prism::IoCarrier(
                  [&Stream]() -> Net::any_io_executor
                  {
                      if (Stream)
                      {
                          return Stream->Executor();
                      }
                      return {};
                  }()),
              NextLayer_(std::move(Stream))
        {
        }

        /**
         * @brief 禁止复制 VMess 数据报连接。
         * @param 1 不可复制的连接。
         */
        Dgram(const Dgram&) = delete;

        /**
         * @brief 禁止复制赋值 VMess 数据报连接。
         * @param 1 不可复制的连接。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const Dgram&)
            -> Dgram& = delete;

        /**
         * @brief 禁止移动构造 VMess 数据报连接。
         * @param 1 不可移动的连接。
         */
        Dgram(Dgram&&) = delete;

        /**
         * @brief 禁止移动赋值 VMess 数据报连接。
         * @param 1 不可赋值的连接。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(Dgram&&)
            -> Dgram& = delete;

        /**
         * @brief 获取执行器。
         * @return 底层执行器；没有底层流时返回基类执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            if (!NextLayer_)
            {
                return Prism::IoCarrier::Executor();
            }
            return NextLayer_->Executor();
        }

        /**
         * @brief 获取数据报传输类型。
         * @return 返回 Udp。
         */
        [[nodiscard]] auto TransportType() const noexcept
            -> Type override
        {
            return Type::Udp;
        }

        /**
         * @brief 向握手固定目标发送一个 UDP 数据报（加密一个 chunk）。
         * @param Payload 借用的载荷，须保持有效且不变至协程结束。
         * @return 等待发送结束，返回载荷和 wire 进度及完整失败。
         */
        [[nodiscard]] auto AsyncSendDatagram(std::span<const std::uint8_t> Payload)
            -> Net::awaitable<Prism::Contract::Io::PktXferRes>
        {
            return AsyncSendDatagramImpl(Payload);
        }

        /**
         * @brief 接收一个 UDP 数据报（解密一个 chunk）。
         * @param[out] Payload 借用的输出缓冲，须保持有效至协程结束。
         * @return 等待接收结束，返回载荷和 wire 进度及完整失败。
         */
        [[nodiscard]] auto AsyncReceiveDatagram(std::vector<std::uint8_t>& Payload)
            -> Net::awaitable<Prism::Contract::Io::PktXferRes>
        {
            return AsyncReceiveDatagramImpl(Payload);
        }

        /**
         * @brief 向底层流转交读取。
         * @param Buffer 借用的输出缓冲，须保持有效至 Handler 开始执行。
         * @param Handler 接收读取进度和结果。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!NextLayer_)
            {
                Prism::IoCarrier::PostResult(Executor(), std::move(Handler),
                                             Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            NextLayer_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 向底层流转交写入。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至 Handler 开始执行。
         * @param Handler 接收写入进度和结果。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!NextLayer_)
            {
                Prism::IoCarrier::PostResult(Executor(), std::move(Handler),
                                             Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            NextLayer_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 向底层流转交写半关闭。
         * @param Handler 接收半关闭结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (!NextLayer_)
            {
                Prism::IoCarrier::PostResult(Executor(), std::move(Handler),
                                             Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            NextLayer_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 请求关闭底层流连接。
         * @return 底层关闭结果；没有底层流时返回成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            if (NextLayer_)
            {
                return NextLayer_->Close();
            }
            return {};
        }

        /**
         * @brief 请求取消底层挂起操作。
         * @return 底层取消结果；没有底层流时返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            if (NextLayer_)
            {
                return NextLayer_->Cancel();
            }
            return {};
        }

        /**
         * @brief 借用底层传输。
         * @return 底层指针；释放或销毁后失效，没有底层流时为空。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 借用只读底层传输。
         * @return 底层指针；释放或销毁后失效，没有底层流时为空。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 移出底层传输句柄。
         * @return 原共享句柄；没有底层流时为空。
         */
        [[nodiscard]] auto Release()
            -> SharedIoCarrier override
        {
            return std::move(NextLayer_);
        }

        /**
         * @brief 获取底层流连接。
         * @return 共享句柄；没有底层流时为空。
         */
        [[nodiscard]] auto Stream() const noexcept
            -> SharedIoCarrier
        {
            return NextLayer_;
        }

        /**
         * @brief 获取底层 VMess 协议连接。
         * @return 共享连接；底层不存在或类型不匹配时为空。
         */
        [[nodiscard]] auto SessionConnection() const noexcept
            -> std::shared_ptr<Conn<Memory>>
        {
            return std::dynamic_pointer_cast<Conn<Memory>>(NextLayer_);
        }

    private:
        /**
         * @brief 转调底层数据报发送（chunk 加密）。
         * @param Payload 借用至协程完成且保持不变的载荷。
         * @return 等待发送，交付载荷字节数、帧传输字节数和错误；连接缺失时返回 IoError。
         */
        [[nodiscard]] auto AsyncSendDatagramImpl(std::span<const std::uint8_t> Payload)
            -> Net::awaitable<Prism::Contract::Io::PktXferRes>
        {
            if (!NextLayer_)
            {
                co_return Prism::Contract::Io::PktXferRes{0, 0, {Prism::Fault::Code::IoError}};
            }
            auto Connection = SessionConnection();
            if (!Connection)
            {
                co_return Prism::Contract::Io::PktXferRes{0, 0, {Prism::Fault::Code::IoError}};
            }
            co_return co_await Connection->AsyncSendDatagram(Payload);
        }

        /**
         * @brief 转调底层数据报接收（chunk 解密）。
         * @param[out] Payload 借用至协程完成的接收载荷。
         * @return 等待接收，交付载荷字节数、帧传输字节数和错误；连接缺失时返回 IoError。
         */
        [[nodiscard]] auto AsyncReceiveDatagramImpl(std::vector<std::uint8_t>& Payload)
            -> Net::awaitable<Prism::Contract::Io::PktXferRes>
        {
            if (!NextLayer_)
            {
                co_return Prism::Contract::Io::PktXferRes{0, 0, {Prism::Fault::Code::IoError}};
            }
            auto Connection = SessionConnection();
            if (!Connection)
            {
                co_return Prism::Contract::Io::PktXferRes{0, 0, {Prism::Fault::Code::IoError}};
            }
            co_return co_await Connection->AsyncReceiveDatagram(Payload);
        }

        /** @brief 共享持有的底层流连接。 */
        SharedIoCarrier NextLayer_;
    };

    /// 包连接共享指针
    using SharedDgram = std::shared_ptr<Dgram<>>;

} // namespace Prism::Vmess
