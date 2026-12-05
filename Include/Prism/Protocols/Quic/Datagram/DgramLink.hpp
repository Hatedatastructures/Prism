/**
 * @file DgramLink.hpp
 * @brief QUIC 数据报提供者与 Prism 传输适配器
 */
#pragma once
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <memory>
#include <span>
#include <stdexcept>
#include <system_error>

#include <Prism/Protocols/Common/IoBridge.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <utility>

namespace Prism::Quic
{

    namespace Net = boost::asio;

    /**
     * @class DatagramProvider
     * @brief QUIC 数据报数据面提供者
     * @details 每次读写对应一个数据报。
     */
    class DatagramProvider
    {
    public:
        /** @brief 销毁数据报 provider。 */
        virtual ~DatagramProvider() noexcept = default;

        /**
         * @brief 获取异步操作执行器。
         * @return 提供者使用的执行器。
         */
        [[nodiscard]] virtual auto Executor() const
            -> Net::any_io_executor = 0;

        /**
         * @brief 接收一个数据报
         * @param Buffer 接收缓冲区，须保持有效至协程完成。
         * @param[out] ErrorCode 接收错误，须保持有效至协程完成。
         * @return 等待接收结束后返回字节数；超过缓冲区时截断策略由实现决定。
         */
        [[nodiscard]] virtual auto Receive(
            std::span<std::byte> Buffer,
            std::error_code &ErrorCode)
            -> Net::awaitable<std::size_t> = 0;

        /**
         * @brief 发送一个数据报
         * @param Buffer 待发送数据报，须保持有效且不变至协程完成。
         * @param[out] ErrorCode 发送错误，须保持有效至协程完成。
         * @return 等待操作结束后返回受理字节数；小于 Buffer.size() 时为短写。
         */
        [[nodiscard]] virtual auto Send(
            std::span<const std::byte> Buffer,
            std::error_code &ErrorCode)
            -> Net::awaitable<std::size_t> = 0;

        /**
         * @brief 关闭数据报提供者
         */
        virtual auto Close()
            -> void = 0;

        /**
         * @brief 取消挂起的数据报操作
         * @note 不关闭连接；已经交给底层发送的数据报仍可能到达对端。
         */
        virtual auto Cancel()
            -> void = 0;

        /**
         * @brief 查询提供者是否已关闭。
         * @return 已关闭时为 true，否则为 false。
         */
        [[nodiscard]] virtual auto IsClosed() const noexcept
            -> bool = 0;
    };

    /** @brief 数据报提供者共享指针。 */
    using SharedDatagramProvider = std::shared_ptr<DatagramProvider>;

    /**
     * @class DgramLink
     * @brief 将数据报提供者适配为 Prism IoCarrier
     * @details 短写作为错误交付，不拆成多个数据报。
     */
    class DgramLink final : public Prism::IoCarrier
    {
        /**
         * @brief 获取提供者的有效执行器。
         * @param Provider 待检查的数据报提供者。
         * @return 提供者执行器；提供者或执行器为空时抛出 invalid_argument。
         */
        [[nodiscard]] static auto RequireProviderExecutor(const SharedDatagramProvider &Provider)
            -> Net::any_io_executor;

    public:
        /**
         * @brief 构造适配器。
         * @param Provider 共享持有的数据报提供者；空指针或空执行器抛出 invalid_argument。
         */
        explicit DgramLink(SharedDatagramProvider Provider)
            : Prism::IoCarrier(RequireProviderExecutor(Provider)),
              Provider_(std::move(Provider))
        {
        }

        /**
         * @brief 获取数据报操作执行器。
         * @return 提供者执行器；没有提供者时返回基类执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            if (Provider_)
            {
                return Provider_->Executor();
            }
            return Prism::IoCarrier::Executor();
        }

        /**
         * @brief 获取适配后的传输类型。
         * @return 返回数据报类型 Udp。
         */
        [[nodiscard]] auto TransportType() const noexcept
            -> Type override
        {
            return Type::Udp;
        }

        /**
         * @brief 委托提供者读取一个数据报。
         * @param Buffer 输出缓冲，须保持有效至回调返回。
         * @param Handler 接收字节数与错误的回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::Protocols::StartPartialRead(
                Prism::Protocols::PartialReadInput<DgramLink>{Owner(), Buffer, Executor()},
                std::move(Handler));
        }

        /**
         * @brief 委托提供者写入一个数据报。
         * @param Buffer 输入缓冲，须保持有效且不变至回调返回。
         * @param Handler 接收字节数与错误的回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::Protocols::StartPartialWrite(
                Prism::Protocols::PartialWriteInput<DgramLink>{Owner(), Buffer, Executor()},
                std::move(Handler));
        }

        /**
         * @brief 数据报载体没有独立写方向 END_STREAM；半关闭按已交付返回。
         * @param Handler 接收完成结果的回调。
         * @note 调用者不得据此断言对端已收到半关闭；反向读取保持可用。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), Prism::IoResult{0, {}});
        }

        /**
         * @brief 关闭数据报载体
         * @return 调用提供者关闭后返回成功；不表示提供者已完成关闭。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            if (Provider_)
            {
                Provider_->Close();
            }
            return {};
        }

        /**
         * @brief 请求取消挂起的数据报操作。
         * @return 调用提供者取消后返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            if (Provider_)
            {
                Provider_->Cancel();
            }
            return {};
        }

        /**
         * @brief 委托提供者读取一个数据报。
         * @param Buffer 输出缓冲，须保持有效至协程完成。
         * @return 等待读取结束，交付字节数与错误。
         * @note 直接调用时须保持本对象存活至协程结束。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 委托提供者写入一个数据报。
         * @param Buffer 输入缓冲，须保持有效且不变至协程完成。
         * @return 等待写入结束；短写时保留字节数并返回错误。
         * @note 直接调用时须保持本对象存活至协程结束。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 查询提供者是否仍然打开。
         * @return 提供者存在且未关闭时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Provider_ && !Provider_->IsClosed();
        }

        /**
         * @brief 获取数据报提供者。
         * @return 共享持有的提供者。
         */
        [[nodiscard]] auto Provider() const noexcept
            -> SharedDatagramProvider
        {
            return Provider_;
        }

    private:
        /**
         * @brief 获取适配器的共享所有权。
         * @return 指向当前适配器的共享指针。
         */
        [[nodiscard]] auto Owner()
            -> std::shared_ptr<DgramLink>
        {
            return std::static_pointer_cast<DgramLink>(IoCarrier::shared_from_this());
        }

        /** @brief 共享持有的底层数据报提供者。 */
        SharedDatagramProvider Provider_;
    };

    /** @brief 数据报适配器共享指针。 */
    using SharedDgramLink = std::shared_ptr<DgramLink>;

} // namespace Prism::Quic
