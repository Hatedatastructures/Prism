/** @file TlsOps.hpp @brief 固定Asio 1.89 SSL engine操作；保留字节并只发送本端close_notify。 */
#pragma once
#include <boost/asio/detail/buffer_sequence_adapter.hpp>
#include <boost/asio/ssl/detail/engine.hpp>
#include <boost/asio/ssl/error.hpp>
#include <openssl/err.h>

#include <limits>

namespace Prism::Transport::Detail
{
    namespace SslDetail = boost::asio::ssl::detail;

    /**
     * @brief 在 Asio SSL 引擎上执行数据操作并保留字节计数。
     * @tparam Buffers 按值保存的缓冲序列类型。
     * @tparam Reading 为 true 时读取，否则写入。
     * @details 每次只处理序列中的第一个缓冲。
     * @note 缓冲内存须保持有效至完成。启用部分写且已有写入时，取消错误会被清除。
     */
    template <class Buffers, bool Reading>
    class TlsDataOperation final
    {
    public:
        /**
         * @brief 按值保存缓冲序列。
         * @param Input 缓冲序列；底层内存须保持有效至操作完成，写入时还须保持内容不变。
         */
        explicit TlsDataOperation(Buffers Input) : Buffers_(std::move(Input))
        {
        }

        /**
         * @brief 获取 Asio 跟踪使用的操作名称。
         * @return 生命周期覆盖进程的名称字符串。
         */
        [[nodiscard]] static constexpr auto tracking_name()
            -> const char*
        {
            return "Prism::TlsDataOperation";
        }

        /**
         * @brief 推进一次引擎读写操作。
         * @param Engine 借用的 TLS 引擎。
         * @param[in,out] Error 引擎交付或使用的错误状态。
         * @param[out] Count 本次操作处理的字节数。
         * @return 引擎需要的下一步 I/O 状态。
         */
        auto operator()(SslDetail::engine& Engine, boost::system::error_code& Error, std::size_t& Count)
            -> SslDetail::engine::want
        {
            if constexpr (Reading)
            {
                auto Buffer =
                    boost::asio::detail::buffer_sequence_adapter<boost::asio::mutable_buffer, Buffers>::first(
                        Buffers_);
                const auto Want = Engine.read(Buffer, Error, Count);
                Bytes_ = Count;
                return Want;
            }
            if (Error)
            {
                Count = 0;
                return SslDetail::engine::want_nothing;
            }
            SetPartialWritesEnabled((SSL_get_mode(Engine.native_handle()) & SSL_MODE_ENABLE_PARTIAL_WRITE) !=
                                    0);
            const auto Buffer =
                boost::asio::detail::buffer_sequence_adapter<boost::asio::const_buffer, Buffers>::first(
                    Buffers_);
            const auto Delivered = WriteBytes();
            if (Delivered >= Buffer.size())
            {
                Count = 0;
                return SslDetail::engine::want_nothing;
            }
            auto Want = Engine.write(Buffer + Delivered, Error, Count);
            SetWriteBytes(Delivered + Count);
            if (!Error && Want == SslDetail::engine::want_output && Count != 0 &&
                WriteBytes() < Buffer.size())
                Want = SslDetail::engine::want_output_and_retry;
            return Want;
        }

        /**
         * @brief 向完成处理器交付最终错误和累计字节数。
         * @tparam Handler 完成处理器类型。
         * @param Callback 将以右值方式调用的处理器。
         * @param Error 交付前的错误状态。
         * @param 3 Asio 传入的字节数，本操作使用自身累计值。
         */
        template <class Handler>
        auto call_handler(Handler& Callback, const boost::system::error_code& Error, const std::size_t&) const
            -> void
        {
            auto FinalError = Error;
            std::size_t Delivered;
            if constexpr (Reading)
            {
                Delivered = Bytes_;
            }
            else
            {
                Delivered = WriteBytes();
            }
            if (!Reading && HasPartialWritesEnabled() && Delivered != 0 &&
                FinalError == boost::asio::error::operation_aborted)
                FinalError.clear();
            std::move(Callback)(FinalError, Delivered);
        }

    private:
        /** @brief 在写入计数的最高位保存部分写模式。 */
        static constexpr auto PartialWriteFlag = std::size_t{1}
            << (std::numeric_limits<std::size_t>::digits - 1);

        /**
         * @brief 读取已由 TLS 引擎接收的累计写入字节数。
         * @return 去除模式标志后的字节数。
         */
        [[nodiscard]] auto WriteBytes() const noexcept
            -> std::size_t
        {
            return Bytes_ & ~PartialWriteFlag;
        }

        /**
         * @brief 更新累计写入字节数并保留部分写模式。
         * @param Bytes 要记录的字节数；最高位保留给模式标志。
         */
        auto SetWriteBytes(const std::size_t Bytes) noexcept
            -> void
        {
            Bytes_ = (Bytes & ~PartialWriteFlag) | (Bytes_ & PartialWriteFlag);
        }

        /**
         * @brief 查询是否启用了 TLS 部分写。
         * @return 模式标志已设置时为 true，否则为 false。
         */
        [[nodiscard]] auto HasPartialWritesEnabled() const noexcept
            -> bool
        {
            return (Bytes_ & PartialWriteFlag) != 0;
        }

        /**
         * @brief 更新部分写模式并保留累计字节数。
         * @param Enabled 为 true 时设置模式标志，否则清除。
         */
        auto SetPartialWritesEnabled(const bool Enabled) noexcept
            -> void
        {
            std::size_t Flag = 0;
            if (Enabled)
            {
                Flag = PartialWriteFlag;
            }
            Bytes_ = (Bytes_ & ~PartialWriteFlag) | Flag;
        }

        /** @brief 按值保存的输入或输出缓冲序列。 */
        Buffers Buffers_;
        /** @brief 读取字节数，或含部分写模式标志的累计写入字节数。 */
        std::size_t Bytes_{0};
    };

    /**
     * @brief 推进本端 TLS close_notify 的写半关闭。
     * @details 不取得引擎或 socket 的所有权。
     * @note 尚未发送通知且引擎要求读取时，操作可能等待输入；不能保证没有对端输入时立即完成。
     */
    class TlsWriteShutdownOperation final
    {
    public:
        /**
         * @brief 获取 Asio 跟踪使用的半关闭操作名称。
         * @return 生命周期覆盖进程的名称字符串。
         */
        [[nodiscard]] static constexpr auto tracking_name()
            -> const char*
        {
            return "Prism::TlsWriteShutdown";
        }

        /**
         * @brief 推进本端 close_notify 的生成。
         * @param Engine 借用的 TLS 引擎。
         * @param Error 生成失败时写入错误；未覆盖时保留原值。
         * @param[out] Bytes 此控制操作始终写入零。
         * @return 引擎需要的下一步 I/O 状态。
         */
        auto operator()(SslDetail::engine& Engine, boost::system::error_code& Error, std::size_t& Bytes) const
            -> SslDetail::engine::want
        {
            Bytes = 0;
            auto* Ssl = Engine.native_handle();
            if ((SSL_get_shutdown(Ssl) & SSL_SENT_SHUTDOWN) != 0)
                return SslDetail::engine::want_nothing;
            ERR_clear_error();
            const auto Result = SSL_shutdown(Ssl);
            if (Result >= 0)
                return SslDetail::engine::want_output;
            const auto Reason = SSL_get_error(Ssl, Result);
            if (Reason == SSL_ERROR_WANT_WRITE)
                return SslDetail::engine::want_output_and_retry;
            if (Reason == SSL_ERROR_WANT_READ)
            {
                if ((SSL_get_shutdown(Ssl) & SSL_SENT_SHUTDOWN) != 0)
                    return SslDetail::engine::want_output;
                return SslDetail::engine::want_input_and_retry;
            }
            const auto Native = ERR_get_error();
            if (Native != 0)
                Error = {static_cast<int>(Native), boost::asio::error::get_ssl_category()};
            else if (Reason == SSL_ERROR_ZERO_RETURN)
                Error = boost::asio::error::eof;
            else if (Reason == SSL_ERROR_SYSCALL)
                Error = boost::asio::ssl::error::unspecified_system_error;
            else
                Error = boost::asio::ssl::error::unexpected_result;
            return SslDetail::engine::want_nothing;
        }

        /**
         * @brief 向完成处理器交付半关闭错误。
         * @tparam Handler 完成处理器类型。
         * @param Callback 将以右值方式调用的处理器。
         * @param Error 要交付的错误状态。
         * @param 3 Asio 传入的字节数，本控制操作不使用。
         */
        template <class Handler>
        auto call_handler(Handler& Callback, const boost::system::error_code& Error, const std::size_t&) const
            -> void
        {
            std::move(Callback)(Error);
        }
    };
} // namespace Prism::Transport::Detail
