/** @file SockXfer.cpp @brief 已接纳 socket 的跨 executor native owner 移交。 */
#include <Prism/Net/Tcp/SockXfer.hpp>

#if defined(_WIN32)
#include <winsock2.h>
#else
#include <cerrno>
#include <unistd.h>
#endif

#include <boost/asio/error.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <expected>
#include <system_error>
#include <utility>

namespace Prism::Network::Tcp
{
    namespace Detail
    {
        /** @brief 移交前持有原生 socket，未释放时负责关闭句柄。 */
        class NativeSocketGuard final
        {
        public:
            /**
             * @brief 接管需要在移交失败时关闭的原生句柄。
             * @param Handle 已从 socket 释放且由本守卫接管的句柄。
             */
            explicit NativeSocketGuard(const TcpSocket::native_handle_type Handle) noexcept : Handle_(Handle)
            {
            }

            /**
             * @brief 禁止复制原生句柄守卫。
             * @param 1 被禁止复制的守卫。
             */
            NativeSocketGuard(const NativeSocketGuard&) = delete;

            /**
             * @brief 禁止复制赋值原生句柄守卫。
             * @param 1 被禁止复制的守卫。
             * @return 此操作已禁用。
             */
            auto operator=(const NativeSocketGuard&)
                -> NativeSocketGuard& = delete;

            /** @brief 仍持有句柄时尝试关闭；析构不报告关闭错误。 */
            ~NativeSocketGuard() noexcept
            {
                (void)Close();
            }

            /**
             * @brief 读取保存的原生句柄，不移交关闭责任。
             * @return 保存的句柄值；调用方须保证句柄仍有效。
             */
            [[nodiscard]] auto Get() const noexcept
                -> TcpSocket::native_handle_type
            {
                return Handle_;
            }

            /**
             * @brief 放弃守卫的句柄关闭责任。
             * @return 保存的句柄值；之后由接收方负责关闭。
             */
            [[nodiscard]] auto Release() noexcept
                -> TcpSocket::native_handle_type
            {
                Owns_ = false;
                return Handle_;
            }

            /**
             * @brief 尝试关闭仍由守卫持有的句柄。
             * @return 已关闭或未持有时返回空错误；关闭失败时返回原生错误。
             * @note Windows 重试后仍为 WSAEWOULDBLOCK 时保留关闭责任供后续重试。
             */
            [[nodiscard]] auto Close() noexcept
                -> std::error_code
            {
                if (!Owns_)
                {
                    return {};
                }
#if defined(_WIN32)
                if (::closesocket(Handle_) == SOCKET_ERROR)
                {
                    const auto CloseError = ::WSAGetLastError();
                    if (CloseError == WSAEWOULDBLOCK)
                    {
                        const linger AbortiveClose{1, 0};
                        // WSAEWOULDBLOCK 保留有效句柄；优先改为中止关闭，并始终重试 closesocket。
                        (void)::setsockopt(Handle_, SOL_SOCKET, SO_LINGER,
                                           reinterpret_cast<const char*>(&AbortiveClose),
                                           static_cast<int>(sizeof(AbortiveClose)));
                        if (::closesocket(Handle_) == SOCKET_ERROR)
                        {
                            const auto RetryError = ::WSAGetLastError();
                            if (RetryError != WSAEWOULDBLOCK)
                                Owns_ = false;
                            return static_cast<std::error_code>(
                                boost::system::error_code(RetryError, Net::error::get_system_category()));
                        }
                        Owns_ = false;
                        return {};
                    }
                    Owns_ = false;
                    return static_cast<std::error_code>(
                        boost::system::error_code(CloseError, Net::error::get_system_category()));
                }
                Owns_ = false;
#else
                Owns_ = false;
                if (::close(Handle_) != 0)
                {
                    return {errno, std::generic_category()};
                }
#endif
                return {};
            }

        private:
            /** @brief 移交中的原生 socket 句柄值。 */
            TcpSocket::native_handle_type Handle_;
            /** @brief 守卫是否仍负责尝试关闭该句柄。 */
            bool Owns_{true};
        };

        /**
         * @brief 清理移交中的句柄并选择返回的失败。
         * @param Guard 调用期间借用的句柄守卫。
         * @param Failure 原始移交失败。
         * @return 关闭失败时返回关闭错误；关闭成功时返回原始失败。
         */
        [[nodiscard]] auto CloseAndPreserveFailure(NativeSocketGuard& Guard,
                                                   Prism::Fault::Failure Failure) noexcept
            -> Prism::Fault::Failure
        {
            const auto CloseFailure = Guard.Close();
            if (CloseFailure)
            {
                return Prism::Fault::FromNative(CloseFailure);
            }
            return Failure;
        }
    }

    auto MoveAcceptedSocket(TcpSocket Socket, Net::any_io_executor Executor)
        -> std::expected<TcpSocket, Prism::Fault::Failure>
    {
        if (!Socket.is_open())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }

        boost::system::error_code EndpointError;
        const auto Protocol = Socket.local_endpoint(EndpointError).protocol();
        if (EndpointError)
        {
            return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(EndpointError)));
        }

        boost::system::error_code ReleaseError;
        const auto Native = Socket.release(ReleaseError);
        if (ReleaseError)
        {
            return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(ReleaseError)));
        }

        Detail::NativeSocketGuard NativeOwner(Native);
        try
        {
            TcpSocket Target(std::move(Executor));
            boost::system::error_code AssignError;
            Target.assign(Protocol, NativeOwner.Get(), AssignError);
            if (AssignError)
            {
                return std::unexpected(Detail::CloseAndPreserveFailure(
                    NativeOwner, Prism::Fault::FromNative(static_cast<std::error_code>(AssignError))));
            }
            (void)NativeOwner.Release();
            return std::expected<TcpSocket, Prism::Fault::Failure>{std::move(Target)};
        }
        catch (const boost::system::system_error& Error)
        {
            return std::unexpected(Detail::CloseAndPreserveFailure(
                NativeOwner, Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()))));
        }
        catch (const std::system_error& Error)
        {
            return std::unexpected(
                Detail::CloseAndPreserveFailure(NativeOwner, Prism::Fault::FromNative(Error.code())));
        }
        catch (...)
        {
            return std::unexpected(Detail::CloseAndPreserveFailure(
                NativeOwner, Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable}));
        }
    }
}
