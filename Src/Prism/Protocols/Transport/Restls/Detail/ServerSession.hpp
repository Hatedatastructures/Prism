/**
 * @file ServerSession.hpp
 * @brief Restls 服务端中间人握手与首帧接管。
 * @note 转发握手并保护首个服务端加密记录后，初始化 Restls 连接。
 */
#pragma once

#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Transport/Restls.hpp>
#include <Prism/Protocols/Transport/Restls/Detail/Retirement.hpp>
#include <Prism/Protocols/Transport/Restls/Detail/Session.hpp>
#include <Prism/Protocols/Transport/Restls/Records.hpp>
#include <Prism/Protocols/Transport/Restls/WireIo.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <variant>
#include <vector>

namespace Prism::Restls::Detail
{
    namespace Net = boost::asio;
    using Net::experimental::awaitable_operators::operator||;

    namespace HandshakeDetail
    {
        /**
         * @brief 把传输层退休失败投影为 Restls 失败。
         * @param Value 仅在本次调用期间借用的传输层失败。
         * @return 保留 Restls 分类与原生原因的失败值。
         */
        [[nodiscard]] inline auto RetirementFailure(const Prism::Fault::Failure& Value) noexcept
            -> Failure
        {
            const auto Native = Prism::Fault::ToNative(Value);
            return {MapWireError(Native), Native};
        }
    } // namespace HandshakeDetail

    /**
     * @brief 单个 Restls 服务端中间人请求 owner。
     * @note 失败时尝试关闭并排空已有传输。
     */
    class SrvSession final
    {
        /** @brief 保存 ReSTLS 服务端握手与转发的共享状态。 */
        struct State final
        {
            /**
             * @brief 创建 relay 共享状态及停止通知计时器。
             * @param Executor 计时器使用的连接执行器。
             */
            explicit State(Net::any_io_executor Executor);

            /** @brief 客户端传输共享 owner。 */
            SharedIoTransport Client;
            /** @brief 真实目标传输共享 owner。 */
            SharedIoTransport Target;
            /** @brief 精确读取保存的客户端方向终态。 */
            std::optional<Failure> ClientReadTerminal;
            /** @brief 精确读取保存的目标方向终态。 */
            std::optional<Failure> TargetReadTerminal;
            /** @brief 从密码派生的 Restls 认证密钥。 */
            std::array<std::uint8_t, 32> Secret{};
            /** @brief TLS ServerHello 中的 32 字节随机数。 */
            std::array<std::uint8_t, 32> ServerRandom{};
            /** @brief 首个客户端 application_data TLS record。 */
            std::vector<std::uint8_t> ClientFinished;
            /** @brief 首个目标 application_data TLS record。 */
            std::vector<std::uint8_t> FirstEncrypted;
            /** @brief relay 首个可观察到的失败。 */
            Failure FirstFailure{};
            /** @brief 是否请求并行 relay 循环退出。 */
            bool Stop{false};
            /** @brief 唤醒客户端首帧等待者的停止通知计时器。 */
            Net::steady_timer Signal;
        };

    public:
        /**
         * @brief 保存本请求使用的拨号能力。
         * @param Options 包含目标拨号器的服务端选项。
         */
        explicit SrvSession(ServerOptions Options);

        /**
         * @brief 禁止复制服务端 relay 及其选项。
         * @param 1 不可复制的服务端 relay。
         */
        SrvSession(const SrvSession&) = delete;

        /**
         * @brief 禁止复制赋值服务端 relay 及其选项。
         * @param 1 不可复制的服务端 relay。
         * @return 此赋值操作被禁用，不产生结果。
         */
        auto operator=(const SrvSession&) -> SrvSession& = delete;

        /**
         * @brief 完成真实 TLS 中间人握手并接管 Restls 连接。
         * @param Inbound 按值移交的客户端传输；失败时尝试关闭并排空。
         * @param Config 借用的密码与 TLS 版本配置，保持有效至协程完成。
         * @return 等待握手结束；成功返回客户端载体且目标已退役，失败保留错误分类和原生原因。
         */
        [[nodiscard]] auto Run(SharedIoTransport Inbound, const ServerConfig& Config)
            -> Net::awaitable<Result<SharedRestlsSession>>
        {
            if (!Inbound)
                co_return std::unexpected(ProtocolFailure(Prism::Error::NotOpen));
            if (!Options_.DialTarget || Config.password.empty())
                co_return co_await RejectInput(std::move(Inbound),
                    ProtocolFailure(Prism::Error::Unsupported));

            std::optional<Failure> ClientReadTerminal;
            auto ClientHello = co_await ReadRecordWire(Inbound, ClientReadTerminal);
            if (!ClientHello)
                co_return co_await RejectInput(std::move(Inbound), ClientHello.error());
            if (ClientHello->empty() || ClientHello->front() != 0x16)
                co_return co_await RejectInput(std::move(Inbound), ProtocolFailure(Prism::Error::BadMessage));

            auto Dialed = co_await DialTarget(*ClientHello);
            if (!Dialed)
                co_return co_await RejectInput(std::move(Inbound), Dialed.error());

            auto Session = std::make_shared<State>(Inbound->Executor());
            Session->Client = std::move(Inbound);
            Session->Target = std::move(*Dialed);
            Session->ClientReadTerminal = std::move(ClientReadTerminal);
            Session->Secret = DeriveSecret(Config.password);

            auto Forward = co_await SendAllWire(Session->Target, std::span<const std::uint8_t>(*ClientHello));
            if (!Forward)
                co_return co_await RejectSession(Session, Forward.error());

            auto ServerHello = co_await ReadRecordWire(Session->Target, Session->TargetReadTerminal);
            if (!ServerHello)
                co_return co_await RejectSession(Session, ServerHello.error());
            const auto Random = ParseServerHelloRandom(*ServerHello);
            if (!Random)
                co_return co_await RejectSession(Session, ProtocolFailure(Prism::Error::BadMessage));
            Session->ServerRandom = *Random;

            Forward = co_await SendAllWire(Session->Client, std::span<const std::uint8_t>(*ServerHello));
            if (!Forward)
                co_return co_await RejectSession(Session, Forward.error());

            const auto LoopResult = co_await (ClientLoop(Session) || BackendLoop(Session));
            if (Session->FirstFailure.Failed())
                co_return co_await RejectSession(Session, Session->FirstFailure);
            if (Session->ClientFinished.empty() || Session->FirstEncrypted.empty())
            {
                const auto LoopFailure = std::visit([](const auto& Value) { return Value; }, LoopResult);
                Failure FailureValue;
                if (LoopFailure.Failed())
                {
                    FailureValue = LoopFailure;
                }
                else
                {
                    FailureValue = ProtocolFailure(Prism::Error::BadAuth);
                }
                co_return co_await RejectSession(Session, FailureValue);
            }

            auto Connection = std::make_shared<RestlsSession<>>(std::move(Session->Client), Config.password,
                std::move(Session->ClientReadTerminal));
            auto Initialized =
                co_await Connection->ReadHandshake(Session->ServerRandom, Session->ClientFinished);
            const auto TargetRetirement = co_await Retirement::RetireAndDrain(std::move(Session->Target));
            if (!Initialized)
            {
                const auto ConnectionRetirement = co_await RetireConnection(std::move(Connection));
                Failure CleanupFailure;
                if (!TargetRetirement)
                {
                    CleanupFailure = HandshakeDetail::RetirementFailure(TargetRetirement.error());
                }
                if (!ConnectionRetirement)
                {
                    CleanupFailure = PreserveFirstFailure(CleanupFailure,
                        HandshakeDetail::RetirementFailure(ConnectionRetirement.error()));
                }
                co_return std::unexpected(PreserveFirstFailure(Initialized.error(), CleanupFailure));
            }
            if (!TargetRetirement)
            {
                const auto ConnectionRetirement = co_await RetireConnection(std::move(Connection));
                const auto TargetFailure = HandshakeDetail::RetirementFailure(TargetRetirement.error());
                Failure CleanupFailure;
                if (!ConnectionRetirement)
                {
                    CleanupFailure = HandshakeDetail::RetirementFailure(ConnectionRetirement.error());
                }
                co_return std::unexpected(PreserveFirstFailure(TargetFailure, CleanupFailure));
            }
            if (Config.Tls13)
                Connection->AllowTls13EncryptedCloseNotify();
            co_return Connection;
        }

    private:
        /**
         * @brief 使用客户端 ClientHello 拨号真实目标。
         * @param ClientHello 借用的客户端 TLS record，须保持有效至协程结束。
         * @return 等待拨号结束；成功返回目标传输，异常保留可识别的原生身份。
         */
        [[nodiscard]] auto DialTarget(const std::vector<std::uint8_t>& ClientHello)
            -> Net::awaitable<Result<SharedIoTransport>>
        {
            try
            {
                auto Dialed = co_await Options_.DialTarget(std::span<const std::uint8_t>(ClientHello));
                if (!Dialed)
                    co_return std::unexpected(HandshakeDetail::RetirementFailure(Dialed.error()));
                if (!*Dialed)
                    co_return std::unexpected(ProtocolFailure(Prism::Error::NotOpen));
                co_return std::move(*Dialed);
            }
            catch (const boost::system::system_error& Exception)
            {
                co_return std::unexpected(
                    WireFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Exception.code()))));
            }
            catch (const std::system_error& Exception)
            {
                co_return std::unexpected(WireFailure(Prism::Fault::FromNative(Exception.code())));
            }
            catch (...)
            {
                co_return std::unexpected(ProtocolFailure(Prism::Error::IoError));
            }
        }

        /**
         * @brief 退休入站传输并保留握手或 I/O 首因。
         * @param Inbound 按值移交的入站传输。
         * @param Primary 原始失败；退休失败只补入缺失原因。
         * @return 等待退休尝试结束；始终返回保留首因的失败。
         */
        [[nodiscard]] static auto RejectInput(SharedIoTransport Inbound, Failure Primary)
            -> Net::awaitable<Result<SharedRestlsSession>>
        {
            const auto Retired = co_await Retirement::RetireAndDrain(std::move(Inbound));
            if (!Retired)
                Primary = PreserveFirstFailure(Primary, HandshakeDetail::RetirementFailure(Retired.error()));
            co_return std::unexpected(Primary);
        }

        /**
         * @brief 依次退休目标和客户端传输并保留首因。
         * @param[in,out] Session 提供并移出两端传输的 relay 状态。
         * @param Primary 原始失败；后续退休失败只补入缺失原因。
         * @return 等待两端退休尝试结束；始终返回保留首因的失败。
         */
        [[nodiscard]] static auto RejectSession(const std::shared_ptr<State>& Session, Failure Primary)
            -> Net::awaitable<Result<SharedRestlsSession>>
        {
            Session->Stop = true;
            const auto Target = co_await Retirement::RetireAndDrain(std::move(Session->Target));
            const auto Client = co_await Retirement::RetireAndDrain(std::move(Session->Client));
            if (!Target)
                Primary = PreserveFirstFailure(Primary, HandshakeDetail::RetirementFailure(Target.error()));
            if (!Client)
                Primary = PreserveFirstFailure(Primary, HandshakeDetail::RetirementFailure(Client.error()));
            co_return std::unexpected(Primary);
        }

        /**
         * @brief 退休初始化失败的 Restls 连接及其传输链。
         * @param Connection 按值移交的连接共享 owner。
         * @return 等待关闭和逐层活动排空结束；成功无值，失败返回退休错误。
         */
        [[nodiscard]] static auto RetireConnection(SharedRestlsSession Connection)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_return co_await Retirement::RetireAndDrain(std::move(Connection));
        }

        /**
         * @brief 保存 relay 的首个真实失败。
         * @param[in,out] Session 接收首因的 relay 状态。
         * @param Value 本次候选失败；成功值不会覆盖首因。
         */
        static auto RecordFailure(const std::shared_ptr<State>& Session, Failure Value)
            -> void
        {
            if (Session->FirstFailure.Succeeded() && Value.Failed())
                Session->FirstFailure = Value;
        }

        /**
         * @brief 取消停止通知等待器并映射控制异常。
         * @param[in,out] Session 提供停止通知计时器的 relay 状态。
         * @return 成功返回空失败；系统错误保留原生身份，其余异常映射为 I/O 失败。
         */
        [[nodiscard]] static auto CancelSignal(const std::shared_ptr<State>& Session) noexcept
            -> Failure
        {
            try
            {
                Session->Signal.cancel();
            }
            catch (const boost::system::system_error& Exception)
            {
                return WireFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Exception.code())));
            }
            catch (const std::system_error& Exception)
            {
                return WireFailure(Prism::Fault::FromNative(Exception.code()));
            }
            catch (...)
            {
                return ProtocolFailure(Prism::Error::IoError);
            }
            return {};
        }

        /**
         * @brief 请求并行 relay 循环停止并唤醒等待者。
         * @param[in,out] Session 要停止的 relay 状态。
         * @details 仅请求退出和取消等待，不执行最终退休。
         */
        static auto RequestStop(const std::shared_ptr<State>& Session)
            -> void
        {
            Session->Stop = true;
            RecordFailure(Session, CancelSignal(Session));
        }

        /**
         * @brief 判断 record 是否为 TLS application_data。
         * @param Record 仅在本次调用期间借用的 TLS record。
         * @return 长度足够且内容类型为 application_data 时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsApplicationData(const std::vector<std::uint8_t>& Record) noexcept
            -> bool
        {
            return Record.size() >= TlsHdrlen && Record.front() == TlsApplicationData;
        }

        /**
         * @brief 转发客户端记录并保留首个 ClientFinished。
         * @param[in,out] Session 客户端 relay 的共享状态。
         * @return 等待循环因 Stop 或 I/O 失败退出；成功返回空失败，否则返回首个可见失败。
         */
        [[nodiscard]] auto ClientLoop(const std::shared_ptr<State>& Session)
            -> Net::awaitable<Failure>
        {
            while (!Session->Stop)
            {
                auto Record = co_await ReadRecordWire(Session->Client, Session->ClientReadTerminal);
                if (!Record)
                {
                    if (!Session->Stop)
                    {
                        RecordFailure(Session, Record.error());
                        RequestStop(Session);
                    }
                    co_return Record.error();
                }
                if (IsApplicationData(*Record) && Session->ClientFinished.empty())
                {
                    Session->ClientFinished = std::move(*Record);
                    const auto Forward = co_await SendAllWire(Session->Target,
                        std::span<const std::uint8_t>(Session->ClientFinished));
                    if (!Forward)
                        RecordFailure(Session, Forward.error());
                    if (Session->FirstEncrypted.empty() && !Session->FirstFailure.Failed())
                    {
                        boost::system::error_code WaitError;
                        co_await Session->Signal.async_wait(
                            Net::redirect_error(Net::use_awaitable, WaitError));
                    }
                    RequestStop(Session);
                    co_return Session->FirstFailure;
                }
                const auto Forward =
                    co_await SendAllWire(Session->Target, std::span<const std::uint8_t>(*Record));
                if (!Forward)
                {
                    RecordFailure(Session, Forward.error());
                    RequestStop(Session);
                    co_return Forward.error();
                }
            }
            co_return Failure{};
        }

        /**
         * @brief 转发目标记录并保护首个服务端 application_data。
         * @param[in,out] Session 目标 relay 的共享状态。
         * @return 等待循环因 Stop、取消或 I/O 失败退出；成功返回空失败，否则返回首个可见失败。
         */
        [[nodiscard]] auto BackendLoop(const std::shared_ptr<State>& Session)
            -> Net::awaitable<Failure>
        {
            while (!Session->Stop)
            {
                auto Record = co_await ReadRecordWire(Session->Target, Session->TargetReadTerminal);
                if (!Record)
                {
                    if (!Session->Stop)
                    {
                        RecordFailure(Session, Record.error());
                        RequestStop(Session);
                    }
                    co_return Record.error();
                }
                if (IsApplicationData(*Record) && Session->FirstEncrypted.empty())
                {
                    Session->FirstEncrypted = *Record;
                    const auto Protected =
                        ProtectFirstEncrypted(*Record, std::span<const std::uint8_t, 32>(Session->Secret),
                            std::span<const std::uint8_t, 32>(Session->ServerRandom));
                    if (Protected.first != Prism::Error::None)
                    {
                        const auto Failure = ProtocolFailure(Protected.first);
                        RecordFailure(Session, Failure);
                        RequestStop(Session);
                        co_return Failure;
                    }
                    const auto Forward = co_await SendAllWire(Session->Client,
                        std::span<const std::uint8_t>(Protected.second));
                    if (!Forward)
                    {
                        RecordFailure(Session, Forward.error());
                        RequestStop(Session);
                        co_return Forward.error();
                    }
                    const auto SignalFailure = CancelSignal(Session);
                    if (SignalFailure.Failed())
                    {
                        RecordFailure(Session, SignalFailure);
                        Session->Stop = true;
                        co_return SignalFailure;
                    }
                    if (!Session->ClientFinished.empty())
                        RequestStop(Session);
                    continue;
                }
                const auto Forward =
                    co_await SendAllWire(Session->Client, std::span<const std::uint8_t>(*Record));
                if (!Forward)
                {
                    if (!Session->Stop)
                    {
                        RecordFailure(Session, Forward.error());
                        RequestStop(Session);
                    }
                    co_return Forward.error();
                }
            }
            co_return Failure{};
        }

        /** @brief 本 relay 使用并按值持有的服务端选项。 */
        ServerOptions Options_;
    };
} // namespace Prism::Restls::Detail
