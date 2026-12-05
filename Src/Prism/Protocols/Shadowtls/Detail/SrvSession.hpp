/**
 * @file SrvSession.hpp
 * @brief ShadowTLS v3 服务端标准 TLS relay。
 * @note 成功移交内层连接前等待目标传输退休。
 */
#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Shadowtls/Detail/Hello.hpp>
#include <Prism/Protocols/Shadowtls/Detail/RecProtect.hpp>
#include <Prism/Protocols/Shadowtls/Detail/Conn.hpp>
#include <Prism/Protocols/Shadowtls/Detail/CarrWire.hpp>
#include <Prism/Protocols/Shadowtls/Detail/Retirement.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Shadowtls::Detail
{
    namespace Net = boost::asio;
    using boost::asio::experimental::awaitable_operators::operator||;

    /** @brief ShadowTLS 服务端 relay 的操作状态。 */
    class SrvSession final
    {
        /** @brief 保存 ShadowTLS 服务端握手与转发的共享状态。 */
        struct State final
        {
            /** @brief 已接收标准 TLS 握手的客户端连接 owner。 */
            SharedIoCarrier Client;
            /** @brief 保留给最终移交流程的 ShadowTLS 连接 owner。 */
            SharedConn Accepted;
            /** @brief 实际 TLS 目标连接 owner。 */
            SharedIoCarrier Target;
            /** @brief 从服务端配置移入的 ShadowTLS 密码。 */
            std::string Password;
            /** @brief 目标 ServerHello 中的随机数。 */
            std::vector<std::uint8_t> ServerRandom;
            /** @brief 用于验证客户端 record 的记录保护器。 */
            std::optional<RecProtect> ClientProtector;
            /** @brief 用于保护服务端 flight 的记录保护器。 */
            std::optional<RecProtect> FlightProtector;
            /** @brief 从首个认证客户端 record 解码的首段载荷。 */
            std::vector<std::uint8_t> FirstPayload;
            /** @brief relay 首个可观察到的 I/O、协议或控制失败。 */
            std::optional<Failure> FirstFailure;
            /** @brief 精确读取保存的客户端方向终态。 */
            std::optional<Failure> ClientReadTerminal;
            /** @brief 精确读取保存的目标方向终态。 */
            std::optional<Failure> TargetReadTerminal;
            /** @brief 是否请求两个 relay 循环退出。 */
            bool Stop{false};
            /** @brief 是否已成功认证首个客户端应用数据。 */
            bool Authenticated{false};
        };

    public:
        /**
         * @brief 保存本请求使用的服务端选项。
         * @param Options 按值移入的 ShadowTLS 服务端选项。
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
        auto operator=(const SrvSession&)
            -> SrvSession& = delete;

        /**
         * @brief 执行认证 relay，并在成功时移交已推进的客户端连接。
         * @param Inbound 按值移交的客户端传输。
         * @param Config 按值持有的 ShadowTLS 凭据。
         * @return 成功时移交连接；失败时返回协议或传输错误。
         * @note 失败时尝试关闭并排空已有传输；成功前须完成目标传输退休。
         */
        [[nodiscard]] auto Run(SharedIoCarrier Inbound, ServerConfig Config)
            -> Net::awaitable<Result<SharedConn>>
        {
            if (!Inbound)
                co_return std::unexpected(FailureFromError(Error::NotOpen));
            if (!Options_.DialTarget)
                co_return co_await FailAndRetire(std::move(Inbound), {},
                                                 FailureFromError(Error::Unsupported));

            auto Accepted = std::make_shared<Conn<>>(Inbound, Config.Password);
            auto Handshake = co_await Accepted->ReadStandardHandshake();
            if (!Handshake)
                co_return co_await FailAndRetire(Accepted, {}, Handshake.error());

            const auto ClientHello = Accepted->TakeClientHelloWire();
            auto Dialed = co_await DialTarget(ClientHello);
            if (!Dialed)
                co_return co_await FailAndRetire(Accepted, {}, Dialed.error());
            if (!*Dialed)
                co_return co_await FailAndRetire(Accepted, {}, FailureFromError(Error::NotOpen));
            co_await Net::post(Net::use_awaitable);

            auto Relay = std::make_shared<State>();
            Relay->Accepted = Accepted;
            Relay->Client = Accepted;
            Relay->Target = std::move(*Dialed);
            Relay->Password = std::move(Config.Password);
            auto Forward = co_await ForwardFirstFlight(Relay, ClientHello);
            if (!Forward)
            {
                Stop(Relay, false);
                co_return co_await FailAndRetire(Relay->Client, Relay->Target, Forward.error());
            }

            co_await (ClientLoop(Relay) || TargetLoop(Relay));
            if (!Relay->Authenticated || !Relay->ClientProtector || Relay->ServerRandom.empty())
            {
                Stop(Relay, false);
                const auto Cause = Relay->FirstFailure.value_or(FailureFromError(Error::BadAuth));
                co_return co_await FailAndRetire(Relay->Client, Relay->Target, Cause);
            }
            if (Relay->FirstFailure)
                co_return co_await FailAndRetire(Relay->Client, Relay->Target, *Relay->FirstFailure);

            auto Handover = MakeHandover(Relay);
            if (!Handover)
            {
                Stop(Relay, false);
                co_return co_await FailAndRetire(Relay->Client, Relay->Target, Handover.error());
            }
            auto TargetRetired = co_await Retirement::RetireAndDrain(std::move(Relay->Target));
            if (!TargetRetired)
                co_return co_await FailAndRetire(Relay->Client, {}, TargetRetired.error());
            Relay->Target.reset();
            co_return std::move(*Handover);
        }

    private:
        /**
         * @brief 使用客户端 ClientHello 拨号目标 TLS 服务。
         * @param ClientHello 借用的客户端 TLS record，须保持有效至协程结束。
         * @return 等待拨号结束；成功返回目标传输，异常保留可识别的原生身份。
         */
        [[nodiscard]] auto DialTarget(std::span<const std::uint8_t> ClientHello)
            -> Net::awaitable<Result<SharedIoCarrier>>
        {
            try
            {
                co_return co_await Options_.DialTarget(ClientHello);
            }
            catch (const boost::system::system_error& Exception)
            {
                const auto Native = static_cast<std::error_code>(Exception.code());
                co_return std::unexpected(Failure{Prism::Fault::ToCode(Native), Native, 0});
            }
            catch (const std::system_error& Exception)
            {
                co_return std::unexpected(
                    Failure{Prism::Fault::ToCode(Exception.code()), Exception.code(), 0});
            }
            catch (...)
            {
                co_return std::unexpected(FailureFromError(Error::IoError));
            }
        }

        /**
         * @brief 按目标、客户端顺序退休失败路径上的完整传输链。
         * @param Client 按值移交的客户端传输；空值跳过退休。
         * @param Target 按值移交的目标传输；空值跳过退休。
         * @param Cause 原始失败；退休失败只补入缺失原生原因。
         * @return 等待两端退休尝试结束；始终返回保留首因的失败。
         */
        [[nodiscard]] static auto FailAndRetire(SharedIoCarrier Client, SharedIoCarrier Target, Failure Cause)
            -> Net::awaitable<Result<SharedConn>>
        {
            if (Target)
            {
                auto Retired = co_await Retirement::RetireAndDrain(std::move(Target));
                if (!Retired)
                {
                    if (!Cause.Failed())
                        Cause = Retired.error();
                    else if (!Cause.Native)
                        Cause.Native = Retired.error().Native;
                }
            }
            if (Client)
            {
                auto Retired = co_await Retirement::RetireAndDrain(std::move(Client));
                if (!Retired)
                {
                    if (!Cause.Failed())
                        Cause = Retired.error();
                    else if (!Cause.Native)
                        Cause.Native = Retired.error().Native;
                }
            }
            co_return std::unexpected(Cause);
        }

        /**
         * @brief 从传输读取一条完整 TLS record。
         * @param Transport 同步借用至协程结束的传输共享 owner。
         * @param[in,out] PendingTerminal 保存精确读取结束后的底层终态。
         * @return 等待 record 读取结束；成功返回字节，失败返回协议或传输错误。
         */
        [[nodiscard]] static auto ReadRecord(const SharedIoCarrier& Transport,
                                             std::optional<Failure>& PendingTerminal)
            -> Net::awaitable<Result<std::vector<std::uint8_t>>>
        {
            co_return co_await Io::ReadRecord(Transport, PendingTerminal);
        }

        /**
         * @brief 完整写出一次 TLS wire。
         * @param Transport 同步借用至协程结束的传输共享 owner。
         * @param Data 借用的待写字节，须有效且保持不变至协程结束。
         * @return 等待完整写入结束；成功无值，失败返回首个写入错误。
         */
        [[nodiscard]] static auto WriteAll(const SharedIoCarrier& Transport,
                                           std::span<const std::uint8_t> Data)
            -> Net::awaitable<Result<void>>
        {
            auto Written = co_await Io::SendBytes(Transport, Data);
            if (!Written)
                co_return std::unexpected(Written.error());
            co_return Result<void>{};
        }

        /**
         * @brief 转发首个 server flight 并初始化双向 record 状态。
         * @param[in,out] Relay 本次 relay 的共享状态。
         * @param ClientHello 借用的客户端 hello，须保持有效至协程结束。
         * @return 等待首轮转发结束；成功无值，失败返回协议或传输错误。
         */
        [[nodiscard]] static auto ForwardFirstFlight(const std::shared_ptr<State>& Relay,
                                                     std::span<const std::uint8_t> ClientHello)
            -> Net::awaitable<Result<void>>
        {
            auto ClientHelloSent = co_await WriteAll(Relay->Target, ClientHello);
            if (!ClientHelloSent)
                co_return std::unexpected(ClientHelloSent.error());
            auto ServerHelloResult = co_await ReadRecord(Relay->Target, Relay->TargetReadTerminal);
            if (!ServerHelloResult)
                co_return std::unexpected(ServerHelloResult.error());
            auto ServerHello = std::move(*ServerHelloResult);
            if (ServerHello.size() < TlsHdrsize + 6 || ServerHello[5] != 2)
                co_return std::unexpected(FailureFromError(Error::BadMessage, ServerHello.size()));

            ServerHelloRecord Parsed;
            const auto ParseError = ParseServerHelloRecord(ServerHello, Parsed);
            if (ParseError != Error::None)
                co_return std::unexpected(FailureFromError(ParseError, ServerHello.size()));
            InitRecordProtection(Relay, Parsed.Random);
            if (!Relay->ClientProtector->IsValid() || !Relay->FlightProtector->IsValid())
                co_return std::unexpected(FailureFromError(Error::IoError, ServerHello.size()));
            Relay->ServerRandom.assign(Parsed.Random.begin(), Parsed.Random.end());
            co_return co_await WriteAll(Relay->Client, ServerHello);
        }

        /**
         * @brief 初始化客户端与服务端 flight 的记录保护器。
         * @param[in,out] Relay 接收保护器的 ShadowTLS relay 状态。
         * @param ServerRandom 借用的服务端随机数，仅本次调用期间有效。
         */
        static auto InitRecordProtection(const std::shared_ptr<State>& Relay,
                                         std::span<const std::uint8_t> ServerRandom)
            -> void
        {
            Relay->ClientProtector.emplace(RecordProtectionOptions{Relay->Password, ServerRandom, TagClient});
            Relay->FlightProtector.emplace(RecordProtectionOptions{Relay->Password, ServerRandom, TagServer,
                                                                   RecordSeed::ServerRandomOnly,
                                                                   ProtectionMode::ServerFlight});
        }

        /**
         * @brief 创建可交给内层协议的已推进连接。
         * @param[in,out] Relay 移出连接与保护状态的 ShadowTLS relay。
         * @return 成功返回已完成保护状态接管的连接，失败返回协议错误。
         */
        [[nodiscard]] static auto MakeHandover(const std::shared_ptr<State>& Relay)
            -> Result<SharedConn>
        {
            RecProtect ServerWriter({Relay->Password, Relay->ServerRandom, TagServer});
            if (!ServerWriter.IsValid())
                return std::unexpected(FailureFromError(Error::IoError));
            auto Connection = std::move(Relay->Accepted);
            if (!Connection)
                return std::unexpected(FailureFromError(Error::NotOpen));
            auto Adopted = Connection->AdoptRecordProtection(RecordProtectionHandover{
                std::move(ServerWriter), std::move(*Relay->ClientProtector), std::move(Relay->FirstPayload),
                std::move(Relay->ClientReadTerminal)});
            if (!Adopted)
                return std::unexpected(Adopted.error());
            return Connection;
        }

        /**
         * @brief 请求 relay 循环退出并取消指定方向。
         * @param[in,out] Relay 要停止的 ShadowTLS relay 状态。
         * @param KeepClient 为 true 时保留客户端读方向，否则请求两端取消。
         * @details 只请求取消，最终关闭留给退休 owner。
         */
        static auto Stop(const std::shared_ptr<State>& Relay, const bool KeepClient)
            -> void
        {
            Relay->Stop = true;
            RequestCancel(Relay, Relay->Target);
            if (!KeepClient)
                RequestCancel(Relay, Relay->Client);
        }

        /**
         * @brief 请求取消非空传输并记录控制失败。
         * @param[in,out] Relay 接收控制失败的 ShadowTLS relay 状态。
         * @param Transport 同步借用的待取消传输；空值直接返回。
         */
        static auto RequestCancel(const std::shared_ptr<State>& Relay, const SharedIoCarrier& Transport)
            -> void
        {
            if (!Transport)
                return;
            auto Canceled = Transport->Cancel();
            if (!Canceled)
                RecordFailure(Relay, FailureFromFault(Canceled.error()));
        }

        /**
         * @brief 保存 relay 的首个真实失败。
         * @param[in,out] Relay 接收首因的 ShadowTLS relay 状态。
         * @param Cause 仅在本次调用期间借用的候选失败。
         */
        static auto RecordFailure(const std::shared_ptr<State>& Relay, const Failure& Cause)
            -> void
        {
            if (!Relay->FirstFailure)
                Relay->FirstFailure = Cause;
        }

        /**
         * @brief 判断 record 是否为 TLS application_data。
         * @param Record 仅在本次调用期间借用的 TLS record。
         * @return 长度足够且内容类型为 application_data 时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsApplicationRecord(const std::vector<std::uint8_t>& Record) noexcept
            -> bool
        {
            return Record.size() >= TlsHdrsize && Record[0] == TlsContentApplicationData;
        }

        /**
         * @brief 读取并认证客户端 record，必要时转发到目标。
         * @param[in,out] Relay 客户端 relay 的共享状态。
         * @return 等待循环因认证完成、Stop、取消或 I/O 失败退出；不直接返回值。
         * @details 认证成功时保留客户端读方向。
         */
        [[nodiscard]] static auto ClientLoop(const std::shared_ptr<State>& Relay)
            -> Net::awaitable<void>
        {
            while (!Relay->Stop)
            {
                auto RecordResult = co_await ReadRecord(Relay->Client, Relay->ClientReadTerminal);
                if (!RecordResult)
                {
                    if (!Relay->Stop && !Relay->Authenticated)
                    {
                        RecordFailure(Relay, RecordResult.error());
                        Stop(Relay, false);
                    }
                    co_return;
                }
                auto Record = std::move(*RecordResult);
                if (Relay->ClientProtector && IsApplicationRecord(Record))
                {
                    std::vector<std::uint8_t> Payload;
                    const auto VerifyError = Relay->ClientProtector->Decode(Record, Payload);
                    if (VerifyError == Error::None && !Relay->Authenticated)
                    {
                        Relay->FirstPayload = std::move(Payload);
                        Relay->Authenticated = true;
                        Stop(Relay, true);
                        co_return;
                    }
                }
                auto Forwarded = co_await WriteAll(Relay->Target, Record);
                if (!Forwarded)
                {
                    RecordFailure(Relay, Forwarded.error());
                    Stop(Relay, false);
                    co_return;
                }
            }
        }

        /**
         * @brief 读取目标 record、保护 application_data 并转发客户端。
         * @param[in,out] Relay 目标 relay 的共享状态。
         * @return 等待循环因 Stop、取消、协议错误或 I/O 失败退出；不直接返回值。
         */
        [[nodiscard]] static auto TargetLoop(const std::shared_ptr<State>& Relay)
            -> Net::awaitable<void>
        {
            while (!Relay->Stop)
            {
                auto RecordResult = co_await ReadRecord(Relay->Target, Relay->TargetReadTerminal);
                if (!RecordResult)
                {
                    if (!Relay->Stop && !Relay->Authenticated)
                    {
                        RecordFailure(Relay, RecordResult.error());
                        Stop(Relay, false);
                    }
                    co_return;
                }
                auto Record = std::move(*RecordResult);
                if (Relay->ServerRandom.empty() && IsServerHello(Record))
                {
                    const auto Initialized = InitializeFromServerHello(Relay, Record);
                    if (!Initialized)
                    {
                        RecordFailure(Relay, Initialized.error());
                        Stop(Relay, false);
                        co_return;
                    }
                }
                auto Outbound = ProtectServerRecord(Relay, Record);
                if (!Outbound)
                {
                    RecordFailure(Relay, Outbound.error());
                    Stop(Relay, false);
                    co_return;
                }
                auto Forwarded = co_await WriteAll(Relay->Client, *Outbound);
                if (!Forwarded)
                {
                    if (!Relay->Stop && !Relay->Authenticated)
                    {
                        RecordFailure(Relay, Forwarded.error());
                        Stop(Relay, false);
                    }
                    co_return;
                }
            }
        }

        /**
         * @brief 判断 record 是否为尚未处理的 ServerHello。
         * @param Record 仅在本次调用期间借用的 TLS record。
         * @return 长度足够且握手类型为 ServerHello 时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsServerHello(const std::vector<std::uint8_t>& Record) noexcept
            -> bool
        {
            return Record.size() >= TlsHdrsize + 6 && Record[5] == 2;
        }

        /**
         * @brief 根据实际 ServerHello 初始化两个协议保护器。
         * @param[in,out] Relay 接收随机数并更新保护器的 relay 状态。
         * @param Record 仅在本次调用期间借用的 ServerHello record。
         * @return 成功无值；解析失败或保护器无效时返回协议失败。
         */
        [[nodiscard]] static auto InitializeFromServerHello(const std::shared_ptr<State>& Relay,
                                                            const std::vector<std::uint8_t>& Record)
            -> Result<void>
        {
            ServerHelloRecord Parsed;
            const auto ParseError = ParseServerHelloRecord(Record, Parsed);
            if (ParseError != Error::None)
                return std::unexpected(FailureFromError(ParseError, Record.size()));
            InitRecordProtection(Relay, Parsed.Random);
            if (!Relay->ClientProtector->IsValid() || !Relay->FlightProtector->IsValid())
                return std::unexpected(FailureFromError(Error::IoError, Record.size()));
            Relay->ServerRandom.assign(Parsed.Random.begin(), Parsed.Random.end());
            return {};
        }

        /**
         * @brief 按 server flight 规则保护 application_data。
         * @param[in,out] Relay 提供 flight 保护器的 relay 状态。
         * @param Record 仅在本次调用期间借用的目标 TLS record。
         * @return 返回待转发字节；编码失败时返回协议失败。
         */
        [[nodiscard]] static auto ProtectServerRecord(const std::shared_ptr<State>& Relay,
                                                      const std::vector<std::uint8_t>& Record)
            -> Result<std::vector<std::uint8_t>>
        {
            std::vector<std::uint8_t> Outbound = Record;
            if (Relay->FlightProtector && IsApplicationRecord(Record))
            {
                const auto Payload = std::span<const std::uint8_t>(Record).subspan(TlsHdrsize);
                const auto EncodeError = Relay->FlightProtector->Encode(Payload, Outbound);
                if (EncodeError != Error::None)
                    return std::unexpected(FailureFromError(EncodeError, Record.size()));
            }
            return Outbound;
        }

        /** @brief 本 relay 使用并按值持有的服务端选项。 */
        ServerOptions Options_;
    };
} // namespace Prism::Shadowtls::Detail
