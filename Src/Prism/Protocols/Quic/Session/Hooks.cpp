/**
 * @file Hooks.cpp
 * @brief ngtcp2 与 BoringSSL 的 QUIC 回调及回调表。
 */
#include <Prism/Protocols/Quic/Session/Hooks.hpp>
#include <Prism/Protocols/Quic/Session/Reservation.hpp>
#include <Prism/Protocols/Quic/Session/Types.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <limits>
#include <span>

namespace Prism::Quic::Detail
{
    struct StreamAcknowledgement final
    {
        std::int64_t StreamId{0};
        std::uint64_t Offset{0};
        std::uint64_t DataLength{0};
    };

    struct StreamResetNotification final
    {
        std::int64_t StreamId{0};
        std::uint64_t FinalSize{0};
        std::uint64_t ApplicationErrorCode{0};
    };

    struct PeerStopSendingNotification final
    {
        std::int64_t StreamId{0};
        std::uint64_t ApplicationErrorCode{0};
    };

    /** @brief 阻止异常逃逸过 C ABI 回调边界，捕获后上报连接致命状态。 */
    template <typename Callback>
    [[nodiscard]] auto GuardNativeCallback(QuicSession* Connection, const int FailureValue,
        Callback&& Body) noexcept
        -> int
    {
        try
        {
            return Body();
        }
        catch (...)
        {
            QuicHooks::RecordCallbackException(Connection, std::current_exception());
            return FailureValue;
        }
    }

    /** @brief 将 ngtcp2 ACK 范围事件转交给连接状态机。 */
    inline auto AcknowledgedStreamDataCallback(void* UserData, const StreamAcknowledgement Event) noexcept
        -> int
    {
        auto* Owner = static_cast<QuicSession*>(UserData);
        return GuardNativeCallback(Owner, NGTCP2_ERR_CALLBACK_FAILURE,
            [Owner, Event]() -> int
            {
                if (Owner)
                {
                    Owner->OnStreamDataAcknowledged(Event.StreamId, Event.Offset, Event.DataLength);
                }
                return 0;
            });
    }

    /** @brief 将 ngtcp2 RESET_STREAM 事件转交给连接状态机。 */
    inline auto StreamResetCallback(void* UserData, const StreamResetNotification Event) noexcept
        -> int
    {
        auto* Owner = static_cast<QuicSession*>(UserData);
        return GuardNativeCallback(Owner, NGTCP2_ERR_CALLBACK_FAILURE,
            [Owner, Event]() -> int
            {
                if (Owner)
                {
                    Owner->OnStreamReset(Event.StreamId, Event.FinalSize, Event.ApplicationErrorCode);
                }
                return 0;
            });
    }

    /** @brief 将 ngtcp2 STOP_SENDING 事件转交给连接状态机。 */
    inline auto PeerStopSendingCallback(void* UserData, const PeerStopSendingNotification Event) noexcept
        -> int
    {
        auto* Owner = static_cast<QuicSession*>(UserData);
        return GuardNativeCallback(Owner, NGTCP2_ERR_CALLBACK_FAILURE,
            [Owner, Event]() -> int
            {
                if (Owner)
                {
                    Owner->OnPeerStopSending(Event.StreamId, Event.ApplicationErrorCode);
                }
                return 0;
            });
    }

    /** @brief 将 ngtcp2 流控扩展事件安全转交给连接状态机。 */
    inline auto ExtendMaxStreamDataCallback(void* UserData, const std::int64_t StreamId) noexcept
        -> int
    {
        auto* Owner = static_cast<QuicSession*>(UserData);
        try
        {
            if (Owner)
            {
                return Owner->OnStreamMaxDataExtended(StreamId);
            }
            return 0;
        }
        catch (...)
        {
            QuicHooks::RecordCallbackException(Owner, std::current_exception());
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }

    /** @brief 将 ngtcp2 路径验证回调安全转交给连接状态机。 */
    inline auto PathValidationCallback(void* UserData, const PathValidationEvent& Event) noexcept
        -> int
    {
        auto* Connection = static_cast<QuicSession*>(UserData);
        if (Connection)
        {
            return QuicHooks::PathValidation(Event, *Connection);
        }
        return 0;
    }

    auto QuicHooks::RecordCallbackException(QuicSession* Connection, std::exception_ptr Error) noexcept
        -> void
    {
        if (!Connection)
        {
            return;
        }
        if (Connection->Fatal_)
        {
            Connection->Fatal_->Publish(std::move(Error));
        }
        Connection->RecordBoundedFailure({Prism::Fault::Code::Blocked});
    }

    auto QuicHooks::MakeCallbacks(const bool Server)
        -> ngtcp2_callbacks
    {
        ngtcp2_callbacks Callbacks{};
        if (Server)
        {
            Callbacks.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
        }
        else
        {
            Callbacks.client_initial = ngtcp2_crypto_client_initial_cb;
        }
        Callbacks.recv_crypto_data = [](ngtcp2_conn* Conn, ngtcp2_encryption_level Level,
                                         std::uint64_t Offset, const std::uint8_t* Data, std::size_t Length,
                                         void* UserData) -> int
        { return QuicHooks::RecvCryptoData(Conn, {Level, Offset, Data, Length}, UserData); };
        Callbacks.handshake_completed = &QuicHooks::HandshakeCompleted;
        Callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
        Callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
        Callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
        Callbacks.recv_stream_data = [](ngtcp2_conn* Conn, std::uint32_t Flags, std::int64_t StreamId,
                                         std::uint64_t Offset, const std::uint8_t* Data, std::size_t Length,
                                         void* UserData, void*) -> int
        { return QuicHooks::RecvStreamData(Conn, {Flags, StreamId, Offset, Data, Length}, UserData); };
        Callbacks.acked_stream_data_offset = [](ngtcp2_conn*, std::int64_t StreamId, std::uint64_t Offset,
                                                 std::uint64_t DataLength, void* UserData, void*) -> int
        { return AcknowledgedStreamDataCallback(UserData, {StreamId, Offset, DataLength}); };
        Callbacks.extend_max_stream_data = [](ngtcp2_conn*, const std::int64_t StreamId, std::uint64_t,
                                               void* UserData, void*) -> int
        { return ExtendMaxStreamDataCallback(UserData, StreamId); };
        Callbacks.stream_open = &QuicHooks::StreamOpen;
        Callbacks.stream_close = [](ngtcp2_conn* Conn, std::uint32_t Flags, std::int64_t StreamId,
                                     std::uint64_t AppErrorCode, void* UserData, void* StreamUserData) -> int
        { return QuicHooks::StreamClose(Conn, {Flags, StreamId, AppErrorCode, StreamUserData}, UserData); };
        Callbacks.stream_reset = [](ngtcp2_conn*, std::int64_t StreamId, std::uint64_t FinalSize,
                                     std::uint64_t ApplicationErrorCode, void* UserData, void*) -> int
        { return StreamResetCallback(UserData, {StreamId, FinalSize, ApplicationErrorCode}); };
        Callbacks.recv_stop_sending = [](ngtcp2_conn*, std::int64_t StreamId,
                                          std::uint64_t ApplicationErrorCode, void* UserData, void*) -> int
        { return PeerStopSendingCallback(UserData, {StreamId, ApplicationErrorCode}); };
        Callbacks.recv_retry = ngtcp2_crypto_recv_retry_cb;
        Callbacks.rand = &QuicHooks::Random;
        Callbacks.get_new_connection_id = [](ngtcp2_conn* Conn, ngtcp2_cid* Cid, std::uint8_t* Token,
                                              std::size_t CidLength, void* UserData) -> int
        { return QuicHooks::NewConnectionId(Conn, {Cid, Token, CidLength}, UserData); };
        Callbacks.update_key = ngtcp2_crypto_update_key_cb;
        Callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
        Callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
        Callbacks.recv_datagram = [](ngtcp2_conn* Conn, std::uint32_t, const std::uint8_t* Data,
                                      std::size_t Length, void* UserData) -> int
        { return QuicHooks::RecvDatagram(Conn, std::span(Data, Length), UserData); };
        Callbacks.ack_datagram = &QuicHooks::AckDatagram;
        Callbacks.get_path_challenge_data = &QuicHooks::PathChallenge;
        Callbacks.begin_path_validation = [](ngtcp2_conn*, std::uint32_t, const ngtcp2_path* Path,
                                              const ngtcp2_path* FallbackPath, void* UserData) -> int
        {
            auto* Connection = static_cast<QuicSession*>(UserData);
            if (Connection)
            {
                return QuicHooks::BeginPathValidation(Path, FallbackPath, *Connection);
            }
            return 0;
        };
        Callbacks.path_validation = [](ngtcp2_conn*, std::uint32_t, const ngtcp2_path* Path,
                                        const ngtcp2_path* Fallback,
                                        const ngtcp2_path_validation_result Result, void* UserData) -> int
        { return PathValidationCallback(UserData, {Path, Fallback, Result}); };
        Callbacks.version_negotiation = [](ngtcp2_conn* Conn, std::uint32_t Version,
                                            const ngtcp2_cid* ClientDcid, void* UserData) -> int
        { return QuicHooks::VersionNegotiation(Conn, {Version, ClientDcid}, UserData); };
        return Callbacks;
    }

    extern const SSL_QUIC_METHOD QuicMethod = {
        [](SSL* Ssl, ssl_encryption_level_t Level, const SSL_CIPHER* Cipher, const std::uint8_t* Bytes,
            std::size_t Length) -> int
        { return QuicHooks::SetReadSecret(Ssl, {Level, Cipher, Bytes, Length}); },
        [](SSL* Ssl, ssl_encryption_level_t Level, const SSL_CIPHER* Cipher, const std::uint8_t* Bytes,
            std::size_t Length) -> int
        { return QuicHooks::SetWriteSecret(Ssl, {Level, Cipher, Bytes, Length}); },
        [](SSL* Ssl, ssl_encryption_level_t Level, const std::uint8_t* Bytes, std::size_t Length) -> int
        { return QuicHooks::AddHandshakeData(Ssl, {Level, Bytes, Length}); },
        &QuicHooks::FlushFlight,
        [](SSL* Ssl, ssl_encryption_level_t Level, std::uint8_t Code) -> int
        { return QuicHooks::SendAlert(Ssl, {Level, Code}); },
    };

    int QuicHooks::BeginPathValidation(const ngtcp2_path* Path, const ngtcp2_path* FallbackPath,
        QuicSession& Connection)
    {
        try
        {
            QuicSession::NativeCallbackScope Scope{Connection};
            if (!Path)
            {
                Connection.RecordBoundedFailure({Prism::Fault::Code::InvalidArgument});
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
            const auto Local = QuicEndpoint(Path->local);
            const auto Peer = QuicEndpoint(Path->remote);
            if (!Local || !Peer)
            {
                Connection.RecordBoundedFailure({Prism::Fault::Code::InvalidArgument});
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
            Connection.Paths_.Begin({*Local, *Peer}, FallbackPath != nullptr);
            return 0;
        }
        catch (...)
        {
            RecordCallbackException(&Connection, std::current_exception());
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }

    int QuicHooks::PathValidation(const PathValidationEvent& Event, QuicSession& Connection)
    {
        try
        {
            QuicSession::NativeCallbackScope Scope{Connection};
            if (!Event.Path || !Connection.Paths_.Candidate)
                return 0;
            const auto Local = QuicEndpoint(Event.Path->local);
            const auto Peer = QuicEndpoint(Event.Path->remote);
            if (!Local || !Peer || *Local != Connection.Paths_.Candidate->Local ||
                *Peer != Connection.Paths_.Candidate->Peer)
                return 0;

            const PathCandidate Candidate = *Connection.Paths_.Candidate;
            Connection.Paths_.Candidate.reset();
            if (Event.Result != NGTCP2_PATH_VALIDATION_RESULT_SUCCESS || Connection.Closed_)
                return 0;
            if (!Connection.CommitValidatedPath(Candidate))
                return NGTCP2_ERR_CALLBACK_FAILURE;
            Connection.Paths_.ExpectFallback(Event.Fallback);
            return 0;
        }
        catch (...)
        {
            RecordCallbackException(&Connection, std::current_exception());
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }

    auto QuicCore::CommitValidatedPath(const PathCandidate& Candidate)
        -> bool
    {
        if (OnPeerChange_ && Candidate.Peer != Peer_)
        {
            try
            {
                const auto Accepted = OnPeerChange_(Peer_, Candidate.Peer);
                if (!Accepted)
                {
                    RecordBoundedFailure(Accepted.error());
                    return false;
                }
            }
            catch (...)
            {
                Fatal_->Publish(std::current_exception());
                RecordBoundedFailure({Prism::Fault::Code::Blocked});
                return false;
            }
        }
        Peer_ = Candidate.Peer;
        LocalEndpoint_ = Candidate.Local;
        Paths_.Confirm(Candidate);
        FlushPending_ = true;
        return true;
    }

    int QuicHooks::SetReadSecret(SSL* Ssl, const QuicSecretData& Data)
    {
        (void)Data.Cipher;
        auto* Connection = static_cast<QuicSession*>(SSL_get_app_data(Ssl));
        try
        {
            if (!Connection || !Connection->Conn_)
            {
                return 0;
            }
            const auto Result = ngtcp2_crypto_derive_and_install_rx_key(Connection->Conn_, nullptr, nullptr,
                nullptr, ngtcp2_crypto_boringssl_from_ssl_encryption_level(Data.Level), Data.Bytes,
                Data.Length);
            if (Result == 0)
            {
                return 1;
            }
            return 0;
        }
        catch (...)
        {
            RecordCallbackException(Connection, std::current_exception());
            return 0;
        }
    }

    int QuicHooks::SetWriteSecret(SSL* Ssl, const QuicSecretData& Data)
    {
        (void)Data.Cipher;
        auto* Connection = static_cast<QuicSession*>(SSL_get_app_data(Ssl));
        try
        {
            if (!Connection || !Connection->Conn_)
            {
                return 0;
            }
            const auto Result = ngtcp2_crypto_derive_and_install_tx_key(Connection->Conn_, nullptr, nullptr,
                nullptr, ngtcp2_crypto_boringssl_from_ssl_encryption_level(Data.Level), Data.Bytes,
                Data.Length);
            if (Result == 0)
            {
                return 1;
            }
            return 0;
        }
        catch (...)
        {
            RecordCallbackException(Connection, std::current_exception());
            return 0;
        }
    }

    int QuicHooks::AddHandshakeData(SSL* Ssl, const HandshakeBytes& Data)
    {
        auto* Connection = static_cast<QuicSession*>(SSL_get_app_data(Ssl));
        try
        {
            if (!Connection || !Connection->Conn_)
            {
                return 0;
            }
            const auto Result = ngtcp2_conn_submit_crypto_data(Connection->Conn_,
                ngtcp2_crypto_boringssl_from_ssl_encryption_level(Data.Level), Data.Bytes, Data.Length);
            if (Result == 0)
            {
                return 1;
            }
            return 0;
        }
        catch (...)
        {
            RecordCallbackException(Connection, std::current_exception());
            return 0;
        }
    }

    int QuicHooks::FlushFlight(SSL* Ssl)
    {
        auto* Connection = static_cast<QuicSession*>(SSL_get_app_data(Ssl));
        return GuardNativeCallback(Connection, 0,
            [Connection]() -> int
            {
                if (Connection != nullptr)
                {
                    return 1;
                }
                return 0;
            });
    }

    int QuicHooks::SendAlert(SSL* Ssl, const QuicAlert Alert)
    {
        (void)Alert;
        auto* Connection = static_cast<QuicSession*>(SSL_get_app_data(Ssl));
        return GuardNativeCallback(Connection, 0,
            [Connection]() -> int
            {
                if (Connection != nullptr)
                {
                    return 1;
                }
                return 0;
            });
    }

    int QuicHooks::HandshakeCompleted(ngtcp2_conn* Conn, void* UserData)
    {
        (void)Conn;
        auto* Connection = static_cast<QuicSession*>(UserData);
        return GuardNativeCallback(Connection, NGTCP2_ERR_CALLBACK_FAILURE,
            [Connection]() -> int
            {
                if (Connection)
                {
                    QuicSession::NativeCallbackScope Scope{*Connection};
                    return Connection->OnHandshakeComplete();
                }
                return 0;
            });
    }

    int QuicHooks::RecvCryptoData(ngtcp2_conn* Conn, const CryptoEvent& Data, void* UserData)
    {
        auto* Connection = static_cast<QuicSession*>(UserData);
        return GuardNativeCallback(Connection, NGTCP2_ERR_CALLBACK_FAILURE,
            [Conn, &Data, UserData]() -> int
            {
                return ngtcp2_crypto_recv_crypto_data_cb(Conn, Data.Level, Data.Offset, Data.Bytes,
                    Data.Length, UserData);
            });
    }

    int QuicHooks::RecvStreamData(ngtcp2_conn* Conn, const StreamDataEvent& Data, void* UserData)
    {
        (void)Conn;
        (void)Data.Offset;
        auto* Connection = static_cast<QuicSession*>(UserData);
        try
        {
            if (Connection)
            {
                QuicSession::NativeCallbackScope Scope{*Connection};
                return Connection->OnStreamData(Data.StreamId, Data.Flags,
                    std::span<const std::byte>(reinterpret_cast<const std::byte*>(Data.Bytes), Data.Length));
            }
            return 0;
        }
        catch (...)
        {
            RecordCallbackException(Connection, std::current_exception());
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }

    int QuicSession::OnStreamMaxDataExtended(const std::int64_t StreamId)
    {
        QuicSession::NativeCallbackScope Scope{*this};
        const auto Iterator = Streams_.find(StreamId);
        if (Iterator != Streams_.end() && Iterator->second)
            (void)WakeStreamFlowWaiter(*Iterator->second);
        return 0;
    }

    int QuicHooks::StreamOpen(ngtcp2_conn* Conn, const std::int64_t StreamId, void* UserData)
    {
        (void)Conn;
        auto* Connection = static_cast<QuicSession*>(UserData);
        return GuardNativeCallback(Connection, NGTCP2_ERR_CALLBACK_FAILURE,
            [Connection, StreamId]() -> int
            {
                if (Connection)
                {
                    QuicSession::NativeCallbackScope Scope{*Connection};
                    return Connection->OnStreamOpen(StreamId);
                }
                return 0;
            });
    }

    int QuicHooks::StreamClose(ngtcp2_conn* Conn, const StreamCloseEvent& Data, void* UserData)
    {
        (void)Conn;
        (void)Data.StreamUserData;
        auto* Connection = static_cast<QuicSession*>(UserData);
        return GuardNativeCallback(Connection, NGTCP2_ERR_CALLBACK_FAILURE,
            [Connection, &Data]() -> int
            {
                if (Connection)
                {
                    QuicSession::NativeCallbackScope Scope{*Connection};
                    Connection->OnStreamClose(Data.StreamId, Data.Flags, Data.AppErrorCode);
                }
                return 0;
            });
    }

    int QuicHooks::RecvDatagram(ngtcp2_conn* Conn, const std::span<const std::uint8_t> Data, void* UserData)
    {
        (void)Conn;
        auto* Connection = static_cast<QuicSession*>(UserData);
        return GuardNativeCallback(Connection, NGTCP2_ERR_CALLBACK_FAILURE,
            [Connection, Data]() -> int
            {
                if (Connection)
                {
                    QuicSession::NativeCallbackScope Scope{*Connection};
                    Connection->OnDatagram(std::span<const std::byte>(
                        reinterpret_cast<const std::byte*>(Data.data()), Data.size()));
                }
                return 0;
            });
    }

    int QuicHooks::AckDatagram(ngtcp2_conn* Conn, const std::uint64_t DatagramId, void* UserData)
    {
        (void)Conn;
        (void)DatagramId;
        (void)UserData;
        return 0;
    }

    int QuicHooks::VersionNegotiation(ngtcp2_conn* Conn, const VersionEvent& Data, void* UserData)
    {
        (void)Conn;
        (void)Data;
        (void)UserData;
        return 0;
    }

    auto QuicHooks::Random(std::uint8_t* Destination, const std::size_t Length,
        const ngtcp2_rand_ctx* Context)
        -> void
    {
        QuicSession* Connection = nullptr;
        if (Context)
        {
            Connection = static_cast<QuicSession*>(Context->native_handle);
        }
        bool Success = false;
        try
        {
            if (Connection)
            {
                QuicSession::NativeCallbackScope Scope{*Connection};
                Success = Connection->FillRandom(Destination, Length);
            }
            else if (Length == 0)
            {
                Success = true;
            }
            else if (Destination && Length <= static_cast<std::size_t>((std::numeric_limits<int>::max)()) &&
                RAND_bytes(Destination, static_cast<int>(Length)) == 1)
            {
                Success = true;
            }
        }
        catch (...)
        {
            Success = false;
            RecordCallbackException(Connection, std::current_exception());
        }
        if (!Success)
        {
            if (Destination && Length > 0)
            {
                std::fill_n(Destination, Length, std::uint8_t{0});
            }
            if (Connection)
            {
                Connection->RandomFailed_ = true;
            }
        }
    }

    int QuicHooks::NewConnectionId(ngtcp2_conn* Conn, const ConnectionIdOutput& Data, void* UserData)
    {
        (void)Conn;
        auto* Connection = static_cast<QuicSession*>(UserData);
        try
        {
            std::optional<QuicSession::NativeCallbackScope> Scope;
            if (Connection)
                Scope.emplace(*Connection);
            if (!Data.Cid || Data.CidLength > NGTCP2_MAX_CIDLEN || !Connection ||
                !Connection->FillRandom(Data.Cid->data, Data.CidLength))
            {
                if (Connection)
                {
                    Connection->RandomFailed_ = true;
                }
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
            Data.Cid->datalen = Data.CidLength;
            if (Data.Token && !Connection->FillRandom(Data.Token, NGTCP2_STATELESS_RESET_TOKENLEN))
            {
                Connection->RandomFailed_ = true;
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
            return 0;
        }
        catch (...)
        {
            if (Connection)
            {
                Connection->RandomFailed_ = true;
            }
            RecordCallbackException(Connection, std::current_exception());
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }

    int QuicHooks::PathChallenge(ngtcp2_conn* Conn, std::uint8_t* Data, void* UserData)
    {
        (void)Conn;
        auto* Connection = static_cast<QuicSession*>(UserData);
        try
        {
            std::optional<QuicSession::NativeCallbackScope> Scope;
            if (Connection)
                Scope.emplace(*Connection);
            if (Data && Connection && Connection->FillRandom(Data, NGTCP2_PATH_CHALLENGE_DATALEN))
            {
                return 0;
            }
            if (Connection)
            {
                Connection->RandomFailed_ = true;
            }
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        catch (...)
        {
            if (Connection)
            {
                Connection->RandomFailed_ = true;
            }
            RecordCallbackException(Connection, std::current_exception());
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }

} // namespace Prism::Quic::Detail
