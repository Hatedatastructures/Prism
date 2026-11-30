/**
 * @file TlsWriteBatchingTest.cpp
 * @brief 真实 TLS 写路径的 record、逻辑完成与 opaque fallback 断言。
 */
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/Io/Completion.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/ssl/context.hpp>
#include <gtest/gtest.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <functional>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "../Core/Resources.hpp"

namespace
{
    namespace Net = boost::asio;
    using Net::experimental::awaitable_operators::operator&&;

    constexpr std::size_t PayloadBytes = 64U * 1024U;
    constexpr std::size_t TlsRecordHeaderBytes = 5;
    constexpr std::size_t Tls13AesGcmRecordLength = 16U * 1024U + 1U + 16U;
    constexpr std::size_t Tls13AesGcmRecordContentOverhead = 17;
    constexpr std::size_t Tls13AesGcmRecordOverhead = 22;
    constexpr bool AllowEmptyApplicationRecords = false;
    constexpr std::size_t PartialWriteLimit = 4096;
    constexpr std::uint8_t ApplicationDataRecord = 0x17;
    constexpr auto ScenarioDeadline = std::chrono::seconds(10);

    struct SocketPair final
    {
        Net::ip::tcp::socket Server;
        Net::ip::tcp::socket Peer;
    };

    struct ParsedRecord final
    {
        std::uint8_t Type{0};
        std::uint16_t Length{0};
    };

    struct ParsedRecords final
    {
        std::vector<ParsedRecord> Records;
        std::size_t UnparsedTail{0};
    };

    struct WriteMetrics final
    {
        std::size_t UpperCalls{0};
        std::size_t UpperBytes{0};
        std::size_t LowerStartWrites{0};
        std::size_t LowerRequestBytes{0};
        std::size_t OuterRequestBytes{0};
        std::size_t InnerRequestBytes{0};
        std::size_t LowerCompletedBytes{0};
        std::size_t LowerPartials{0};
        std::size_t LowerFailures{0};
        std::size_t LowerCiphertextBytes{0};
        std::size_t RecordCount{0};
        std::size_t EmptyRecordCount{0};
        std::vector<std::uint16_t> RecordLengths;
        std::vector<std::uint8_t> RecordTypes;
        std::size_t UnparsedTail{0};
        bool PeerPlaintextOk{false};
        bool TimedOut{false};
        bool ScenarioFailed{false};
        bool Completed{false};
        bool PartialInjected{false};
    };

    [[nodiscard]] auto ConnectLoopback(Net::any_io_executor Executor) -> SocketPair
    {
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Peer(Executor);
        Peer.connect(Acceptor.local_endpoint());
        return {Acceptor.accept(), std::move(Peer)};
    }

    /**
     * @brief 在 server Reliable 外包一层不透明载体，强制 TlsInput 走 fallback。
     */
    class RecordingTransmission final : public Prism::Transmission
    {
    public:
        using Completion = Prism::Transmission::Completion;

        struct SnapshotData final
        {
            std::size_t StartWrites{0};
            std::size_t OuterRequestBytes{0};
            std::size_t InnerRequestBytes{0};
            std::size_t CompletedBytes{0};
            std::size_t Partials{0};
            std::size_t Failures{0};
            std::size_t Reads{0};
            std::size_t Shutdowns{0};
            std::vector<std::byte> Ciphertext;
        };

        explicit RecordingTransmission(Prism::SharedTransmission Inner)
            : Prism::Transmission(Inner->Executor()), Inner_(std::move(Inner))
        {
        }

        [[nodiscard]] auto NextLayer() noexcept -> Prism::Transmission* override
        {
            return Inner_.get();
        }

        [[nodiscard]] auto NextLayer() const noexcept -> const Prism::Transmission* override
        {
            return Inner_.get();
        }

        [[nodiscard]] auto AcquireRelayStream() -> std::unique_ptr<Prism::Transport::IByteStream> override
        {
            return {};
        }

        auto BeginCapture(const std::size_t PartialLimit = 0) noexcept -> void
        {
            Capturing_ = true;
            PartialLimit_ = PartialLimit;
            StartWrites_ = 0;
            OuterRequestBytes_ = 0;
            InnerRequestBytes_ = 0;
            CompletedBytes_ = 0;
            Partials_ = 0;
            Failures_ = 0;
            Reads_ = 0;
            Shutdowns_ = 0;
            Ciphertext_.clear();
        }

        auto SetPartialLimit(const std::size_t Value) noexcept -> void
        {
            PartialLimit_ = Value;
        }

        [[nodiscard]] auto Snapshot() const -> SnapshotData
        {
            return SnapshotData{StartWrites_, OuterRequestBytes_, InnerRequestBytes_, CompletedBytes_,
                Partials_, Failures_, Reads_, Shutdowns_, Ciphertext_};
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        {
            ++Reads_;
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            if (!Capturing_)
            {
                Inner_->WriteSome(Buffer, std::move(Handler));
                return;
            }
            ++StartWrites_;
            OuterRequestBytes_ += Buffer.size();
            auto Requested = std::vector<std::byte>(Buffer.begin(), Buffer.end());
            const auto Forward =
                PartialLimit_ == 0 ? Buffer : Buffer.first((std::min)(PartialLimit_, Buffer.size()));
            InnerRequestBytes_ += Forward.size();
            Inner_->WriteSome(Forward, WriteCompletion(*this, std::move(Requested), std::move(Handler)));
        }

        auto StartWriteShutdown(Completion Handler) -> void override
        {
            ++Shutdowns_;
            Inner_->WriteShutdown(std::move(Handler));
        }

        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            return Inner_->Close();
        }

        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        class WriteCompletion final : public Prism::Transport::Detail::AssociatedCompletion<Completion>
        {
        public:
            WriteCompletion(RecordingTransmission& Owner, std::vector<std::byte> Requested,
                Completion Handler)
                : AssociatedCompletion(std::move(Handler)), Owner_(&Owner), Requested_(std::move(Requested))
            {
            }

            auto operator()(Prism::IoResult Result) -> void
            {
                Owner_->CompleteWrite(Requested_, Result);
                std::move(this->Handler_)(std::move(Result));
            }

        private:
            RecordingTransmission* Owner_;
            std::vector<std::byte> Requested_;
        };

        auto CompleteWrite(const std::vector<std::byte>& Requested, const Prism::IoResult& Result) -> void
        {
            const auto Count = (std::min)(Result.Bytes, Requested.size());
            if (Result.Bytes > Requested.size())
                ++Failures_;
            Ciphertext_.insert(Ciphertext_.end(), Requested.begin(), Requested.begin() + Count);
            CompletedBytes_ += Count;
            if (Result.Bytes < Requested.size())
                ++Partials_;
            if (Result.Failure.Failed())
                ++Failures_;
        }

        Prism::SharedTransmission Inner_;
        bool Capturing_{false};
        std::size_t PartialLimit_{0};
        std::size_t StartWrites_{0};
        std::size_t OuterRequestBytes_{0};
        std::size_t InnerRequestBytes_{0};
        std::size_t CompletedBytes_{0};
        std::size_t Partials_{0};
        std::size_t Failures_{0};
        std::size_t Reads_{0};
        std::size_t Shutdowns_{0};
        std::vector<std::byte> Ciphertext_;
    };

    struct TlsDeadlineState final
    {
        std::shared_ptr<WriteMetrics> Metrics;
        std::weak_ptr<Prism::Transport::Reliable> ServerReliable;
        std::weak_ptr<Prism::Transport::Reliable> PeerReliable;
        std::atomic<bool> Armed{false};
    };

    class TlsSession final
    {
    public:
        explicit TlsSession(Net::any_io_executor Executor)
            : Executor_(std::move(Executor)), ServerContext_(Net::ssl::context::tls_server),
              PeerContext_(Net::ssl::context::tls_client), Deadline_(Executor_)
        {
            ConfigureContexts();
            auto Pair = ConnectLoopback(Executor_);
            ServerReliable_ = std::make_shared<Prism::Transport::Reliable>(std::move(Pair.Server));
            PeerReliable_ = std::make_shared<Prism::Transport::Reliable>(std::move(Pair.Peer));
            Recording_ = std::make_shared<RecordingTransmission>(ServerReliable_);
            Peer_ = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(PeerReliable_),
                PeerContext_);
            if (SSL_set1_host(Peer_->native_handle(), "localhost") != 1)
                throw std::runtime_error("could not configure TLS peer hostname");
            Server_ = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(Recording_),
                ServerContext_);
        }

        ~TlsSession()
        {
            try
            {
                DisarmDeadline();
            }
            catch (...)
            {
            }
        }
        [[nodiscard]] auto Server() noexcept -> Prism::Transport::TlsStream&
        {
            return *Server_;
        }

        [[nodiscard]] auto Peer() noexcept -> Prism::Transport::TlsStream&
        {
            return *Peer_;
        }

        [[nodiscard]] auto Recording() noexcept -> RecordingTransmission&
        {
            return *Recording_;
        }

        auto ArmDeadline(std::shared_ptr<WriteMetrics> Metrics) -> void
        {
            DeadlineState_ = std::make_shared<TlsDeadlineState>();
            DeadlineState_->Metrics = std::move(Metrics);
            DeadlineState_->ServerReliable = ServerReliable_;
            DeadlineState_->PeerReliable = PeerReliable_;
            DeadlineState_->Armed.store(true);
            Deadline_.expires_after(ScenarioDeadline);
            Deadline_.async_wait([State = DeadlineState_](const boost::system::error_code Error)
                { OnDeadline(State, Error); });
        }

        [[nodiscard]] auto Handshake() -> Net::awaitable<void>
        {
            co_await (Peer_->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable) &&
                Server_->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable));
            if (SSL_version(Server_->native_handle()) != TLS1_3_VERSION ||
                SSL_version(Peer_->native_handle()) != TLS1_3_VERSION)
                throw std::runtime_error("TLS scenario did not negotiate TLS 1.3");
            const auto* ServerCipher = SSL_get_current_cipher(Server_->native_handle());
            const auto* PeerCipher = SSL_get_current_cipher(Peer_->native_handle());
            const auto ServerCipherName =
                ServerCipher ? std::string(SSL_CIPHER_get_name(ServerCipher)) : std::string{"<none>"};
            const auto PeerCipherName =
                PeerCipher ? std::string(SSL_CIPHER_get_name(PeerCipher)) : std::string{"<none>"};
            std::cout << "[TlsWriteBatchingTest] negotiated cipher server=" << ServerCipherName
                      << " peer=" << PeerCipherName << '\n';
            if (ServerCipherName != "TLS_AES_128_GCM_SHA256" || PeerCipherName != "TLS_AES_128_GCM_SHA256")
                throw std::runtime_error("TLS scenario did not negotiate AES-128-GCM");
            Recording_->BeginCapture();
        }

        [[nodiscard]] auto Close() -> Net::awaitable<void>
        {
            DisarmDeadline();
            Prism::SharedTransmission Carriers[] = {Recording_, ServerReliable_, PeerReliable_};
            for (auto& Carrier : Carriers)
            {
                if (!Carrier)
                    continue;
                const auto Receipt = co_await Prism::Testing::CloseFixture(Carrier);
                Prism::Testing::ExpectFixtureCloseReceipt(Receipt);
            }
            if (Server_)
            {
                const auto Drained = co_await Server_->Activity()->Drain();
                EXPECT_TRUE(Drained.has_value());
            }
            if (Peer_)
            {
                const auto Drained = co_await Peer_->Activity()->Drain();
                EXPECT_TRUE(Drained.has_value());
            }
        }

    private:
        static auto OnDeadline(const std::shared_ptr<TlsDeadlineState>& State,
            const boost::system::error_code Error) -> void
        {
            if (Error || !State)
                return;
            // 同一 strand 仍显式消费 Armed，延迟取消 handler 不会重复访问 Metrics。
            if (!State->Armed.exchange(false))
                return;
            if (!State->Metrics)
                return;
            State->Metrics->TimedOut = true;
            const auto Server = State->ServerReliable.lock();
            const auto Peer = State->PeerReliable.lock();
            if (Server)
                (void)Server->Cancel();
            if (Peer)
                (void)Peer->Cancel();
        }

        auto DisarmDeadline() -> void
        {
            if (DeadlineState_)
            {
                DeadlineState_->Armed.store(false);
                DeadlineState_->Metrics.reset();
            }
            (void)Deadline_.cancel();
        }

        auto ConfigureContexts() -> void
        {
            const auto Repository = std::filesystem::path{PRISM_TEST_REPO_ROOT};
            const auto Certificate = (Repository / "cert.pem").generic_string();
            const auto Key = (Repository / "key.pem").generic_string();
            ServerContext_.use_certificate_chain_file(Certificate);
            ServerContext_.use_private_key_file(Key, Net::ssl::context::pem);
            PeerContext_.load_verify_file(Certificate);
            PeerContext_.set_verify_mode(Net::ssl::verify_peer);
            for (auto* Context : {&ServerContext_, &PeerContext_})
            {
                if (SSL_CTX_set_min_proto_version(Context->native_handle(), TLS1_3_VERSION) != 1)
                    throw std::runtime_error("could not set TLS 1.3 minimum version");
                if (SSL_CTX_set_max_proto_version(Context->native_handle(), TLS1_3_VERSION) != 1)
                    throw std::runtime_error("could not set TLS 1.3 maximum version");
            }
            if (SSL_CTX_set_num_tickets(ServerContext_.native_handle(), 0) != 1)
                throw std::runtime_error("could not disable TLS session tickets");
            (void)SSL_CTX_set_session_cache_mode(ServerContext_.native_handle(), SSL_SESS_CACHE_OFF);
        }

        Net::any_io_executor Executor_;
        Net::ssl::context ServerContext_;
        Net::ssl::context PeerContext_;
        Net::steady_timer Deadline_;
        std::shared_ptr<Prism::Transport::Reliable> ServerReliable_;
        std::shared_ptr<Prism::Transport::Reliable> PeerReliable_;
        std::shared_ptr<RecordingTransmission> Recording_;
        std::shared_ptr<Prism::Transport::TlsStream> Server_;
        std::shared_ptr<Prism::Transport::TlsStream> Peer_;
        std::shared_ptr<TlsDeadlineState> DeadlineState_;
    };

    [[nodiscard]] auto ParseRecords(const std::vector<std::byte>& Ciphertext) -> ParsedRecords
    {
        ParsedRecords Result;
        std::size_t Offset = 0;
        while (Offset + TlsRecordHeaderBytes <= Ciphertext.size())
        {
            const auto Type = std::to_integer<std::uint8_t>(Ciphertext[Offset]);
            const auto Length =
                static_cast<std::size_t>((std::to_integer<std::uint8_t>(Ciphertext[Offset + 3]) << 8U) |
                    std::to_integer<std::uint8_t>(Ciphertext[Offset + 4]));
            if (Offset + TlsRecordHeaderBytes + Length > Ciphertext.size())
            {
                Result.UnparsedTail = Ciphertext.size() - Offset;
                return Result;
            }
            Result.Records.push_back({Type, static_cast<std::uint16_t>(Length)});
            Offset += TlsRecordHeaderBytes + Length;
        }
        if (Offset != Ciphertext.size())
            Result.UnparsedTail = Ciphertext.size() - Offset;
        return Result;
    }

    auto FillMetrics(TlsSession& Session, WriteMetrics& Metrics) -> void
    {
        const auto Snapshot = Session.Recording().Snapshot();
        Metrics.LowerStartWrites = Snapshot.StartWrites;
        // lowerRequestBytes 是 wrapper 可见的 outer 请求，不等同于 inner Forward 字节数。
        Metrics.LowerRequestBytes = Snapshot.OuterRequestBytes;
        Metrics.OuterRequestBytes = Snapshot.OuterRequestBytes;
        Metrics.InnerRequestBytes = Snapshot.InnerRequestBytes;
        Metrics.LowerCompletedBytes = Snapshot.CompletedBytes;
        Metrics.LowerPartials = Snapshot.Partials;
        Metrics.LowerFailures = Snapshot.Failures;
        if (Metrics.LowerFailures != 0)
            Metrics.ScenarioFailed = true;
        Metrics.LowerCiphertextBytes = Snapshot.Ciphertext.size();
        const auto Parsed = ParseRecords(Snapshot.Ciphertext);
        Metrics.RecordCount = Parsed.Records.size();
        Metrics.UnparsedTail = Parsed.UnparsedTail;
        for (const auto& Record : Parsed.Records)
        {
            if (Record.Length == Tls13AesGcmRecordContentOverhead)
                ++Metrics.EmptyRecordCount;
            Metrics.RecordTypes.push_back(Record.Type);
            Metrics.RecordLengths.push_back(Record.Length);
        }
    }

    [[nodiscard]] auto MakePayload(const std::byte Value) -> std::vector<std::byte>
    {
        return std::vector<std::byte>(PayloadBytes, Value);
    }

    auto ThrowIfFailed(const Prism::IoResult& Result, const char* What) -> void
    {
        if (Result.Failure.Failed())
            throw std::runtime_error(std::string(What) + " failed with code " +
                std::to_string(static_cast<unsigned>(Result.Failure.Code)));
    }

    auto WriteRemaining(TlsSession& Session, const std::vector<std::byte>& Payload, std::size_t Offset,
        WriteMetrics& Metrics) -> Net::awaitable<void>
    {
        while (Offset < Payload.size())
        {
            const auto Remaining = std::span<const std::byte>(Payload).subspan(Offset);
            const auto Result = co_await Session.Server().WriteRelay(Remaining);
            ThrowIfFailed(Result, "TLS WriteRelay");
            if (Result.Bytes == 0 || Result.Bytes > Remaining.size())
                throw std::runtime_error("TLS WriteRelay returned an invalid byte count");
            ++Metrics.UpperCalls;
            Metrics.UpperBytes += Result.Bytes;
            Offset += Result.Bytes;
        }
    }

    auto ReadPeer(TlsSession& Session, const std::vector<std::byte>& Payload, WriteMetrics& Metrics)
        -> Net::awaitable<void>;

    auto ReadPeerPrefix(TlsSession& Session, std::span<const std::byte> Expected, WriteMetrics& Metrics)
        -> Net::awaitable<void>;

    auto RunSingle64KiBAttempt(TlsSession& Session, const std::vector<std::byte>& Payload,
        WriteMetrics& Metrics) -> Net::awaitable<void>
    {
        const auto First = co_await Session.Server().WriteRelay(std::span<const std::byte>(Payload));
        ThrowIfFailed(First, "TLS WriteRelay");
        if (First.Bytes == 0 || First.Bytes > Payload.size())
            throw std::runtime_error("TLS WriteRelay returned an invalid first byte count");
        std::cout << "[TlsWriteBatchingTest] Single64KiBAttempt first upperCalls=1 upperBytes=" << First.Bytes
                  << '\n';
        Metrics.UpperCalls = 1;
        Metrics.UpperBytes = First.Bytes;
        co_await ReadPeerPrefix(Session, std::span<const std::byte>(Payload).first(First.Bytes), Metrics);
        FillMetrics(Session, Metrics);
    }

    auto ReadPeerPrefix(TlsSession& Session, std::span<const std::byte> Expected, WriteMetrics& Metrics)
        -> Net::awaitable<void>
    {
        // 读取预期前缀不能证明没有额外 plaintext；本测试不引入计时或 EOF 探测。
        std::vector<std::byte> Received(Expected.size());
        co_await Net::async_read(Session.Peer(), Net::buffer(Received), Net::use_awaitable);
        Metrics.PeerPlaintextOk =
            std::equal(Received.begin(), Received.end(), Expected.begin(), Expected.end());
    }

    auto ReadPeer(TlsSession& Session, const std::vector<std::byte>& Payload, WriteMetrics& Metrics)
        -> Net::awaitable<void>
    {
        co_await ReadPeerPrefix(Session, std::span<const std::byte>(Payload), Metrics);
    }

    void PrintMetrics(const char* Name, const WriteMetrics& Metrics)
    {
        const bool PlaintextClosed = Metrics.LowerCiphertextBytes ==
            Metrics.UpperBytes + Tls13AesGcmRecordOverhead * Metrics.RecordCount;
        const char* PartialMode = Metrics.PartialInjected ? "injected" : "none";
        const char* AllowEmpty = AllowEmptyApplicationRecords ? "true" : "false";
        const bool Failed = !Metrics.Completed || Metrics.ScenarioFailed || Metrics.TimedOut ||
            Metrics.LowerFailures != 0 || ::testing::Test::HasFailure();
        std::cout << "[TlsWriteBatchingTest] " << Name << " upperCalls=" << Metrics.UpperCalls
                  << " upperBytes=" << Metrics.UpperBytes << " lowerStartWrites=" << Metrics.LowerStartWrites
                  << " lowerRequestBytes=" << Metrics.LowerRequestBytes
                  << " outerRequestBytes=" << Metrics.OuterRequestBytes
                  << " innerRequestBytes=" << Metrics.InnerRequestBytes
                  << " lowerCompletedBytes=" << Metrics.LowerCompletedBytes
                  << " lowerPartials=" << Metrics.LowerPartials << " lowerFailures=" << Metrics.LowerFailures
                  << " ciphertextBytes=" << Metrics.LowerCiphertextBytes
                  << " recordCount=" << Metrics.RecordCount
                  << " emptyRecordCount=" << Metrics.EmptyRecordCount << " allowEmpty=" << AllowEmpty
                  << " recordLengths=[";
        for (std::size_t Index = 0; Index < Metrics.RecordLengths.size(); ++Index)
        {
            if (Index != 0)
                std::cout << ',';
            std::cout << Metrics.RecordLengths[Index];
        }
        std::cout << "] unparsedTail=" << Metrics.UnparsedTail
                  << " peerPlaintextOk=" << (Metrics.PeerPlaintextOk ? "true" : "false")
                  << " partialMode=" << PartialMode
                  << " recordPlaintextClosed=" << (PlaintextClosed ? "true" : "false")
                  << " completed=" << (Metrics.Completed ? "true" : "false")
                  << " scenarioFailed=" << (Metrics.ScenarioFailed ? "true" : "false")
                  << " timedOut=" << (Metrics.TimedOut ? "true" : "false") << " failure=" << (Failed ? 1 : 0)
                  << " extraPlaintextCheck=not_run\n";
        std::cout << "{\"schema\":\"tls-write-batching-phase0/1\",\"test\":\"" << Name
                  << "\",\"upperCalls\":" << Metrics.UpperCalls << ",\"upperBytes\":" << Metrics.UpperBytes
                  << ",\"lowerStartWrites\":" << Metrics.LowerStartWrites
                  << ",\"lowerRequestBytes\":" << Metrics.LowerRequestBytes
                  << ",\"outerRequestBytes\":" << Metrics.OuterRequestBytes
                  << ",\"innerRequestBytes\":" << Metrics.InnerRequestBytes
                  << ",\"lowerCompletedBytes\":" << Metrics.LowerCompletedBytes
                  << ",\"partial\":" << Metrics.LowerPartials << ",\"partialMode\":\"" << PartialMode
                  << "\",\"recordCount\":" << Metrics.RecordCount
                  << ",\"emptyRecordCount\":" << Metrics.EmptyRecordCount << ",\"allowEmpty\":" << AllowEmpty
                  << ",\"recordLengths\":[";
        for (std::size_t Index = 0; Index < Metrics.RecordLengths.size(); ++Index)
        {
            if (Index != 0)
                std::cout << ',';
            std::cout << Metrics.RecordLengths[Index];
        }
        std::cout << "],\"ciphertextBytes\":" << Metrics.LowerCiphertextBytes
                  << ",\"unparsedTail\":" << Metrics.UnparsedTail
                  << ",\"peerPlaintextOk\":" << (Metrics.PeerPlaintextOk ? "true" : "false")
                  << ",\"recordPlaintextClosed\":" << (PlaintextClosed ? "true" : "false")
                  << ",\"completed\":" << (Metrics.Completed ? "true" : "false")
                  << ",\"scenarioFailed\":" << (Metrics.ScenarioFailed ? "true" : "false")
                  << ",\"timedOut\":" << (Metrics.TimedOut ? "true" : "false")
                  << ",\"failure\":" << (Failed ? 1 : 0) << ",\"lowerFailures\":" << Metrics.LowerFailures
                  << ",\"extraPlaintextCheck\":\"not_run\"}\n";
    }

    void CheckRecordStructure(const WriteMetrics& Metrics)
    {
        EXPECT_GT(Metrics.RecordCount, 0U);
        EXPECT_EQ(Metrics.UnparsedTail, 0U);
        for (const auto Type : Metrics.RecordTypes)
            EXPECT_EQ(Type, ApplicationDataRecord);
        std::size_t EmptyRecords = 0;
        std::size_t RecordContentBytes = 0;
        std::size_t RecordBytes = 0;
        for (const auto Length : Metrics.RecordLengths)
        {
            EXPECT_GE(Length, Tls13AesGcmRecordContentOverhead);
            EXPECT_LE(Length, Tls13AesGcmRecordLength);
            if (Length == Tls13AesGcmRecordContentOverhead)
                ++EmptyRecords;
            if (Length >= Tls13AesGcmRecordContentOverhead)
                RecordContentBytes += Length - Tls13AesGcmRecordContentOverhead;
            RecordBytes += TlsRecordHeaderBytes + Length;
        }
        EXPECT_EQ(EmptyRecords, Metrics.EmptyRecordCount);
        if (!AllowEmptyApplicationRecords)
        {
            EXPECT_EQ(EmptyRecords, 0U);
            EXPECT_EQ(Metrics.EmptyRecordCount, 0U);
        }
        EXPECT_EQ(RecordContentBytes, Metrics.UpperBytes);
        EXPECT_EQ(RecordBytes, Metrics.LowerCiphertextBytes);
    }

    void CheckRecordPlaintextClosure(const WriteMetrics& Metrics)
    {
        EXPECT_EQ(Metrics.LowerCiphertextBytes,
            Metrics.UpperBytes + Tls13AesGcmRecordOverhead * Metrics.RecordCount);
    }

    using ScenarioBody = std::function<Net::awaitable<void>(TlsSession&, WriteMetrics&)>;

    struct ScenarioResult final
    {
        WriteMetrics Metrics;
        std::exception_ptr Error;
    };

    auto RunSession(Net::any_io_executor Executor, ScenarioBody Body, std::shared_ptr<WriteMetrics> Metrics)
        -> Net::awaitable<void>
    {
        TlsSession Session(std::move(Executor));
        Session.ArmDeadline(Metrics);
        std::exception_ptr BusinessFailure;
        std::exception_ptr CloseFailure;
        try
        {
            co_await Session.Handshake();
            co_await Body(Session, *Metrics);
        }
        catch (...)
        {
            BusinessFailure = std::current_exception();
            Metrics->ScenarioFailed = true;
        }
        try
        {
            co_await Session.Close();
        }
        catch (...)
        {
            CloseFailure = std::current_exception();
            Metrics->ScenarioFailed = true;
        }
        if (Metrics->TimedOut)
        {
            Metrics->ScenarioFailed = true;
            throw std::runtime_error("TLS write batching scenario timed out");
        }
        if (BusinessFailure)
            std::rethrow_exception(BusinessFailure);
        if (CloseFailure)
            std::rethrow_exception(CloseFailure);
    }

    auto RunScenario(ScenarioBody Body) -> ScenarioResult
    {
        Net::io_context Context;
        Net::any_io_executor Executor = Net::make_strand(Context);
        auto Metrics = std::make_shared<WriteMetrics>();
        std::exception_ptr Failure;
        try
        {
            Net::co_spawn(Executor, RunSession(Executor, std::move(Body), Metrics),
                [&Failure, Metrics](std::exception_ptr Error)
                {
                    Metrics->Completed = true;
                    Failure = std::move(Error);
                });
            Context.run();
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        if (!Metrics->Completed)
        {
            Metrics->ScenarioFailed = true;
            if (!Failure && !Metrics->TimedOut)
                Failure = std::make_exception_ptr(std::runtime_error("scenario did not complete"));
        }
        if (Failure || Metrics->TimedOut)
            Metrics->ScenarioFailed = true;
        return {std::move(*Metrics), std::move(Failure)};
    }

    void CheckScenarioCompletion(const ScenarioResult& Result)
    {
        EXPECT_TRUE(Result.Metrics.Completed);
        EXPECT_FALSE(static_cast<bool>(Result.Error));
        EXPECT_FALSE(Result.Metrics.TimedOut);
        EXPECT_FALSE(Result.Metrics.ScenarioFailed);
    }
} // namespace

TEST(TlsWriteBatchingTest, Single64KiBAttempt)
{
    const auto Payload = MakePayload(std::byte{0x5a});
    auto Result = RunScenario([&Payload](TlsSession& Session, WriteMetrics& Metrics) -> Net::awaitable<void>
        { co_await RunSingle64KiBAttempt(Session, Payload, Metrics); });
    auto& Metrics = Result.Metrics;
    CheckScenarioCompletion(Result);
    EXPECT_TRUE(Metrics.PeerPlaintextOk);
    EXPECT_EQ(Metrics.UpperCalls, 1U);
    EXPECT_GT(Metrics.UpperBytes, 0U);
    EXPECT_LE(Metrics.UpperBytes, PayloadBytes);
    CheckRecordStructure(Metrics);
    CheckRecordPlaintextClosure(Metrics);
    PrintMetrics("Single64KiBAttempt", Metrics);
}

TEST(TlsWriteBatchingTest, Logical64KiB)
{
    const auto Payload = MakePayload(std::byte{0xa5});
    auto Result = RunScenario(
        [&Payload](TlsSession& Session, WriteMetrics& Metrics) -> Net::awaitable<void>
        {
            co_await WriteRemaining(Session, Payload, 0, Metrics);
            co_await ReadPeer(Session, Payload, Metrics);
            FillMetrics(Session, Metrics);
        });
    auto& Metrics = Result.Metrics;
    CheckScenarioCompletion(Result);
    EXPECT_TRUE(Metrics.PeerPlaintextOk);
    EXPECT_EQ(Metrics.UpperBytes, PayloadBytes);
    CheckRecordStructure(Metrics);
    CheckRecordPlaintextClosure(Metrics);
    PrintMetrics("Logical64KiB", Metrics);
}

TEST(TlsWriteBatchingTest, RecordBoundary)
{
    const auto Payload = MakePayload(std::byte{0x3c});
    auto Result = RunScenario(
        [&Payload](TlsSession& Session, WriteMetrics& Metrics) -> Net::awaitable<void>
        {
            co_await WriteRemaining(Session, Payload, 0, Metrics);
            co_await ReadPeer(Session, Payload, Metrics);
            FillMetrics(Session, Metrics);
        });
    auto& Metrics = Result.Metrics;
    CheckScenarioCompletion(Result);
    EXPECT_TRUE(Metrics.PeerPlaintextOk);
    EXPECT_EQ(Metrics.UpperBytes, PayloadBytes);
    CheckRecordStructure(Metrics);
    CheckRecordPlaintextClosure(Metrics);
    PrintMetrics("RecordBoundary", Metrics);
}

TEST(TlsWriteBatchingTest, PartialWrite)
{
    const auto Payload = MakePayload(std::byte{0x77});
    auto Result = RunScenario(
        [&Payload](TlsSession& Session, WriteMetrics& Metrics) -> Net::awaitable<void>
        {
            // SetPartialLimit 在 wrapper 层注入短写，不代表 Reliable 的自然短写。
            Metrics.PartialInjected = true;
            Session.Recording().SetPartialLimit(PartialWriteLimit);
            co_await WriteRemaining(Session, Payload, 0, Metrics);
            co_await ReadPeer(Session, Payload, Metrics);
            FillMetrics(Session, Metrics);
        });
    auto& Metrics = Result.Metrics;
    CheckScenarioCompletion(Result);
    EXPECT_TRUE(Metrics.PeerPlaintextOk);
    EXPECT_TRUE(Metrics.PartialInjected);
    EXPECT_EQ(Metrics.UpperBytes, PayloadBytes);
    EXPECT_GT(Metrics.LowerPartials, 0U);
    EXPECT_EQ(Metrics.LowerCompletedBytes, Metrics.LowerCiphertextBytes);
    CheckRecordStructure(Metrics);
    CheckRecordPlaintextClosure(Metrics);
    PrintMetrics("PartialWrite", Metrics);
}
