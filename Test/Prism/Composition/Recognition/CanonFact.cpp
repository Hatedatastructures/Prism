/** @file CanonFact.cpp @brief 直接工厂拒绝的最终关闭与委托移交。 */
#include <gtest/gtest.h>
#include <Prism/Runtime/Recognition/InnerRoute.hpp>
#include <Prism/Composition/Recognition/CandFact.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <TestSupport/Prism/Protocol/Ingress.hpp>
#include <Prism/Protocols/Vmess/ChunkCodec.hpp>
#include <Prism/Protocols/Vless/Ingress.hpp>
#include <Prism/Protocols/Vmess/IngressFac.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Transport/ActOwner.hpp>
#include <Prism/Transport/ReplayIo.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>
#include <TestSupport/Fixtures/RecogWire.hpp>
#include <Prism/Protocols/Vmess/Vmess.hpp>
#include <TestSupport/Fixtures/VmessWire.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <expected>
#include <initializer_list>
#include <string>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Core = Prism::Recognition;
    namespace Composition = Prism::Composition::Recognition;
    /** @brief 包装传输并记录候选工厂测试中的操作。 */
    class ObservedTransport final : public Prism::IoCarrier
    {
    public:
        explicit ObservedTransport(Prism::SharedIoCarrier Inner)
            : Prism::IoCarrier(Inner->Executor()), Inner_(std::move(Inner)),
              Activity_(Prism::IoCarrier::Activity(), Inner_->Activity())
        {
        }

        auto Executor() const
            -> ExecutorType override
        {
            return Inner_->Executor();
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct> override
        {
            return Activity_.Activity();
        }

        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->WriteSome(Buffer, std::move(Handler));
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        auto IsOpen() const
            -> bool override
        {
            return Inner_->IsOpen();
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            ++Cancels;
            return Inner_->Cancel();
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            ++Closes;
            const auto Result = Inner_->Close();
            if (Result)
                Activity_.RequireChildDrain();
            return Result;
        }

        int Cancels{0}, Closes{0};

    private:
        Prism::SharedIoCarrier Inner_;
        Prism::Transport::ActOwner Activity_;
    };

    enum class Reject
    {
        Empty,
        NoMatch,
        Ambiguous,
        Eof,
        Vmess,
        Success,
        DelegateFailure
    };
    /** @brief 组织标准候选工厂的接入及拒绝场景。 */
    class FactoryScenario final
    {
    public:
        explicit FactoryScenario(Reject Mode) : Mode_(Mode)
        {
            auto [ClientValue, ServerValue] = Prism::MakeMemoryPair(Io.get_executor());
            Client_ = std::make_shared<Prism::MemStream>(std::move(ClientValue));
            Observer_ = std::make_shared<ObservedTransport>(
                std::make_shared<Prism::MemStream>(std::move(ServerValue)));
            Prepare();
        }

        auto Run()
            -> Net::awaitable<void>
        {
            std::error_code Error;
            if (Mode_ == Reject::Ambiguous || Mode_ == Reject::Success || Mode_ == Reject::DelegateFailure)
            {
                const std::string Wire = "CONNECT guard.test:443 HTTP/1.1\r\nHost: guard.test:443\r\n\r\n";
                const auto Write = co_await Client_->WriteExact(std::as_bytes(std::span(Wire)));
                Error = Prism::Fault::ToNative(Write.Failure);
            }
            else if (Mode_ == Reject::Eof)
            {
                const std::array<std::byte, 1> Wire{std::byte{'C'}};
                const auto Write = co_await Client_->WriteExact(Wire);
                Error = Prism::Fault::ToNative(Write.Failure);
            }
            else if (Mode_ != Reject::Empty)
            {
                const std::array<std::byte, 64> Wire{};
                const auto Write = co_await Client_->WriteExact(Wire);
                Error = Prism::Fault::ToNative(Write.Failure);
            }
            if (Mode_ != Reject::Success && Mode_ != Reject::DelegateFailure)
                (void)co_await Client_->WriteShutdown();
            auto Bytes =
                std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{64U * 1024U, 64U});
            auto Result = co_await Factory_->Accept(
                Prism::Contract::StreamAcceptInput{Observer_, {}, std::move(Bytes)});
            if (Mode_ == Reject::Success)
            {
                if (!Result)
                {
                    ADD_FAILURE() << "HTTP delegate rejected the literal request with Fault code "
                                  << static_cast<int>(Result.error().Code);
                    co_return;
                }
                EXPECT_EQ(Result->Target.Host, *Prism::Network::ParseHost("guard.test"));
                EXPECT_TRUE(Observer_->IsOpen());
                EXPECT_EQ(Observer_->Closes, 0);
                const auto Transport = Result->Transport();
                const auto Activity = Transport->Activity();
                const auto Closed = Transport->Close();
                EXPECT_TRUE(Closed);
                if (!Closed)
                    co_return;
                const auto Drained = co_await Activity->Drain();
                EXPECT_TRUE(Drained);
                EXPECT_TRUE(Activity->IsRetired());
            }
            else
                EXPECT_FALSE(Result);
            EXPECT_FALSE(Observer_->IsOpen());
            EXPECT_EQ(Observer_->Closes, 1);
            (void)Observer_->Close();
            (void)Client_->Close();
            if (VmessFactory_)
            {
                VmessFactory_->Close();
                const auto Drained = co_await VmessFactory_->Drain();
                EXPECT_TRUE(Drained);
                EXPECT_TRUE(VmessFactory_->IsRetired());
            }
        }

        Net::io_context Io;

    private:
        auto Prepare()
            -> void
        {
            if (Mode_ == Reject::Vmess)
            {
                VmessFactory_ = Prism::Testing::MakeVmessIngress(
                    Prism::Vmess::ServerConfig{},
                    Prism::Testing::VmessIngressResources{{},
                                                          {},
                                                          {},
                                                          Prism::Testing::MakeProtocolIngressUseState(),
                                                          Io.get_executor()},
                    Prism::Vmess::IngressRoute{});
                Factory_ = VmessFactory_;
                return;
            }
            std::vector<std::shared_ptr<const Core::InnerProtocolBinding>> Candidates;
            unsigned int Count = 1U;
            if (Mode_ == Reject::Empty)
            {
                Count = 0U;
            }
            else if (Mode_ == Reject::Ambiguous)
            {
                Count = 2U;
            }
            for (std::size_t Index = 0; Index < Count; ++Index)
            {
                auto Http = Composition::CandFact::MakeHttp(
                    Composition::CandidateOptions{static_cast<std::uint16_t>(Index + 1U), "http"},
                    std::make_shared<Prism::Http11::Binding>(
                        Prism::Http11::PreparedBinding{"canonical-http",
                                                       {},
                                                       Io.get_executor(),
                                                       Mode_ == Reject::DelegateFailure}));
                if (Mode_ == Reject::DelegateFailure)
                    Http.Spec.Prepare = {};
                auto Binding = std::make_shared<Core::InnerProtocolBinding>();
                Binding->Spec = std::move(Http.Spec);
                Binding->Accept = std::move(Http.Accept);
                Candidates.push_back(std::move(Binding));
            }
            Factory_ = Core::MakeInnerProtocolDispatch(std::move(Candidates));
        }

        Reject Mode_;
        std::shared_ptr<Prism::MemStream> Client_;
        std::shared_ptr<ObservedTransport> Observer_;
        std::shared_ptr<Prism::Vmess::IngressFac> VmessFactory_;
        std::shared_ptr<Prism::Contract::StrmFact> Factory_;
    };

    auto CheckRejection(Reject Mode)
        -> void
    {
        FactoryScenario Scenario(Mode);
        Prism::Testing::RunCoro(Scenario.Io,
                                [&Scenario]() -> Net::awaitable<void> { co_await Scenario.Run(); });
    }

    /** @brief 使用给定 UUID 执行一次真实 VLESS 接入并返回完整 typed 结果。 */
    auto AcceptVlessOnce(const std::shared_ptr<Prism::Vless::Ingress>& Factory,
                         Net::any_io_executor Executor, const std::array<std::uint8_t, 16>& Uuid)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        auto [ClientValue, ServerValue] = Prism::MakeMemoryPair(std::move(Executor));
        auto Client = std::make_shared<Prism::MemStream>(std::move(ClientValue));
        auto Inbound = std::make_shared<Prism::MemStream>(std::move(ServerValue));
        const auto Wire = Prism::Testing::RecognitionWire::MakeVless(Uuid);
        const auto Written = co_await Client->WriteExact(std::as_bytes(std::span(Wire)));
        if (Written.Failure.Failed())
        {
            (void)Client->Close();
            co_return std::unexpected(Written.Failure);
        }
        (void)co_await Client->WriteShutdown();
        auto Accepted = co_await Factory->Accept(Prism::Contract::StreamAcceptInput{
            Inbound,
            {},
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{64U * 1024U, 64U}),
            Factory->GenerationUseState()});
        (void)Client->Close();
        co_return std::move(Accepted);
    }

    /** @brief 检查成功 transport 的可见装饰链是否包含候选 Replay 层。 */
    [[nodiscard]] auto ContainsReplayLayer(Prism::SharedIoCarrier Transport) noexcept
        -> bool
    {
        for (auto* Layer = Transport.get(); Layer; Layer = Layer->NextLayer())
        {
            if (dynamic_cast<Prism::Transport::ReplayIo*>(Layer))
                return true;
        }
        return false;
    }

    /** @brief 用真实 MemStream 请求把一个单 UUID VMess 请求发布到 provider 数据面。 */
    auto AcceptVmessOnce(const std::shared_ptr<Prism::Vmess::IngressFac>& Factory, Net::io_context& Io,
                         const std::array<std::uint8_t, 16>& Uuid)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        auto [ClientValue, ServerValue] = Prism::MakeMemoryPair(Io.get_executor());
        auto Client = std::make_shared<Prism::MemStream>(std::move(ClientValue));
        auto Inbound = std::make_shared<Prism::MemStream>(std::move(ServerValue));
        const auto Wire = Prism::Testing::RecognitionWire::MakeVmess(Uuid);
        const auto Written = co_await Client->WriteExact(std::as_bytes(std::span(Wire)));
        EXPECT_TRUE(Written.Failure.Succeeded());
        EXPECT_EQ(Written.Bytes, Wire.size());
        (void)co_await Client->WriteShutdown();
        auto Bytes =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{64U * 1024U, 64U});
        auto Accepted = co_await Factory->Accept(
            Prism::Contract::StreamAcceptInput{Inbound, {}, std::move(Bytes), Factory->GenerationUseState()});
        if (!Accepted)
        {
            (void)Client->Close();
            co_return std::move(Accepted);
        }
        auto Transport = Accepted->Transport();
        EXPECT_TRUE(Transport);
        EXPECT_EQ(Accepted->Target.Host, *Prism::Network::ParseHost("example.com"));
        if (Transport)
        {
            const auto Activity = Transport->Activity();
            EXPECT_TRUE(Transport->Close());
            EXPECT_TRUE(co_await Activity->Drain());
        }
        (void)Client->Close();
        co_return std::move(Accepted);
    }
    /** @brief 持有 VMess 测试账户存储和账户标识。 */
    struct VmessAccountStore final
    {
        std::shared_ptr<Prism::Account::AccountStore> Store;
        std::vector<Prism::AccountId> Ids;
    };

    auto AddVmessAccount(VmessAccountStore& Value, Prism::AccountId Id,
                         const std::array<std::uint8_t, 16>& Uuid)
        -> void
    {
        Prism::Account::UuidBytes Bytes{};
        for (std::size_t Index = 0; Index < Bytes.size(); ++Index)
            Bytes[Index] = static_cast<std::byte>(Uuid[Index]);
        std::vector<Prism::Account::CredentialMaterial> Materials;
        const auto Suffix = std::to_string(Id.Value());
        Materials.push_back({Prism::Account::CredScope{1U}, "vmess-" + Suffix,
                             Prism::Account::Credential::Uuid(Bytes)});
        auto Owned = std::make_shared<const Prism::Account::AcctMat>(
            Prism::Account::AcctMat::CreateRequest{Id, "VMess " + Suffix, std::move(Materials)});
        auto Prepared = Value.Store->PrepareUpsert(
            Prism::Account::AccountDefinition{std::move(Owned), {.Quota = {.MaxConnections = 1}}});
        if (!Prepared || !Value.Store->Commit(*Prepared))
            throw std::runtime_error("VMess multi-account fixture commit failed");
        Value.Ids.push_back(Id);
    }

    auto MakeMultiVmessAccounts(std::initializer_list<std::array<std::uint8_t, 16>> Uuids)
        -> std::shared_ptr<Prism::Testing::ProtocolIngressAccounts>
    {
        auto Accounts = std::make_shared<Prism::Testing::ProtocolIngressAccounts>();
        Accounts->Store = std::make_shared<Prism::Account::AccountStore>();
        Accounts->Generation = Prism::Testing::ProviderPin();
        Accounts->GenerationUseState = Prism::Testing::MakeProtocolIngressUseState();
        Accounts->Publication = std::make_shared<Prism::Runtime::GenPublish>();
        VmessAccountStore Store{Accounts->Store, {}};
        std::uint64_t NextId = 801U;
        for (const auto& Uuid : Uuids)
        {
            AddVmessAccount(Store, Prism::AccountId{NextId++}, Uuid);
        }
        auto View = Accounts->Store->CompileScope(Prism::Account::CredScope{1U});
        if (!View)
            throw std::runtime_error("VMess multi-account scope failed");
        Accounts->Credentials = std::move(*View);
        auto Prepared = Accounts->Publication->Prepare({}, Accounts->Generation, Store.Ids);
        if (!Prepared || !Accounts->Publication->Publish(*Prepared))
            throw std::runtime_error("VMess multi-account publication failed");
        if (!Accounts->Store->RuntimeRegistry()->AttachAdmissionAuthority(Accounts->Publication))
            throw std::runtime_error("VMess multi-account authority failed");
        Accounts->Authenticator = std::make_shared<Prism::Testing::ProviderAuthenticator>(
            Accounts->Store, Accounts->Credentials, Accounts->Publication);
        return Accounts;
    }

    /** @brief 生成一个认证头后紧接单个数据块的 VMess 输入，验证底层预读不会丢失。 */
    auto MakeCoalescedVmessWire(const std::array<std::uint8_t, 16>& Uuid, std::string_view Payload)
        -> std::vector<std::byte>
    {
        Prism::Vmess::Message Message;
        Message.Cmd = Prism::Vmess::CmdTcp;
        Message.Option = static_cast<std::uint8_t>(Prism::Vmess::Option::AuthenticatedLength);
        Message.dst.Type = Prism::Vmess::AddressType::Domain;
        Message.dst.Host = "example.com";
        Message.dst.Port = 443;
        for (std::size_t Index = 0; Index < Message.RequestNonce.size(); ++Index)
        {
            Message.RequestNonce[Index] = static_cast<std::uint8_t>(Index + 1);
            Message.RequestKey[Index] = static_cast<std::uint8_t>(0xA0 + Index);
        }
        Message.RespHeader = 0x42;
        Prism::Vmess::RequestHeader Header;
        Header.Cmd = Message.Cmd;
        Header.opt = Message.Option;
        Header.Target = Message.dst;
        const auto HeaderWire = Prism::Testing::VmessWire::Build(
            Uuid, Header, {Message.RequestNonce, Message.RequestKey, Message.RespHeader, 0});
        if (HeaderWire.empty())
            throw std::runtime_error("VMess coalesced header serialization failed");
        auto Wire = Prism::Testing::RecognitionWire::Bytes(HeaderWire);
        std::vector<std::uint8_t> Plain(Payload.begin(), Payload.end());
        std::vector<std::uint8_t> Sealed(Plain.size() + Prism::Vmess::ChunkEncryptor::Overhead);
        Prism::Vmess::ChunkEncryptor Encryptor(Message.RequestKey, Message.RequestNonce, Message.Option);
        const auto SealedSize = Encryptor.Seal(Plain, Sealed);
        if (SealedSize == 0)
            throw std::runtime_error("VMess coalesced chunk encryption failed");
        Wire.insert(Wire.end(), reinterpret_cast<const std::byte*>(Sealed.data()),
                    reinterpret_cast<const std::byte*>(Sealed.data() + SealedSize));
        return Wire;
    }
    /** @brief 保存合并 VMess 请求时使用的身份和负载。 */
    struct VmessCoalescedRequest final
    {
        std::array<std::uint8_t, 16> Uuid;
        std::string_view Payload;
        const Prism::Recognition::CandidateSpec* Candidate{nullptr};
    };

    /** @brief 认证头和 payload 同批到达时仍必须交付完整 payload。 */
    auto AcceptVmessCoalescedOnce(const std::shared_ptr<Prism::Vmess::IngressFac>& Factory,
                                  Net::io_context& Io, VmessCoalescedRequest Request)
        -> Net::awaitable<bool>
    {
        auto [ClientValue, ServerValue] = Prism::MakeMemoryPair(Io.get_executor());
        auto Client = std::make_shared<Prism::MemStream>(std::move(ClientValue));
        auto Inbound = std::make_shared<Prism::MemStream>(std::move(ServerValue));
        const auto Wire = MakeCoalescedVmessWire(Request.Uuid, Request.Payload);
        const auto Written = co_await Client->WriteExact(Wire);
        EXPECT_TRUE(Written.Failure.Succeeded());
        EXPECT_EQ(Written.Bytes, Wire.size());
        auto Bytes =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{64U * 1024U, 64U});
        std::shared_ptr<const Prism::Contract::PreparedIngress> Prepared;
        if (Request.Candidate)
        {
            Prism::Recognition::PrepareContext Context;
            Context.Candidate = Request.Candidate->Id;
            Context.Snapshot =
                Prism::Recognition::ProbeSnapshot{std::make_shared<const std::vector<std::byte>>(Wire)};
            const auto Result = Request.Candidate->SyncPrepare(Context);
            Prepared = Result.PreparedIngress;
            EXPECT_NE(Prepared, nullptr);
        }
        auto Accepted =
            co_await Factory->Accept(Prism::Contract::StreamAcceptInput{Inbound,
                                                                        {},
                                                                        std::move(Bytes),
                                                                        Factory->GenerationUseState(),
                                                                        std::move(Prepared)});
        EXPECT_TRUE(Accepted);
        if (!Accepted)
        {
            (void)Client->Close();
            co_return false;
        }
        auto Transport = Accepted->Transport();
        std::array<std::byte, 4096> Buffer{};
        std::size_t Offset = 0;
        while (Transport && Offset < Request.Payload.size())
        {
            const auto Read = co_await Transport->ReadSome(
                std::span<std::byte>(Buffer).subspan(Offset, Request.Payload.size() - Offset));
            if (Read.Failure.Failed() || Read.Bytes == 0)
                break;
            Offset += Read.Bytes;
        }
        EXPECT_EQ(Offset, Request.Payload.size());
        EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(Buffer.data()), Offset), Request.Payload);
        if (Transport)
        {
            const auto Activity = Transport->Activity();
            EXPECT_TRUE(Transport->Close());
            EXPECT_TRUE(co_await Activity->Drain());
        }
        (void)Client->Close();
        co_return Offset == Request.Payload.size();
    }

    auto RejectVmessOnce(const std::shared_ptr<Prism::Vmess::IngressFac>& Factory, Net::io_context& Io,
                         std::array<std::uint8_t, 16> Uuid)
        -> Net::awaitable<void>
    {
        Uuid[0] ^= 0xFFU;
        auto Rejected = co_await AcceptVmessOnce(Factory, Io, Uuid);
        EXPECT_FALSE(Rejected);
        if (!Rejected)
            EXPECT_EQ(Rejected.error().Code, Prism::Fault::Code::AuthFailed);
        Factory->Close();
        EXPECT_TRUE(co_await Factory->Drain());
        EXPECT_TRUE(Factory->IsRetired());
    }

    /** @brief 错误 UUID 不污染后续成功接入或 binding 的真实物理退休。 */
    class VlessAuthenticationLifecycleScenario final
    {
    public:
        VlessAuthenticationLifecycleScenario() : UseState_(Prism::Testing::MakeProtocolIngressUseState())
        {
            Configuration_.uuid = GoodUuid_;
            Factory_ = Prism::Testing::MakeVlessIngress(
                Configuration_, Prism::Testing::ProtocolIngressResources{{}, UseState_, Io.get_executor()},
                Prism::Vless::IngressRoute{});
        }

        auto Run()
            -> Net::awaitable<void>
        {
            auto BadUuid = GoodUuid_;
            BadUuid[0] = 99U;
            const auto Rejected = co_await AcceptVlessOnce(Factory_, Io.get_executor(), BadUuid);
            EXPECT_FALSE(Rejected);
            if (!Rejected)
            {
                EXPECT_EQ(Rejected.error().Code, Prism::Fault::Code::AuthFailed);
            }
            EXPECT_EQ(UseState_->Outstanding(), 0U);
            const auto Accepted = co_await AcceptVlessOnce(Factory_, Io.get_executor(), GoodUuid_);
            EXPECT_TRUE(Accepted);
            EXPECT_EQ(UseState_->Outstanding(), 1U);
            Factory_->Close();
            const auto Drained = co_await Factory_->Drain();
            EXPECT_TRUE(Drained);
            EXPECT_TRUE(Factory_->IsRetired());
            EXPECT_EQ(UseState_->Outstanding(), 0U);
        }

        Net::io_context Io;

    private:
        const std::array<std::uint8_t, 16> GoodUuid_{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
        Prism::Vless::ServerConfig Configuration_;
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState_;
        std::shared_ptr<Prism::Vless::Ingress> Factory_;
    };

    TEST(CanonicalFactory, EmptyInnerCandidatesCloseRetainedInbound)
    {
        CheckRejection(Reject::Empty);
    }

    TEST(CanonicalFactory, NoMatchingInnerCandidateClosesRetainedInbound)
    {
        CheckRejection(Reject::NoMatch);
    }

    TEST(CanonicalFactory, AmbiguousInnerCandidatesCloseRetainedInbound)
    {
        CheckRejection(Reject::Ambiguous);
    }

    TEST(CanonicalFactory, InnerEofClosesRetainedInbound)
    {
        CheckRejection(Reject::Eof);
    }

    TEST(CanonicalFactory, VmessStaticFailureClosesRetainedInbound)
    {
        CheckRejection(Reject::Vmess);
    }

    TEST(CanonicalFactory, SuccessfulDelegateKeepsInboundUntilPlaneFinalClose)
    {
        CheckRejection(Reject::Success);
    }

    TEST(CanonicalFactory, RejectingDelegateClosesInboundOnce)
    {
        CheckRejection(Reject::DelegateFailure);
    }

    TEST(CanonicalFactory, AuthenticationFailureDoesNotPoisonLaterAcceptOrRetirement)
    {
        VlessAuthenticationLifecycleScenario Scenario;
        Prism::Testing::RunCoro(Scenario.Io, [&Scenario]() { return Scenario.Run(); });
    }

    TEST(CanonicalFactory, SingleCredentialVmessRejectsWrongUuid)
    {
        Net::io_context Io;
        const auto Uuid = Prism::Testing::RecognitionWire::MakeUuid(82);
        const auto UseState = Prism::Testing::MakeProtocolIngressUseState();
        auto Factory = Prism::Testing::MakeVmessIngress(
            Prism::Vmess::ServerConfig{Uuid},
            Prism::Testing::VmessIngressResources{{}, {}, {}, UseState, Io.get_executor()},
            Prism::Vmess::IngressRoute{});
        Prism::Testing::RunCoro(Io,
                                [&]() -> Net::awaitable<void> { return RejectVmessOnce(Factory, Io, Uuid); });
    }

    TEST(CanonicalFactory, MultiCredentialVmessRetainsReplayAndSelectsSecond)
    {
        Net::io_context Io;
        const auto First = Prism::Testing::RecognitionWire::MakeUuid(91);
        const auto Second = Prism::Testing::RecognitionWire::MakeUuid(101);
        auto Accounts = MakeMultiVmessAccounts({First, Second});
        auto Factory = Prism::Testing::MakeVmessIngress(
            Prism::Vmess::ServerConfig{Second},
            Prism::Testing::VmessIngressResources{{},
                                                  Accounts->Credentials,
                                                  {},
                                                  Accounts->GenerationUseState,
                                                  Io.get_executor(),
                                                  Accounts},
            Prism::Vmess::IngressRoute{});
        Prism::Testing::RunCoro(Io,
                                [&]() -> Net::awaitable<void>
                                {
                                    auto Accepted = co_await AcceptVmessOnce(Factory, Io, Second);
                                    EXPECT_TRUE(Accepted);
                                    if (Accepted)
                                        EXPECT_TRUE(ContainsReplayLayer(Accepted->Transport()));
                                    Factory->Close();
                                    EXPECT_TRUE(co_await Factory->Drain());
                                    EXPECT_TRUE(Factory->IsRetired());
                                });
    }

    TEST(CanonicalFactory, SingleCredentialVmessPreservesCoalescedPayload)
    {
        Net::io_context Io;
        const auto Uuid = Prism::Testing::RecognitionWire::MakeUuid(111);
        const auto UseState = Prism::Testing::MakeProtocolIngressUseState();
        auto Factory = Prism::Testing::MakeVmessIngress(
            Prism::Vmess::ServerConfig{Uuid},
            Prism::Testing::VmessIngressResources{{}, {}, {}, UseState, Io.get_executor()},
            Prism::Vmess::IngressRoute{});
        constexpr std::string_view Payload = "coalesced vmess payload";
        Prism::Testing::RunCoro(Io,
                                [&]() -> Net::awaitable<void>
                                {
                                    EXPECT_TRUE(co_await AcceptVmessCoalescedOnce(
                                        Factory, Io, VmessCoalescedRequest{Uuid, Payload}));
                                    Factory->Close();
                                    EXPECT_TRUE(co_await Factory->Drain());
                                    EXPECT_TRUE(Factory->IsRetired());
                                });
    }

    TEST(CanonicalFactory, PreparedVmessRetainsSecondCredentialAndCoalescedPayload)
    {
        Net::io_context Io;
        const auto First = Prism::Testing::RecognitionWire::MakeUuid(121);
        const auto Second = Prism::Testing::RecognitionWire::MakeUuid(131);
        auto Accounts = MakeMultiVmessAccounts({First, Second});
        auto Owner = Prism::Testing::MakeVmessProviderBinding(
            Prism::Vmess::ServerConfig{Second},
            Prism::Testing::VmessIngressResources{{},
                                                  Accounts->Credentials,
                                                  {},
                                                  Accounts->GenerationUseState,
                                                  Io.get_executor(),
                                                  Accounts});
        auto Factory = Owner->WithIngress({});
        auto Candidate =
            Composition::CandFact::MakeVmess(Composition::CandidateOptions{31}, Owner, {});
        ASSERT_TRUE(Candidate);
        constexpr std::string_view Payload = "prepared vmess payload";
        Prism::Testing::RunCoro(
            Io,
            [&]() -> Net::awaitable<void>
            {
                EXPECT_TRUE(co_await AcceptVmessCoalescedOnce(
                    Factory, Io, VmessCoalescedRequest{Second, Payload, &Candidate->Spec}));
                Factory->Close();
                EXPECT_TRUE(co_await Factory->Drain());
                EXPECT_TRUE(Factory->IsRetired());
            });
    }

    TEST(CanonicalFactory, PreparedVmessFromOtherBindingFallsBackToFreshAuthentication)
    {
        Net::io_context Io;
        const auto Uuid = Prism::Testing::RecognitionWire::MakeUuid(141);
        auto Accounts = MakeMultiVmessAccounts({Uuid});
        const auto Resources = Prism::Testing::VmessIngressResources{
            {}, Accounts->Credentials, {}, Accounts->GenerationUseState, Io.get_executor(), Accounts};
        auto OldOwner = Prism::Testing::MakeVmessProviderBinding(Prism::Vmess::ServerConfig{Uuid}, Resources);
        auto NewOwner = Prism::Testing::MakeVmessProviderBinding(Prism::Vmess::ServerConfig{Uuid}, Resources);
        auto Factory = NewOwner->WithIngress({});
        auto Candidate =
            Composition::CandFact::MakeVmess(Composition::CandidateOptions{32}, OldOwner, {});
        ASSERT_TRUE(Candidate);
        constexpr std::string_view Payload = "binding change payload";
        Prism::Testing::RunCoro(Io,
                                [&]() -> Net::awaitable<void>
                                {
                                    EXPECT_TRUE(co_await AcceptVmessCoalescedOnce(
                                        Factory, Io, VmessCoalescedRequest{Uuid, Payload, &Candidate->Spec}));
                                    Factory->Close();
                                    EXPECT_TRUE(co_await Factory->Drain());
                                    EXPECT_TRUE(Factory->IsRetired());
                                    OldOwner->Close();
                                    EXPECT_TRUE(co_await OldOwner->Drain());
                                });
    }
} // namespace
