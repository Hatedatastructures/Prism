/** @file AnytlsRet.cpp @brief AnyTLS provider catalog 物理退役回执。 */
#include <Prism/Composition/Provider/BoundCat.hpp>
#include <Prism/Composition/Provider/ProvCat.hpp>
#include <Prism/Composition/Recognition/CandFact.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Anytls/Binding.hpp>

#include <boost/asio/co_spawn.hpp>
#include <gtest/gtest.h>

#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <TestSupport/Fixtures/StreamFact.hpp>
#include <utility>
#include <variant>

#include "CatFix.hpp"

namespace
{
    namespace P = Prism::Composition::Provider;
    namespace R = Prism::Composition::Recognition;
    /** @brief 模拟可以重试关闭的载体目录所有者。 */
    class RetryableCarrierOwner final : public Prism::Contract::CarrCatOwn
    {
    public:
        auto Close() noexcept
            -> void override
        {
            Closed_ = true;
        }

        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            ++DrainCalls_;
            if (!Closed_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            if (DrainCalls_ == 1U)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            }
            Retired_ = true;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_;
        }

        [[nodiscard]] auto DrainCalls() const noexcept
            -> std::size_t
        {
            return DrainCalls_;
        }

    private:
        std::size_t DrainCalls_{0U};
        bool Closed_{false};
        bool Retired_{false};
    };
    /** @brief 模拟保留关闭状态后最终退休的载体目录所有者。 */
    class DurableThenRetiredCarrierOwner final : public Prism::Contract::CarrCatOwn
    {
    public:
        auto Close() noexcept
            -> void override
        {
            Closed_ = true;
        }

        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            ++DrainCalls_;
            if (!Closed_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            if (DrainCalls_ == 1U)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            }
            Retired_ = true;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_;
        }

        [[nodiscard]] auto DrainCalls() const noexcept
            -> std::size_t
        {
            return DrainCalls_;
        }

    private:
        std::size_t DrainCalls_{0U};
        bool Closed_{false};
        bool Retired_{false};
    };

    auto RunCarrierDrain(boost::asio::io_context& Io, const std::shared_ptr<P::BoundCat>& Providers)
        -> std::expected<void, Prism::Fault::Failure>
    {
        std::exception_ptr Exception;
        std::optional<std::expected<void, Prism::Fault::Failure>> Result;
        boost::asio::co_spawn(
            Io, Providers->Drain(),
            [&Exception, &Result](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Value)
            {
                Exception = std::move(Error);
                if (!Exception)
                    Result.emplace(std::move(Value));
            });
        Io.run();
        EXPECT_FALSE(Exception);
        EXPECT_TRUE(Result.has_value());
        if (!Result)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        return std::move(*Result);
    }

    TEST(AnytlsProviderRetirement, CatalogReportsOwnerRetiredAfterDrain)
    {
        ProviderTesting::CatFix Fixture;
        auto Input = Fixture.Input("anytls-instance");
        Input.Instances.front().Protocol.Name = "anytls";
        Input.Instances.front().Protocol.Builtin = "anytls";
        auto Services = Fixture.Services();
        Services.Streams.Egress = Prism::Testing::UnavailableEgress();

        auto Prepared = P::ProvCat::Prepare(std::move(Input), std::move(Services));
        ASSERT_TRUE(Prepared);
        auto Frozen = Prepared->Freeze();
        ASSERT_TRUE(Frozen);
        auto Bound = Frozen->Bind({});
        ASSERT_TRUE(Bound);
        const auto* Entry = Bound->Find("anytls-instance");
        ASSERT_NE(Entry, nullptr);
        const auto Owner = std::get<std::shared_ptr<const Prism::Anytls::Binding>>(Entry->Owner);
        ASSERT_NE(Owner, nullptr);
        R::ProviderCandidateInputs CandidateInputs{*Entry, {}};
        auto Candidate = R::CandFact::MakeConfiguredProvider(
            R::CandidateOptions{.Id = 1U, .Name = "anytls-instance", .BindingId = "anytls-instance"},
            CandidateInputs);
        ASSERT_TRUE(Candidate);
        ASSERT_TRUE(Candidate->Accept);
        EXPECT_EQ(Candidate->Spec.Protocol, Prism::Contract::ProtocolType::AnyTls);

        auto Projection = Owner->BeginProjection();
        ASSERT_TRUE(Projection);
        EXPECT_EQ(Projection->Options().Configuration.Password, "provider-password");

        const auto BeforeDrain = Bound->PhysicalRetirement();
        ASSERT_EQ(BeforeDrain.Owners.size(), 1U);
        EXPECT_EQ(BeforeDrain.Owners.front().State, P::PhysicalRetirementState::Active);
        EXPECT_FALSE(BeforeDrain.Complete());

        Bound->Close();
        EXPECT_FALSE(Owner->BeginProjection());
        const auto RejectedCandidate = R::CandFact::MakeConfiguredProvider(
            R::CandidateOptions{.Id = 2U, .Name = "anytls-instance", .BindingId = "anytls-instance"},
            CandidateInputs);
        EXPECT_FALSE(RejectedCandidate);
        std::exception_ptr FirstException;
        std::expected<void, Prism::Fault::Failure> FirstDrainResult;
        boost::asio::co_spawn(Fixture.Io, Bound->Drain(),
                              [&FirstException, &FirstDrainResult](
                                  std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
                              {
                                  FirstException = std::move(Error);
                                  if (!FirstException)
                                      FirstDrainResult = std::move(Result);
                              });
        Fixture.Io.run();
        ASSERT_FALSE(FirstException);
        ASSERT_FALSE(FirstDrainResult);
        EXPECT_EQ(FirstDrainResult.error().Code, Prism::Fault::Code::Blocked);
        EXPECT_FALSE(Bound->DrainFailure());
        EXPECT_FALSE(Bound->PhysicalRetirement().Complete());
        EXPECT_FALSE(Owner->IsRetired());
        EXPECT_EQ(Projection->Options().Configuration.Password, "provider-password");
        Projection.reset();

        std::exception_ptr Exception;
        std::expected<void, Prism::Fault::Failure> DrainResult;
        Fixture.Io.restart();
        boost::asio::co_spawn(Fixture.Io, Bound->Drain(),
                              [&Exception, &DrainResult](std::exception_ptr Error,
                                                         std::expected<void, Prism::Fault::Failure> Result)
                              {
                                  Exception = std::move(Error);
                                  if (!Exception)
                                      DrainResult = std::move(Result);
                              });
        Fixture.Io.run();

        ASSERT_FALSE(Exception);
        ASSERT_TRUE(DrainResult);
        EXPECT_TRUE(Owner->IsRetired());
        EXPECT_FALSE(Owner->BeginProjection());
        const auto AfterDrain = Bound->PhysicalRetirement();
        ASSERT_EQ(AfterDrain.Owners.size(), 1U);
        EXPECT_EQ(AfterDrain.Owners.front().State, P::PhysicalRetirementState::Retired);
        EXPECT_TRUE(AfterDrain.Complete());
        // 派生候选由 generation 的 CandidateStore 单独拥有，可在 binding 回执后仍存活。
        EXPECT_TRUE(Candidate->Accept);
    }

    TEST(ProviderCatalogRetirement, RetriesCarrierWouldBlockWithoutPersistingFailure)
    {
        boost::asio::io_context Io;
        auto Providers = std::make_shared<P::BoundCat>();
        auto Owner = std::make_shared<RetryableCarrierOwner>();
        ASSERT_TRUE(Providers->AdoptCarrierOwner("retryable", Owner));
        const std::weak_ptr<RetryableCarrierOwner> RetainedOwner = Owner;
        Owner.reset();

        const auto First = RunCarrierDrain(Io, Providers);
        ASSERT_FALSE(First);
        EXPECT_EQ(First.error().Code, Prism::Fault::Code::WouldBlock);
        EXPECT_FALSE(Providers->DrainFailure());
        EXPECT_FALSE(Providers->PhysicalRetirement().Complete());

        Io.restart();
        const auto Second = RunCarrierDrain(Io, Providers);
        ASSERT_TRUE(Second);
        EXPECT_FALSE(Providers->DrainFailure());
        EXPECT_TRUE(Providers->PhysicalRetirement().Complete());
        EXPECT_TRUE(RetainedOwner.expired());
    }

    TEST(ProviderCatalogRetirement, KeepsDurableCarrierFailureAfterPhysicalRetirement)
    {
        boost::asio::io_context Io;
        auto Providers = std::make_shared<P::BoundCat>();
        auto Owner = std::make_shared<DurableThenRetiredCarrierOwner>();
        ASSERT_TRUE(Providers->AdoptCarrierOwner("durable", Owner));
        const std::weak_ptr<DurableThenRetiredCarrierOwner> RetainedOwner = Owner;
        Owner.reset();

        const auto First = RunCarrierDrain(Io, Providers);
        ASSERT_FALSE(First);
        EXPECT_EQ(First.error().Code, Prism::Fault::Code::IoError);
        ASSERT_TRUE(Providers->DrainFailure());
        EXPECT_EQ(Providers->DrainFailure()->Code, Prism::Fault::Code::IoError);
        EXPECT_FALSE(Providers->PhysicalRetirement().Complete());

        Io.restart();
        const auto Second = RunCarrierDrain(Io, Providers);
        ASSERT_FALSE(Second);
        EXPECT_EQ(Second.error().Code, Prism::Fault::Code::IoError);
        EXPECT_TRUE(Providers->PhysicalRetirement().Complete());
        EXPECT_TRUE(RetainedOwner.expired());
    }
} // namespace
