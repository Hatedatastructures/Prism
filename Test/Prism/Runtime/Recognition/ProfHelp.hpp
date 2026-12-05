/**
 * @file ProfHelp.hpp
 * @brief BuildTest.cpp 拆分后的模块共享测试夹具与构造辅助。
 */
#pragma once

#include <gtest/gtest.h>

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include <Prism/Runtime/Recognition/Profile.hpp>

namespace
{

    namespace Net = boost::asio;
    namespace rec = Prism::Recognition;

    /** @brief 配置识别配置文件测试中的候选协议。 */
    struct CandidateOptions
    {
        /** @brief 测试候选的标识。 */
        rec::CandidateId Id{rec::InvalidCandidate};
        /** @brief 测试候选的名称。 */
        std::string Name;
        /** @brief 候选声明的协议类型。 */
        Prism::Contract::ProtocolType Protocol{Prism::Contract::ProtocolType::Unknown};
        /** @brief 候选的识别类别。 */
        rec::CandidateKind Kind{rec::CandidateKind::Cleartext};
        /** @brief 候选的优先级。 */
        std::uint16_t Priority{0};
        /** @brief 候选所属的优先层级。 */
        std::uint8_t Tier{0};
    };

    static_assert(std::is_aggregate_v<rec::CandidateSpec>);
    static_assert(!std::is_constructible_v<rec::CandidateSpec, rec::CandidateId,
                                           Prism::Contract::ProtocolType, rec::CandidateKind, std::uint16_t,
                                           rec::InspectFn, rec::PrepareFn, rec::CommitFn>);
    static_assert(!std::is_constructible_v<rec::CandidateSpec, rec::CandidateId, std::string,
                                           Prism::Contract::ProtocolType, rec::CandidateKind, std::uint16_t,
                                           rec::InspectFn, rec::PrepareFn, rec::CommitFn>);

    /**
     * @brief 构造总是结构匹配并接受输入传输的测试候选。
     * @param Options 候选标识、协议及优先级选项。
     * @return 配置后的候选；Opaque 类型额外提供准备回调。
     */
    auto MakeCandidate(CandidateOptions Options)
        -> rec::CandidateSpec
    {
        rec::CandidateSpec Candidate;
        Candidate.Id = Options.Id;
        Candidate.Name = std::move(Options.Name);
        Candidate.Protocol = Options.Protocol;
        Candidate.Kind = Options.Kind;
        Candidate.Priority = Options.Priority;
        Candidate.Tier = Options.Tier;
        Candidate.MinimumBytes = 1;
        Candidate.Inspect = [](const rec::ProbeSnapshot&) -> rec::MatchState
        { return rec::MatchState::Structural; };
        Candidate.Commit = [](rec::CommitContext Context) -> Net::awaitable<rec::CommitResult>
        {
            rec::CommitResult Result;
            Result.Candidate = Context.Candidate;
            Result.Status = rec::RecognitionStatus::Accepted;
            Result.Transport = std::move(Context.Inbound);
            co_return Result;
        };
        if (Options.Kind == rec::CandidateKind::Opaque)
        {
            Candidate.Prepare = [](rec::PrepareContext Context) -> Net::awaitable<rec::PrepareResult>
            {
                rec::PrepareResult Result;
                Result.Candidate = Context.Candidate;
                Result.Status = rec::RecognitionStatus::Accepted;
                co_return Result;
            };
        }
        return Candidate;
    }

    /**
     * @brief 用默认类别和优先级构造测试候选。
     * @param Id 候选标识。
     * @param Name 按值接收的候选名称。
     * @param Protocol 候选声明的协议类型。
     * @return 返回构造出的候选规格。
     */
    auto MakeCandidate(rec::CandidateId Id, std::string Name, Prism::Contract::ProtocolType Protocol)
        -> rec::CandidateSpec
    {
        return MakeCandidate(CandidateOptions{Id, std::move(Name), Protocol});
    }

    /**
     * @brief 构造测试路由绑定。
     * @param Pattern 按值接收的路由匹配模式。
     * @param Candidate 路由对应的候选标识。
     * @return 返回构造出的路由绑定。
     */
    auto MakeRoute(std::string Pattern, rec::CandidateId Candidate)
        -> rec::RouteBinding
    {
        rec::RouteBinding Route;
        Route.Pattern = std::move(Pattern);
        Route.Candidate = Candidate;
        return Route;
    }

    /**
     * @brief 编译测试识别配置。
     * @param Spec 按值接收的识别配置。
     * @return 成功返回不可变配置，校验或索引构造失败时返回配置错误；未捕获异常继续传播。
     */
    auto Compile(rec::ProfileSpec Spec)
    {
        return rec::Profile::Compile(std::move(Spec));
    }

} // namespace
