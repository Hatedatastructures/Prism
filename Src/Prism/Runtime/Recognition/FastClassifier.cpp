/**
 * @file FastClassifier.cpp
 * @brief L1 驻留零分配纳秒级同步协议分类器与 SIMD/SWAR 门控实现。
 */

#include <Prism/Runtime/Recognition/FastClassifier.hpp>
#include <Prism/Runtime/Recognition/Profile/Profile.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

#if defined(__AVX2__)
#include <immintrin.h>
#elif defined(__SSE2__) || defined(_M_X64) || defined(_M_AMD64)
#include <emmintrin.h>
#endif

namespace Prism::Recognition
{
    namespace
    {
        /** @brief 按小端字面量拼装 4 字节前缀。 */
        [[nodiscard]] constexpr auto Pack4(const char C0, const char C1, const char C2,
            const char C3) noexcept
            -> std::uint32_t
        {
            return static_cast<std::uint32_t>(static_cast<unsigned char>(C0)) |
                (static_cast<std::uint32_t>(static_cast<unsigned char>(C1)) << 8U) |
                (static_cast<std::uint32_t>(static_cast<unsigned char>(C2)) << 16U) |
                (static_cast<std::uint32_t>(static_cast<unsigned char>(C3)) << 24U);
        }

        /** @brief 按小端读取 4 字节无符号整数。 */
        [[nodiscard]] auto LoadU32Le(const std::byte* Ptr) noexcept
            -> std::uint32_t
        {
            std::uint32_t Value = 0;
            std::memcpy(&Value, Ptr, sizeof(Value));
            return Value;
        }

        /** @brief 校验字节是否为小写十六进制 ASCII 字符。 */
        [[nodiscard]] auto IsLowerHexByte(const std::uint8_t Byte) noexcept
            -> bool
        {
            return (Byte >= static_cast<std::uint8_t>('0') && Byte <= static_cast<std::uint8_t>('9')) ||
                (Byte >= static_cast<std::uint8_t>('a') && Byte <= static_cast<std::uint8_t>('f'));
        }

        /** @brief 校验一段字节是否全部为小写十六进制字符。 */
        [[nodiscard]] auto IsAllLowerHex(const std::uint8_t* Data, const std::size_t Length) noexcept
            -> bool
        {
            std::size_t Index = 0;
#if defined(__AVX2__)
            if (Length >= 32U)
            {
                const __m256i Bias = _mm256_set1_epi8(static_cast<char>(0x80));
                const __m256i LoDigit = _mm256_set1_epi8(static_cast<char>('0' - 1 - 0x80));
                const __m256i HiDigit = _mm256_set1_epi8(static_cast<char>('9' + 1 - 0x80));
                const __m256i LoHex = _mm256_set1_epi8(static_cast<char>('a' - 1 - 0x80));
                const __m256i HiHex = _mm256_set1_epi8(static_cast<char>('f' + 1 - 0x80));
                while (Index + 32U <= Length)
                {
                    const __m256i Chunk =
                        _mm256_loadu_si256(reinterpret_cast<const __m256i*>(Data + Index));
                    const __m256i Shifted = _mm256_xor_si256(Chunk, Bias);
                    const __m256i IsDigit = _mm256_and_si256(_mm256_cmpgt_epi8(Shifted, LoDigit),
                        _mm256_cmpgt_epi8(HiDigit, Shifted));
                    const __m256i IsHex = _mm256_and_si256(_mm256_cmpgt_epi8(Shifted, LoHex),
                        _mm256_cmpgt_epi8(HiHex, Shifted));
                    const __m256i Valid = _mm256_or_si256(IsDigit, IsHex);
                    if (_mm256_movemask_epi8(Valid) != -1)
                    {
                        return false;
                    }
                    Index += 32U;
                }
            }
#endif
#if defined(__SSE2__) || defined(_M_X64) || defined(_M_AMD64)
            if (Length - Index >= 16U)
            {
                const __m128i Bias = _mm_set1_epi8(static_cast<char>(0x80));
                const __m128i LoDigit = _mm_set1_epi8(static_cast<char>('0' - 1 - 0x80));
                const __m128i HiDigit = _mm_set1_epi8(static_cast<char>('9' + 1 - 0x80));
                const __m128i LoHex = _mm_set1_epi8(static_cast<char>('a' - 1 - 0x80));
                const __m128i HiHex = _mm_set1_epi8(static_cast<char>('f' + 1 - 0x80));
                while (Index + 16U <= Length)
                {
                    const __m128i Chunk =
                        _mm_loadu_si128(reinterpret_cast<const __m128i*>(Data + Index));
                    const __m128i Shifted = _mm_xor_si128(Chunk, Bias);
                    const __m128i IsDigit =
                        _mm_and_si128(_mm_cmpgt_epi8(Shifted, LoDigit), _mm_cmpgt_epi8(HiDigit, Shifted));
                    const __m128i IsHex =
                        _mm_and_si128(_mm_cmpgt_epi8(Shifted, LoHex), _mm_cmpgt_epi8(HiHex, Shifted));
                    const __m128i Valid = _mm_or_si128(IsDigit, IsHex);
                    if (_mm_movemask_epi8(Valid) != 0xFFFF)
                    {
                        return false;
                    }
                    Index += 16U;
                }
            }
#endif
            while (Index < Length)
            {
                if (!IsLowerHexByte(Data[Index]))
                {
                    return false;
                }
                ++Index;
            }
            return true;
        }

        /** @brief 校验短前缀是否匹配指定 HTTP 方法字面量。 */
        [[nodiscard]] auto MatchesMethodPrefix(const std::span<const std::byte> Data,
            const std::string_view MethodWithSpace) noexcept
            -> MatchState
        {
            const auto CompareLen = (std::min)(Data.size(), MethodWithSpace.size());
            if (std::memcmp(Data.data(), MethodWithSpace.data(), CompareLen) != 0)
            {
                return MatchState::Rejected;
            }
            if (Data.size() < MethodWithSpace.size())
            {
                return MatchState::NeedMore;
            }
            return MatchState::Structural;
        }

        /** @brief 零开销标量记录（不含 shared_ptr，避免栈数组构造/析构开销）。 */
        struct StackAcceptedMeta final
        {
            CandidateId Id;
            std::uint16_t Priority;
            std::uint8_t Flags;
            std::int8_t StateIndex;
        };

        /** @brief 仅在极少数候选携带 PreparedState 时按需写入的轻量槽位。 */
        struct PreparedPayloadSlot final
        {
            std::shared_ptr<const void> PreparedState;
            std::shared_ptr<const Prism::Contract::PreparedIngress> PreparedIngress;
        };

        /** @brief 候选是否属于仅靠明文结构判定、无独立认证准备的类别。 */
        [[nodiscard]] auto IsStructuralOnlyCleartextFlags(const std::uint8_t Flags) noexcept
            -> bool
        {
            constexpr std::uint8_t CleartextMask = 1U << 0U;
            constexpr std::uint8_t HasPrepareMask = 1U << 4U;
            return (Flags & CleartextMask) != 0U && (Flags & HasPrepareMask) == 0U;
        }

        /** @brief 候选是否属于已完成密文认证的不透明类别。 */
        [[nodiscard]] auto IsAuthenticatedOpaqueFlags(const std::uint8_t Flags) noexcept
            -> bool
        {
            constexpr std::uint8_t OpaqueMask = 1U << 1U;
            constexpr std::uint8_t RequiresAuthMask = 1U << 3U;
            constexpr std::uint8_t HasPrepareMask = 1U << 4U;
            return (Flags & OpaqueMask) != 0U && (Flags & RequiresAuthMask) != 0U &&
                (Flags & HasPrepareMask) != 0U;
        }

        /** @brief 按 TrialPick::SelectWinner 语义在标量栈数组上选择唯一胜出候选。 */
        [[nodiscard]] auto SelectWinnerStack(const StackAcceptedMeta* Accepted,
            const std::size_t Count, bool& Ambiguous) noexcept
            -> const StackAcceptedMeta*
        {
            Ambiguous = false;
            if (Count == 0U)
            {
                return nullptr;
            }
            if (Count == 1U)
            {
                return &Accepted[0];
            }
            // 密码学证据支配规则（CE-32）：已通过密文认证的不透明候选优先于仅靠明文形状通过的未认证候选。
            bool HasAuthenticatedOpaque = false;
            for (std::size_t Index = 0; Index < Count; ++Index)
            {
                if (IsAuthenticatedOpaqueFlags(Accepted[Index].Flags))
                {
                    HasAuthenticatedOpaque = true;
                    break;
                }
            }
            const StackAcceptedMeta* Best = nullptr;
            for (std::size_t Index = 0; Index < Count; ++Index)
            {
                if (HasAuthenticatedOpaque && IsStructuralOnlyCleartextFlags(Accepted[Index].Flags))
                {
                    continue;
                }
                if (Best == nullptr || Accepted[Index].Priority > Best->Priority)
                {
                    Best = &Accepted[Index];
                }
            }
            if (Best == nullptr)
            {
                return nullptr;
            }
            const auto BestPriority = Best->Priority;
            std::size_t TopCount = 0;
            for (std::size_t Index = 0; Index < Count; ++Index)
            {
                if (HasAuthenticatedOpaque && IsStructuralOnlyCleartextFlags(Accepted[Index].Flags))
                {
                    continue;
                }
                if (Accepted[Index].Priority == BestPriority)
                {
                    ++TopCount;
                }
            }
            if (TopCount == 1U)
            {
                return Best;
            }
            const StackAcceptedMeta* AuthenticatedOpaque = nullptr;
            for (std::size_t Index = 0; Index < Count; ++Index)
            {
                const auto& Entry = Accepted[Index];
                if (HasAuthenticatedOpaque && IsStructuralOnlyCleartextFlags(Entry.Flags))
                {
                    continue;
                }
                if (Entry.Priority != BestPriority)
                {
                    continue;
                }
                if (IsAuthenticatedOpaqueFlags(Entry.Flags))
                {
                    if (AuthenticatedOpaque != nullptr)
                    {
                        Ambiguous = true;
                        return Best;
                    }
                    AuthenticatedOpaque = &Entry;
                    continue;
                }
                if (!IsStructuralOnlyCleartextFlags(Entry.Flags))
                {
                    Ambiguous = true;
                    return Best;
                }
            }
            if (AuthenticatedOpaque != nullptr)
            {
                return AuthenticatedOpaque;
            }
            Ambiguous = true;
            return Best;
        }
    } // namespace

    auto MatchHttpPrefixFast(const std::span<const std::byte> Data) noexcept
        -> MatchState
    {
        if (Data.empty())
        {
            return MatchState::NeedMore;
        }
        const auto First = static_cast<unsigned char>(std::to_integer<std::uint8_t>(Data[0]));
        if (Data.size() >= 4U)
        {
            const auto Word = LoadU32Le(Data.data());
            switch (Word)
            {
            case Pack4('G', 'E', 'T', ' '):
            case Pack4('P', 'U', 'T', ' '):
                return MatchState::Structural;
            case Pack4('P', 'O', 'S', 'T'):
                return MatchesMethodPrefix(Data, "POST ");
            case Pack4('H', 'E', 'A', 'D'):
                return MatchesMethodPrefix(Data, "HEAD ");
            case Pack4('C', 'O', 'N', 'N'):
                return MatchesMethodPrefix(Data, "CONNECT ");
            case Pack4('D', 'E', 'L', 'E'):
                return MatchesMethodPrefix(Data, "DELETE ");
            case Pack4('O', 'P', 'T', 'I'):
                return MatchesMethodPrefix(Data, "OPTIONS ");
            case Pack4('T', 'R', 'A', 'C'):
                return MatchesMethodPrefix(Data, "TRACE ");
            case Pack4('P', 'A', 'T', 'C'):
                return MatchesMethodPrefix(Data, "PATCH ");
            case Pack4('P', 'R', 'I', ' '):
                return MatchesMethodPrefix(Data, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
            default:
                return MatchState::Rejected;
            }
        }
        switch (First)
        {
        case 'G':
            return MatchesMethodPrefix(Data, "GET ");
        case 'P':
            if (MatchesMethodPrefix(Data, "POST ") != MatchState::Rejected ||
                MatchesMethodPrefix(Data, "PUT ") != MatchState::Rejected ||
                MatchesMethodPrefix(Data, "PATCH ") != MatchState::Rejected ||
                MatchesMethodPrefix(Data, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") != MatchState::Rejected)
            {
                return MatchState::NeedMore;
            }
            return MatchState::Rejected;
        case 'H':
            return MatchesMethodPrefix(Data, "HEAD ");
        case 'C':
            return MatchesMethodPrefix(Data, "CONNECT ");
        case 'D':
            return MatchesMethodPrefix(Data, "DELETE ");
        case 'O':
            return MatchesMethodPrefix(Data, "OPTIONS ");
        case 'T':
            return MatchesMethodPrefix(Data, "TRACE ");
        default:
            return MatchState::Rejected;
        }
    }

    auto MatchSocks5GreetingFast(const std::span<const std::byte> Data) noexcept
        -> MatchState
    {
        if (Data.empty())
        {
            return MatchState::NeedMore;
        }
        if (std::to_integer<std::uint8_t>(Data[0]) != 0x05U)
        {
            return MatchState::Rejected;
        }
        if (Data.size() < 2U)
        {
            return MatchState::NeedMore;
        }
        const auto MethodCount = static_cast<std::size_t>(std::to_integer<std::uint8_t>(Data[1]));
        if (MethodCount == 0U)
        {
            return MatchState::Rejected;
        }
        if (Data.size() < 2U + MethodCount)
        {
            return MatchState::NeedMore;
        }
        return MatchState::Structural;
    }

    auto MatchTrojanHex56CrLfFast(const std::span<const std::byte> Data) noexcept
        -> MatchState
    {
        constexpr std::size_t CredentialBytes = 56U;
        constexpr std::size_t HeaderBytes = 58U;
        if (Data.empty())
        {
            return MatchState::NeedMore;
        }
        const auto* Raw = reinterpret_cast<const std::uint8_t*>(Data.data());
        if (Data.size() >= HeaderBytes)
        {
            // 先查偏移 56..57 的 CRLF，1 次比较即可以 65535/65536 概率排除随机高熵流量。
            if (Raw[56] != static_cast<std::uint8_t>('\r') ||
                Raw[57] != static_cast<std::uint8_t>('\n'))
            {
                return MatchState::Rejected;
            }
            if (!IsAllLowerHex(Raw, CredentialBytes))
            {
                return MatchState::Rejected;
            }
            return MatchState::Structural;
        }
        const auto HexPrefix = (std::min)(Data.size(), CredentialBytes);
        if (!IsAllLowerHex(Raw, HexPrefix))
        {
            return MatchState::Rejected;
        }
        if (Data.size() == 57U && Raw[56] != static_cast<std::uint8_t>('\r'))
        {
            return MatchState::Rejected;
        }
        return MatchState::NeedMore;
    }

    auto MatchTlsRecordFast(const std::span<const std::byte> Data) noexcept
        -> MatchState
    {
        if (Data.empty())
        {
            return MatchState::NeedMore;
        }
        const auto* Raw = reinterpret_cast<const std::uint8_t*>(Data.data());
        if (Raw[0] != 0x16U)
        {
            return MatchState::Rejected;
        }
        if (Data.size() < 2U)
        {
            return MatchState::NeedMore;
        }
        if (Raw[1] != 0x03U)
        {
            return MatchState::Rejected;
        }
        if (Data.size() < TlsRecordHeaderSize)
        {
            return MatchState::NeedMore;
        }
        const auto PayloadLen =
            (static_cast<std::size_t>(Raw[3]) << 8U) | static_cast<std::size_t>(Raw[4]);
        if (PayloadLen == 0U || PayloadLen > MaxTlsRecordPayload)
        {
            return MatchState::Rejected;
        }
        if (Data.size() >= 6U && Raw[5] != 0x01U)
        {
            return MatchState::Rejected;
        }
        return MatchState::Structural;
    }

    auto FastClassifier::Compile(const RecognitionMode Mode,
        const std::span<const CandidateSpec> Candidates, const bool HasRoutes) noexcept
        -> void
    {
        Mode_ = Mode;
        HasRoutes_ = HasRoutes;
        CandidateCount_ = 0;
        MinOpaqueBytes_ = 0;
        TlsSlotMask_ = 0;
        OpaqueSlotMask_ = 0;
        HasTls_ = false;
        FirstByteSlotMask_.fill(0);
        SlotById_.fill(255U);
        PriorityBySlot_.fill(0);
        MinBytesBySlot_.fill(1);
        FlagsBySlot_.fill(0);

        for (const auto& Spec : Candidates)
        {
            const auto Id = static_cast<std::size_t>(Spec.Id);
            if (Id >= CandidateBitmap::Capacity || CandidateCount_ >= CandidateBitmap::Capacity)
            {
                continue;
            }
            const auto Slot = CandidateCount_++;
            OrderedIds_[Slot] = Spec.Id;
            SlotById_[Id] = Slot;
            PriorityBySlot_[Slot] = Spec.Priority;
            MinBytesBySlot_[Slot] = static_cast<std::uint32_t>((std::max)(std::size_t{1}, Spec.MinimumBytes));

            std::uint8_t Flags = 0;
            const bool IsTls = Spec.Kind == CandidateKind::TlsCarrier ||
                Spec.Protocol == Prism::Contract::ProtocolType::Tls;
            if (Spec.Kind == CandidateKind::Cleartext)
            {
                Flags |= FlagCleartext;
            }
            else if (Spec.Kind == CandidateKind::Opaque)
            {
                Flags |= FlagOpaque;
                if (Slot < 64U)
                {
                    OpaqueSlotMask_ |= (std::uint64_t{1} << Slot);
                }
                const auto MinBytes = MinBytesBySlot_[Slot];
                if (MinOpaqueBytes_ == 0U || MinBytes < MinOpaqueBytes_)
                {
                    MinOpaqueBytes_ = MinBytes;
                }
            }
            else if (IsTls)
            {
                Flags |= FlagTlsCarrier;
                HasTls_ = true;
                if (Slot < 64U)
                {
                    TlsSlotMask_ |= (std::uint64_t{1} << Slot);
                }
            }
            if (Spec.RequiresAuthentication)
            {
                Flags |= FlagRequiresAuth;
            }
            if (static_cast<bool>(Spec.Prepare))
            {
                Flags |= FlagHasPrepare;
            }
            if (static_cast<bool>(Spec.SyncPrepare))
            {
                Flags |= FlagHasSyncPrepare;
            }
            if (Spec.InspectSatisfiesPrepare)
            {
                Flags |= FlagInspectSatisfiesPrepare;
            }
            FlagsBySlot_[Slot] = Flags;

            if (Slot < 64U)
            {
                const auto Bit = std::uint64_t{1} << Slot;
                const bool ImplicitTlsByte = Spec.FirstBytes.empty() && IsTls;
                if (Spec.Fallback || (Spec.FirstBytes.empty() && !ImplicitTlsByte))
                {
                    for (auto& Entry : FirstByteSlotMask_)
                    {
                        Entry |= Bit;
                    }
                }
                if (ImplicitTlsByte)
                {
                    FirstByteSlotMask_[0x16U] |= Bit;
                }
                for (const auto Byte : Spec.FirstBytes)
                {
                    FirstByteSlotMask_[Byte] |= Bit;
                }
            }
        }
        Compiled_ = CandidateCount_ > 0U;
    }

    auto FastClassifier::ClassifySync(const Profile& ProfileRef,
        const std::span<const std::byte> Data) const noexcept
        -> FastVerdict
    {
        FastVerdict Verdict;
        if (!Compiled_ || Data.empty())
        {
            Verdict.Decision = FastDecision::NeedMore;
            Verdict.RequiredBytes = 1U;
            return Verdict;
        }
        if (CandidateCount_ > 64U)
        {
            Verdict.Decision = FastDecision::FallbackToAsync;
            return Verdict;
        }

        const auto FirstByte = std::to_integer<std::uint8_t>(Data.front());
        std::uint64_t ActiveMask = FirstByteSlotMask_[FirstByte];
        if (ActiveMask == 0U)
        {
            Verdict.Decision = FastDecision::NoMatch;
            return Verdict;
        }

        const auto Specs = ProfileRef.CandidateSpecs();
        const auto MaxProbe = ProfileRef.Budget().MaxProbeBytes;
        const auto MaxCrypto = ProfileRef.Budget().MaxCryptoTrials;

        // Tier 2: 首字节为 0x16 且存在激活的 TLS 候选时，单遍零拷贝解析 ClientHello 与 O(1) SNI 路由。
        if (FirstByte == 0x16U && (ActiveMask & TlsSlotMask_) != 0U)
        {
            const auto RawBytes = std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(Data.data()), Data.size());
            const auto HelloStatus = ParseClientHelloView(RawBytes, Verdict.ClientHello);
            if (HelloStatus == Error::None)
            {
                Verdict.HasClientHello = true;
                if (HasRoutes_)
                {
                    const auto Routed = ProfileRef.LookupRoute(Verdict.ClientHello.ServerName);
                    if (Routed)
                    {
                        const auto RoutedId = static_cast<std::size_t>(*Routed);
                        if (RoutedId >= SlotById_.size() || SlotById_[RoutedId] >= 64U)
                        {
                            Verdict.Decision = FastDecision::NoMatch;
                            return Verdict;
                        }
                        ActiveMask &= (std::uint64_t{1} << SlotById_[RoutedId]);
                        if (ActiveMask == 0U)
                        {
                            Verdict.Decision = FastDecision::NoMatch;
                            return Verdict;
                        }
                    }
                }
            }
            else if (HelloStatus == Error::NeedMore)
            {
                if (HasRoutes_)
                {
                    if (Data.size() >= MaxProbe)
                    {
                        Verdict.Decision = FastDecision::BudgetExceeded;
                        return Verdict;
                    }
                    Verdict.Decision = FastDecision::NeedMore;
                    Verdict.RequiredBytes =
                        (std::min)(MaxProbe, (std::max)(Data.size() + 1U, Verdict.ClientHello.RequiredBytes));
                    return Verdict;
                }
            }
            else if (Data.size() >= TlsRecordHeaderSize && RawBytes[1] == 0x03U)
            {
                Verdict.Decision = FastDecision::FallbackToAsync;
                return Verdict;
            }
        }

        const auto Snapshot = ProbeSnapshot::FromBorrowed(Data);
        std::size_t NeedMoreCount = 0;
        std::size_t MinNeedBytes = 0;

        // 短包快速屏蔽：Data.size() 小于全部不透明候选最小长度时，单条位运算排除所有不透明候选。
        std::uint64_t InspectMask = ActiveMask;
        if (MinOpaqueBytes_ > 0U && Data.size() < MinOpaqueBytes_)
        {
            const auto SkippedOpaque = InspectMask & OpaqueSlotMask_;
            if (SkippedOpaque != 0U)
            {
                ++NeedMoreCount;
                MinNeedBytes = MinOpaqueBytes_;
                InspectMask &= ~OpaqueSlotMask_;
            }
        }

        std::uint64_t StructuralMask = 0;
        std::size_t StructuralCount = 0;
        while (InspectMask != 0U)
        {
            const auto Slot = static_cast<std::size_t>(std::countr_zero(InspectMask));
            InspectMask &= (InspectMask - 1U);
            const auto Flags = FlagsBySlot_[Slot];
            if ((Flags & FlagOpaque) != 0U && Data.size() < MinBytesBySlot_[Slot])
            {
                ++NeedMoreCount;
                const auto Needed = static_cast<std::size_t>(MinBytesBySlot_[Slot]);
                if (MinNeedBytes == 0U || Needed < MinNeedBytes)
                {
                    MinNeedBytes = Needed;
                }
                continue;
            }
            const auto& Spec = Specs[Slot];
            const auto State = Spec.Inspect(Snapshot);
            if (State == MatchState::Rejected)
            {
                continue;
            }
            if (State == MatchState::NeedMore)
            {
                ++NeedMoreCount;
                auto Boundary = static_cast<std::size_t>(MinBytesBySlot_[Slot]);
                if (Data.size() >= Boundary && Spec.NextBoundary)
                {
                    Boundary = Spec.NextBoundary(Snapshot);
                }
                if (Boundary <= Data.size())
                {
                    Boundary = Data.size() + 1U;
                }
                if (MinNeedBytes == 0U || Boundary < MinNeedBytes)
                {
                    MinNeedBytes = Boundary;
                }
                continue;
            }
            StructuralMask |= (std::uint64_t{1} << Slot);
            ++StructuralCount;
        }

        if (StructuralCount == 0U)
        {
            if (NeedMoreCount > 0U)
            {
                if (Data.size() >= MaxProbe)
                {
                    Verdict.Decision = FastDecision::BudgetExceeded;
                    return Verdict;
                }
                Verdict.Decision = FastDecision::NeedMore;
                Verdict.RequiredBytes = (std::min)(MaxProbe, (std::max)(Data.size() + 1U, MinNeedBytes));
                return Verdict;
            }
            Verdict.Decision = FastDecision::NoMatch;
            return Verdict;
        }

        if (Mode_ == RecognitionMode::Deterministic && StructuralCount != 1U)
        {
            Verdict.Decision = FastDecision::Ambiguous;
            return Verdict;
        }

        // 单候选零认证快路径：如 SOCKS5 / HTTP / 已按 SNI 唯一路由的 TLS 候选，直接返回！
        if (StructuralCount == 1U)
        {
            const auto Slot = static_cast<std::size_t>(std::countr_zero(StructuralMask));
            const auto Flags = FlagsBySlot_[Slot];
            const bool HasPrepare = (Flags & FlagHasPrepare) != 0U;
            const bool InspectSatisfies = (Flags & FlagInspectSatisfiesPrepare) != 0U;
            if (!HasPrepare || InspectSatisfies)
            {
                Verdict.Decision = FastDecision::Accepted;
                Verdict.Winner = OrderedIds_[Slot];
                return Verdict;
            }
        }

        StackAcceptedMeta Accepted[64];
        std::size_t AcceptedCount = 0;
        PreparedPayloadSlot Payloads[4];
        std::size_t PayloadCount = 0;
        bool PrepareNeedMore = false;
        std::size_t PrepareRequired = Data.size() + 1U;

        while (StructuralMask != 0U)
        {
            const auto Slot = static_cast<std::size_t>(std::countr_zero(StructuralMask));
            StructuralMask &= (StructuralMask - 1U);
            const auto Id = OrderedIds_[Slot];
            const auto Flags = FlagsBySlot_[Slot];
            const bool HasPrepare = (Flags & FlagHasPrepare) != 0U;
            const bool InspectSatisfies = (Flags & FlagInspectSatisfiesPrepare) != 0U;
            if (!HasPrepare || InspectSatisfies)
            {
                Accepted[AcceptedCount++] = StackAcceptedMeta{Id, PriorityBySlot_[Slot], Flags, -1};
                continue;
            }
            if ((Flags & FlagHasSyncPrepare) == 0U)
            {
                Verdict.Decision = FastDecision::FallbackToAsync;
                return Verdict;
            }
            const bool IsOpaque = (Flags & FlagOpaque) != 0U;
            if (IsOpaque)
            {
                if (Verdict.CryptoTrials >= MaxCrypto)
                {
                    Verdict.Decision = FastDecision::BudgetExceeded;
                    return Verdict;
                }
                ++Verdict.CryptoTrials;
            }
            PrepareContext Context;
            Context.Candidate = Id;
            Context.Snapshot = Snapshot;
            Context.Budget = ProfileRef.Budget();
            auto Prepared = Specs[Slot].SyncPrepare(Context);
            if (Prepared.NeedMore && !Prepared.Polluted)
            {
                if (IsOpaque && Verdict.CryptoTrials > 0U)
                {
                    --Verdict.CryptoTrials;
                }
                PrepareNeedMore = true;
                if (Prepared.RequiredBytes && *Prepared.RequiredBytes > PrepareRequired)
                {
                    PrepareRequired = *Prepared.RequiredBytes;
                }
                break;
            }
            if (Prepared.Polluted)
            {
                Verdict.Decision = FastDecision::FallbackToAsync;
                return Verdict;
            }
            if (Prepared.Status == RecognitionStatus::Accepted)
            {
                std::int8_t StateIndex = -1;
                if ((Prepared.PreparedState || Prepared.PreparedIngress) && PayloadCount < 4U)
                {
                    StateIndex = static_cast<std::int8_t>(PayloadCount);
                    Payloads[PayloadCount].PreparedState = std::move(Prepared.PreparedState);
                    Payloads[PayloadCount].PreparedIngress = std::move(Prepared.PreparedIngress);
                    ++PayloadCount;
                }
                Accepted[AcceptedCount++] = StackAcceptedMeta{Id, PriorityBySlot_[Slot], Flags, StateIndex};
            }
        }

        if (PrepareNeedMore)
        {
            if (Data.size() >= MaxProbe)
            {
                Verdict.Decision = FastDecision::BudgetExceeded;
                return Verdict;
            }
            Verdict.Decision = FastDecision::NeedMore;
            Verdict.RequiredBytes = (std::min)(MaxProbe, PrepareRequired);
            return Verdict;
        }

        if (AcceptedCount == 0U)
        {
            if (NeedMoreCount > 0U)
            {
                if (Data.size() >= MaxProbe)
                {
                    Verdict.Decision = FastDecision::BudgetExceeded;
                    return Verdict;
                }
                Verdict.Decision = FastDecision::NeedMore;
                Verdict.RequiredBytes = (std::min)(MaxProbe, (std::max)(Data.size() + 1U, MinNeedBytes));
                return Verdict;
            }
            Verdict.Decision = FastDecision::NoMatch;
            return Verdict;
        }

        bool Ambiguous = false;
        const auto* Winner = SelectWinnerStack(Accepted, AcceptedCount, Ambiguous);
        if (Ambiguous)
        {
            Verdict.Decision = FastDecision::Ambiguous;
            return Verdict;
        }
        if (Winner != nullptr)
        {
            Verdict.Decision = FastDecision::Accepted;
            Verdict.Winner = Winner->Id;
            if (Winner->StateIndex >= 0)
            {
                auto& Slot = Payloads[static_cast<std::size_t>(Winner->StateIndex)];
                Verdict.PreparedState = std::move(Slot.PreparedState);
                Verdict.PreparedIngress = std::move(Slot.PreparedIngress);
            }
            return Verdict;
        }
        Verdict.Decision = FastDecision::NoMatch;
        return Verdict;
    }

} // namespace Prism::Recognition
