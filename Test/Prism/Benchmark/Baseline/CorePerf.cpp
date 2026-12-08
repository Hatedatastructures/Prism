/**
 * @file CorePerf.cpp
 * @brief 测量错误码、内存分配、固定文本追加、AEAD 加密和 QPACK 编解码。
 * @details 使用 Google Benchmark 运行。
 */

#include <Prism/Infra/Crypto/AeadContext.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Infra/Http/RequestFields.hpp>
#include <Prism/Infra/Http/ResponseFields.hpp>
#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Infra/Text/FixedText.hpp>
#include <Prism/Protocols/Http/V3/Qpack.hpp>

#include <benchmark/benchmark.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <memory_resource>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace
{

    /**
     * @brief 统计分配调用并委托给上游 PMR 资源。
     * @details 包装器不拥有上游资源。
     */
    class CountingResource final : public std::pmr::memory_resource
    {
    public:
        /**
         * @brief 创建借用上游资源的计数包装器。
         * @param upstream 上游资源，须在包装器使用期间保持有效。
         */
        explicit CountingResource(std::pmr::memory_resource* upstream) : Upstream_(upstream)
        {
        }

        /** @brief 发起的分配调用次数，包括上游抛出异常的调用。 */
        std::size_t Allocations{0};

    private:
        void* do_allocate(std::size_t Bytes, std::size_t Alignment) override
        {
            ++Allocations;
            return Upstream_->allocate(Bytes, Alignment);
        }

        void do_deallocate(void* Pointer, std::size_t Bytes, std::size_t Alignment) override
        {
            Upstream_->deallocate(Pointer, Bytes, Alignment);
        }

        [[nodiscard]] auto do_is_equal(const std::pmr::memory_resource& Other) const noexcept
            -> bool override
        {
            const auto* Resource = dynamic_cast<const CountingResource*>(&Other);
            return Resource && Resource->Upstream_ == Upstream_;
        }

        std::pmr::memory_resource* Upstream_;
    };

    // ── 1. fault 错误码检查 ──

    static void BM_FaultSucceeded(benchmark::State& State)
    {
        Prism::Fault::Code c = Prism::Fault::Code::Success;
        for (auto _ : State)
        {
            benchmark::DoNotOptimize(Prism::Fault::Succeeded(c));
        }
    }

    BENCHMARK(BM_FaultSucceeded);

    static void BM_FaultDescribe(benchmark::State& State)
    {
        const auto c = Prism::Fault::Code::Timeout;
        for (auto _ : State)
        {
            benchmark::DoNotOptimize(Prism::Fault::Describe(c));
        }
    }

    BENCHMARK(BM_FaultDescribe);

    // ── 2. PMR 内存分配 ──

    static void BM_MemoryResourceAlloc(benchmark::State& State)
    {
        CountingResource resource(Prism::Memory::CurrentResource());
        for (auto _ : State)
        {
            auto* p = resource.allocate(64, alignof(std::max_align_t));
            benchmark::DoNotOptimize(p);
            resource.deallocate(p, 64, alignof(std::max_align_t));
        }
        State.counters["allocations/op"] =
            static_cast<double>(resource.Allocations) / static_cast<double>(State.iterations());
    }

    BENCHMARK(BM_MemoryResourceAlloc);

    static void BM_MemoryStringAppend(benchmark::State& State)
    {
        auto mr = Prism::Memory::CurrentResource();
        for (auto _ : State)
        {
            Prism::Memory::String s(mr);
            s.append("hello");
            s.append("world");
            benchmark::DoNotOptimize(s.size());
        }
    }

    BENCHMARK(BM_MemoryStringAppend);

    auto BM_FixedTextAppend(benchmark::State& State)
        -> void
    {
        constexpr std::size_t Capacity = 256U;
        std::array<char, 4096U> Input{};
        for (std::size_t Index = 0; Index < Input.size(); ++Index)
        {
            Input[Index] = static_cast<char>('a' + (Index % 26U));
        }
        const std::string_view Value(Input.data(), static_cast<std::size_t>(State.range(0)));
        for (auto _ : State)
        {
            Prism::Text::FixedText<Capacity> Text;
            Text.Append(Value);
            benchmark::DoNotOptimize(Text);
        }
        const auto Written = static_cast<std::int64_t>(std::min(Value.size(), Capacity));
        State.SetBytesProcessed(State.iterations() * Written);
    }

    BENCHMARK(BM_FixedTextAppend)->Arg(4)->Arg(192)->Arg(4096);

    // ── 3. AEAD 加解密 ──

    static void BM_AeadSeal16KB(benchmark::State& State)
    {
        std::array<std::uint8_t, 16> key{};
        std::fill(key.begin(), key.end(), 0x42);
        Prism::Crypto::AeadContext ctx(Prism::Crypto::AeadCipher::Aes128Gcm, key);

        std::array<std::uint8_t, 16384> plain{};
        std::array<std::uint8_t, 32> seed{};
        std::fill(seed.begin(), seed.end(), 0x7);
        std::array<std::uint8_t, 16384 + 16> cipher{};
        // 运行时种子，防止编译期常量折叠
        for (std::size_t i = 0; i < plain.size(); ++i)
            plain[i] = static_cast<std::uint8_t>(seed[i % seed.size()] + i);

        std::size_t Total = 0;
        for (auto _ : State)
        {
            auto ec = ctx.Seal(cipher, plain);
            benchmark::DoNotOptimize(ec);
            Total += plain.size();
        }
        State.SetBytesProcessed(static_cast<std::int64_t>(Total));
    }

    BENCHMARK(BM_AeadSeal16KB);

    // ── 4. QPACK 编解码 ──

    static void BM_QpackEncodeAuth(benchmark::State& State)
    {
        std::array<std::uint8_t, 512> buf{};
        for (auto _ : State)
        {
            auto offset = Prism::Http3::Qpack::EncodePrefix(buf);
            offset += Prism::Http3::Qpack::EncodeLiteral(":Method", "POST",
                std::span<std::uint8_t>(buf.data() + offset, buf.size() - offset));
            offset += Prism::Http3::Qpack::EncodeLiteral(":Path", "/Auth",
                std::span<std::uint8_t>(buf.data() + offset, buf.size() - offset));
            offset += Prism::Http3::Qpack::EncodeLiteral("hysteria-Auth", "password123",
                std::span<std::uint8_t>(buf.data() + offset, buf.size() - offset));
            benchmark::DoNotOptimize(offset);
        }
    }

    BENCHMARK(BM_QpackEncodeAuth);

    static void BM_QpackDecodeAuth(benchmark::State& State)
    {
        auto mr = Prism::Memory::CurrentResource();
        std::array<std::uint8_t, 512> buf{};
        auto offset = Prism::Http3::Qpack::EncodePrefix(buf);
        offset += Prism::Http3::Qpack::EncodeLiteral(":Method", "POST",
            std::span<std::uint8_t>(buf.data() + offset, buf.size() - offset));
        offset += Prism::Http3::Qpack::EncodeLiteral("hysteria-Auth", "password123",
            std::span<std::uint8_t>(buf.data() + offset, buf.size() - offset));

        for (auto _ : State)
        {
            auto fields =
                Prism::Http3::Qpack::DecodeHeaderBlock(std::span<const std::uint8_t>(buf.data(), offset), mr);
            benchmark::DoNotOptimize(fields.size());
        }
    }

    BENCHMARK(BM_QpackDecodeAuth);

    static void BM_HttpReqFieldsParse(benchmark::State& State)
    {
        constexpr std::string_view Block{"Host: example.com:443\r\n"
                                         "User-Agent: prism-client/1.0\r\n"
                                         "Accept: */*\r\n"
                                         "Proxy-Connection: keep-alive\r\n"
                                         "Connection: keep-alive, upgrade\r\n"
                                         "Content-Type: application/json; charset=utf-8\r\n"
                                         "Transfer-Encoding: gzip, chunked\r\n"
                                         "X-Forwarded-For: 203.0.113.10\r\n"
                                         "Cache-Control: no-cache"};
        for (auto _ : State)
        {
            auto Parsed = Prism::Http11::HeaderFields::Parse(Block);
            benchmark::DoNotOptimize(Parsed);
        }
        State.SetBytesProcessed(State.iterations() * static_cast<std::int64_t>(Block.size()));
    }

    BENCHMARK(BM_HttpReqFieldsParse);

    static void BM_HttpRspFieldsParse(benchmark::State& State)
    {
        constexpr std::string_view Block{"Server: prism-edge/2.0\r\n"
                                         "Date: Sun, 06 Dec 2026 17:00:00 GMT\r\n"
                                         "Content-Type: application/octet-stream\r\n"
                                         "Transfer-Encoding: chunked\r\n"
                                         "Vary: Accept-Encoding\r\n"
                                         "X-Request-Id: 0123456789abcdef\r\n"
                                         "Cache-Control: private, no-store"};
        for (auto _ : State)
        {
            auto Parsed = Prism::Http11::ParseResponseHeaders(Block, false);
            benchmark::DoNotOptimize(Parsed);
        }
        State.SetBytesProcessed(State.iterations() * static_cast<std::int64_t>(Block.size()));
    }

    BENCHMARK(BM_HttpRspFieldsParse);

} // namespace

BENCHMARK_MAIN();
