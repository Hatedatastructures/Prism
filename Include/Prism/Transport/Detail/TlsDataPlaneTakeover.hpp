/**
 * @file TlsDataPlaneTakeover.hpp
 * @brief TLS 同步数据面接管的内部租约契约。
 * @details 租约持有数据面和 TLS owner；释放时先销毁数据面，再归还引擎驱动权。
 */
#pragma once

#include <Prism/Transport/IByteStream.hpp>

#include <memory>

namespace Prism
{
    class Transmission;
}

namespace Prism::Transport
{
    class TlsStream;
}

namespace Prism::Transport::Detail
{
    /** @brief 独占 TLS 稳态数据面的连接级租约。 */
    class TlsDataPlaneTakeover final
    {
    public:
        TlsDataPlaneTakeover() = default;
        TlsDataPlaneTakeover(TlsDataPlaneTakeover&&) noexcept = default;
        auto operator=(TlsDataPlaneTakeover&& Other) noexcept -> TlsDataPlaneTakeover&;
        TlsDataPlaneTakeover(const TlsDataPlaneTakeover&) = delete;
        auto operator=(const TlsDataPlaneTakeover&) -> TlsDataPlaneTakeover& = delete;

        TlsDataPlaneTakeover(std::shared_ptr<TlsStream> Stream, std::unique_ptr<IByteStream> Plane) noexcept;
        ~TlsDataPlaneTakeover();

        /** @brief 先销毁数据面，再归还引擎驱动权；重复调用幂等。 */
        auto Reset() noexcept -> void;

        [[nodiscard]] auto Plane() const noexcept -> IByteStream* { return Plane_.get(); }
        [[nodiscard]] explicit operator bool() const noexcept { return Plane_ != nullptr; }

    private:
        std::shared_ptr<TlsStream> Stream_;
        std::unique_ptr<IByteStream> Plane_;
    };

    /** @brief 在引擎串行域内尝试接管；前置条件不满足时返回空租约。 */
    [[nodiscard]] auto TryTakeoverTlsDataPlane(Transmission& Upstream) noexcept -> TlsDataPlaneTakeover;

    /** @brief 等待已返回的 TLS 完成回调真实退休；仍有在途 I/O 时返回 false。 */
    [[nodiscard]] auto AwaitTlsDataPlaneIdle(std::shared_ptr<Transmission> Upstream)
        -> boost::asio::awaitable<bool>;
}
