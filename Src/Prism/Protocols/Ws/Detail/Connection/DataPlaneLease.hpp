/**
 * @file DataPlaneLease.hpp
 * @brief WebSocket 连接的 TLS 同步数据面接管租约。
 * @details 租约按值持有数据面 unique_ptr 与 TlsStream 共享 owner；析构时先销毁
 *          数据面再向 engine 归还驱动权，顺序与 RelaySession 的 AttachedTlsByteStream 一致。
 * @note 接管只能在连接 executor（engine strand）的串行域内尝试；任何一步失败返回空租约，
 *       调用方静默回退既有异步路径。
 */
#pragma once

#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/Transmission.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <memory>
#include <utility>

namespace Prism::Ws::Detail
{

    /**
     * @class TlsDataPlaneLease
     * @brief TLS 同步数据面的连接级 owning 租约。
     * @details 销毁顺序固定为：数据面 owner 先销毁（释放叶 socket direct token），
     *          再归还 engine 驱动权；TlsStream 由共享 owner 保活到租约销毁之后。
     */
    class TlsDataPlaneLease final
    {
    public:
        TlsDataPlaneLease() = default;
        TlsDataPlaneLease(TlsDataPlaneLease &&) noexcept = default;
        auto operator=(TlsDataPlaneLease &&) noexcept -> TlsDataPlaneLease & = default;
        TlsDataPlaneLease(const TlsDataPlaneLease &) = delete;
        auto operator=(const TlsDataPlaneLease &) -> TlsDataPlaneLease & = delete;

        TlsDataPlaneLease(
            std::shared_ptr<Prism::Transport::TlsStream> Stream,
            std::unique_ptr<Prism::Transport::IByteStream> Plane) noexcept
            : Stream_(std::move(Stream)), Plane_(std::move(Plane))
        {
        }

        ~TlsDataPlaneLease()
        {
            Reset();
        }

        /** @brief 先销毁数据面再归还驱动权；重复调用幂等。 */
        auto Reset() noexcept -> void
        {
            Plane_.reset();
            if (Stream_)
            {
                Stream_->ReleaseDataPlane();
                Stream_.reset();
            }
        }

        [[nodiscard]] auto Plane() const noexcept -> Prism::Transport::IByteStream *
        {
            return Plane_.get();
        }

        [[nodiscard]] explicit operator bool() const noexcept
        {
            return Plane_ != nullptr;
        }

    private:
        std::shared_ptr<Prism::Transport::TlsStream> Stream_;
        std::unique_ptr<Prism::Transport::IByteStream> Plane_;
    };

    /**
     * @brief 在连接 executor 串行域内尝试接管 TLS 稳态密文 I/O。
     * @param Upstream 底层传输；必须是 TLS Encrypted 装饰层，否则返回空租约。
     * @details 沿 Encrypted 下层逐层寻找 Reliable 叶 socket（允许 Preview/Replay 等透明层），
     *          executor 不一致、链不透明、握手未完成或已有数据面 owner 时一律返回空租约，
     *          由调用方回退通用异步路径；本函数不抛出。
     */
    [[nodiscard]] inline auto TryAcquireTlsDataPlane(Prism::Transmission &Upstream) noexcept
        -> TlsDataPlaneLease
    {
        try
        {
            auto *Encrypted = dynamic_cast<Prism::Transport::Encrypted *>(&Upstream);
            if (!Encrypted)
            {
                return {};
            }
            Prism::Transport::Reliable *Leaf = nullptr;
            auto *Current = Encrypted->NextLayer();
            for (std::size_t Depth = 0; Current && Depth < 16; ++Depth)
            {
                if (auto *Candidate = dynamic_cast<Prism::Transport::Reliable *>(Current))
                {
                    Leaf = Candidate;
                    break;
                }
                Current = Current->NextLayer();
            }
            if (!Leaf)
            {
                return {};
            }
            const auto SharedLeaf =
                std::static_pointer_cast<Prism::Transport::Reliable>(Leaf->shared_from_this());
            auto &Stream = Encrypted->Stream();
            auto Plane = Stream.AcquireDataPlane(std::move(SharedLeaf), Stream.get_executor());
            if (!Plane)
            {
                return {};
            }
            return TlsDataPlaneLease{Encrypted->StreamOwner(), std::move(Plane)};
        }
        catch (...)
        {
            return {};
        }
    }

} // namespace Prism::Ws::Detail
