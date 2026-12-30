/**
 * @file Writer.hpp
 * @brief XUDP 唯一完整回包 writer 与拥有值 completion。
 */
#pragma once

#include <Prism/Contracts/Io/Result.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Relay/Session.hpp>
#include <Prism/Protocols/Proxy/Vless/Packet/Xudp.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/container/static_vector.hpp>

#include <cstddef>
#include <deque>
#include <memory>
#include <span>
#include <vector>

namespace Prism::Vless::Xudp
{
    /** @brief 记录运行期间需要保留的失败。 */
    struct RunFailureState final
    {
        /** @brief 当前保留的失败；可重试失败可被后续失败替换。 */
        Prism::Fault::Failure First{};
        /**
         * @brief 保存失败，允许后续失败替换可重试失败。
         * @param Failure 待记录的失败；成功值不改变记录。
         */
        auto Record(Prism::Fault::Failure Failure) noexcept
            -> void;
    };

    /**
     * @brief 创建向共享状态记录任务失败的回调。
     * @param State 回调共享持有的失败状态。
     * @return 保存任务失败的回调。
     */
    [[nodiscard]] auto MakeRunFailureHandler(const std::shared_ptr<RunFailureState>& State)
        -> Prism::Lifecycle::TaskRegistry::FailureHandler;

    /** @brief 拥有一条待写回包及其载荷长度。 */
    struct WritePacket final
    {
        /** @brief 完整的帧字节。 */
        std::vector<std::byte> Wire;
        /** @brief 完整写入后计入的载荷字节数。 */
        std::size_t PayloadSize{0};
    };

    /** @brief 回包写入的载荷进度、帧进度和失败结果。 */
    using WriteResult = Prism::Contract::Io::PacketResult;

    /** @brief 串行写入拥有型 XUDP wire，并等待真实完成后交付 packet 结果。 */
    class Writer final : public std::enable_shared_from_this<Writer>
    {
        /** @brief 排队回包及其完成通知。 */
        struct Entry;

    public:
        /**
         * @brief 创建串行回包写入器。
         * @param Inbound 共享持有的入站载体。
         * @param Tasks 共享持有的写入任务域，不可为空。
         * @param Failure 共享持有的失败记录。
         */
        Writer(Prism::SharedIoTransport Inbound, std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks,
            std::shared_ptr<RunFailureState> Failure);

        /**
         * @brief 设置后续写入任务的身份。
         * @param Identity 任务身份。
         */
        auto BindIdentity(Prism::Lifecycle::TaskIdentity Identity)
            -> void;

        /**
         * @brief 设置或解除对根会话载体的借用。
         * @param Session 借用的载体会话；为空时解除借用。
         * @note 根会话负责保活；调用前后均无在途写。
         */
        auto BindBorrowed(Prism::Transport::RelaySession* Session) noexcept
            -> void;

        /**
         * @brief 串行写出一条拥有型回包。
         * @param Packet 移交的完整帧及载荷字节数。
         * @return 等待写入完成，返回完整载荷进度、实际帧字节和失败值。
         * @note 接纳后生产者取消不提前结束等待；关闭会取消排队写入。
         */
        [[nodiscard]] auto Send(WritePacket Packet)
            -> Net::awaitable<WriteResult>;

        /** @brief 封止新的直接写预约；已接纳的写仍需真实退栈。 */
        auto Seal() noexcept
            -> void;

        /**
         * @brief 获取直接写退栈屏障。
         * @return 与写入器共享所有权的屏障。
         */
        [[nodiscard]] auto DirectActivity() const noexcept
            -> std::shared_ptr<Prism::Lifecycle::DrainFence>;

        /** @brief 封止新写、结束排队项并请求取消和关闭底层载体。 */
        auto Close() noexcept
            -> void;

    private:
        /**
         * @brief 标记队列项完成并尝试交付结果。
         * @param Item 待完成的共享队列项。
         * @param Result 本次写入结果。
         */
        static auto Complete(const std::shared_ptr<Entry>& Item, WriteResult Result) noexcept
            -> void;

        /**
         * @brief 等待直接写入并处理排队回包。
         * @param Owner 共享持有的写入器。
         * @return 等待写入泵结束，失败时记录原因并请求关闭。
         */
        static auto Pump(std::shared_ptr<Writer> Owner)
            -> Net::awaitable<void>;

        /**
         * @brief 直接写出一个拥有型回包。
         * @param Owner 共享持有的写入器。
         * @param Packet 移交的帧和载荷字节数。
         * @return 等待写入结束，返回实际进度和失败。
         */
        [[nodiscard]] static auto WriteDirect(std::shared_ptr<Writer> Owner, WritePacket Packet)
            -> Net::awaitable<WriteResult>;

        /**
         * @brief 从排队项选择待写批次。
         * @return 选中多个帧时返回合并字节，否则返回空缓冲。
         */
        [[nodiscard]] auto SelectBatch()
            -> std::vector<std::byte>;

        /**
         * @brief 将写入进度分配给当前批次的帧。
         * @param Bytes 本次写入的帧字节数。
         * @param Failed 本次写入是否失败。
         * @param Closing 写入器是否已关闭。
         */
        auto AdvanceBatch(std::size_t Bytes, bool Failed, bool Closing) noexcept
            -> void;

        /**
         * @brief 将失败交给当前批次首项并取消其余项。
         * @param Failure 首项使用的失败原因。
         */
        auto FailBatch(Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 写出选中的回包批次。
         * @return 等待批次写入或失败处理结束。
         */
        auto WriteBatch()
            -> Net::awaitable<void>;

        /** @brief 启动受任务域跟踪的排队写入泵。 */
        auto StartPump()
            -> void;

        /**
         * @brief 通过借用会话写入一部分字节。
         * @param Buffer 借用的数据，须保持有效且不变至协程完成。
         * @return 等待写入结束，返回字节数和失败值。
         * @note 调用时须已绑定有效的借用会话。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /** @brief 共享持有的入站载体。 */
        Prism::SharedIoTransport Inbound_;
        /** @brief 可选的借用中继会话。 */
        Prism::Transport::RelaySession* Borrowed_{nullptr};
        /** @brief 跟踪排队写入泵的任务域。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks_;
        /** @brief 共享的失败记录。 */
        std::shared_ptr<RunFailureState> Failure_;
        /** @brief 直接写入的排空屏障。 */
        std::shared_ptr<Prism::Lifecycle::DrainFence> DirectWrites_;
        /** @brief 唤醒等待直接写入的排队泵。 */
        boost::asio::experimental::channel<void(boost::system::error_code)> DirectFinished_;
        /** @brief 后续写入任务使用的身份。 */
        Prism::Lifecycle::TaskIdentity Identity_;
        /** @brief 等待写入的回包。 */
        std::deque<std::shared_ptr<Entry>> Queue_;
        /** @brief 当前批次中的回包。 */
        boost::container::static_vector<std::shared_ptr<Entry>, 16U> Active_;
        /** @brief 是否已关闭写入器。 */
        bool Closed_{false};
        /** @brief 是否已有直接写或排队泵运行。 */
        bool Running_{false};
        /** @brief 是否有直接写入在途。 */
        bool DirectActive_{false};
        /** @brief 排队写入泵是否运行。 */
        bool PumpRunning_{false};
        /** @brief 排队泵是否等待直接写入结束。 */
        bool PumpWaitDirect_{false};
    };
} // namespace Prism::Vless::Xudp
