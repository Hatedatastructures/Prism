/**
 * @file Listener.hpp
 * @brief UDP 监听 socket 的接收、停止和排空生命周期。
 */
#pragma once

#include <Prism/Boundary/Datagram/Classifier.hpp>
#include <Prism/Contract/Services/Datagram/Egress.hpp>
#include <Prism/Contract/Services/Quic.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/system/error_code.hpp>

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>

namespace Prism::Boundary
{

    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;

    /** @brief 借用 Boundary UDP socket 的回包端口，不拥有 socket 关闭权。 */
    class DatagramSender final : public Prism::Contract::DatagramSender
    {
    public:
        /**
         * @brief 创建借用 socket 的回包端口。
         * @param Socket socket 共享指针；本对象只保存弱引用。
         */
        explicit DatagramSender(std::shared_ptr<Net::ip::udp::socket> Socket);

        /**
         * @brief 接管数据报并在 socket 执行域发送。
         * @param Packet 按值接收的数据报。
         * @return 等待发送结束后返回 socket 错误码；无错误时表示发送操作成功。
         * @details 发送期间临时保活 socket。
         */
        [[nodiscard]] auto Send(Prism::Contract::DatagramPacket Packet)
            -> Net::awaitable<boost::system::error_code> override;

        /**
         * @brief 不尝试直接访问共享 socket。
         * @param Packet 本次不使用的数据报。
         * @return 始终返回空值，调用方可改用 Send。
         */
        [[nodiscard]] auto TryDirect(Prism::Contract::DatagramPacket& Packet)
            -> std::optional<bool> override;

    private:
        /**
         * @brief 在 socket 执行域发送一个拥有型数据报。
         * @param Socket 发送期间持有的 socket。
         * @param Packet 按值接收的载荷和目标地址。
         * @return 等待发送结束后返回错误码；成功时为空，关闭或短写返回对应错误。
         */
        [[nodiscard]] static auto SendOnExecutor(std::shared_ptr<Net::ip::udp::socket> Socket,
                                                 Prism::Contract::DatagramPacket Packet)
            -> Net::awaitable<boost::system::error_code>;

        /** @brief 不拥有关闭权的 socket 弱引用。 */
        std::weak_ptr<Net::ip::udp::socket> Socket_;
    };

    /**
     * @brief 检查 UDP 入口接收错误是否可继续处理。
     * @param Error 接收操作的错误码。
     * @return 连接拒绝或重置时返回 true，其他错误返回 false。
     */
    [[nodiscard]] auto IsRecoverableReceiveError(const boost::system::error_code Error) noexcept
        -> bool;

    /** @brief UDP 监听启动结果的类别。 */
    enum class DatagramStartCode : std::uint8_t
    {
        /** @brief 已绑定并启动接收。 */
        Success,
        /** @brief 缺少分类器或处理回调。 */
        Invalid,
        /** @brief 监听已经启动。 */
        AlreadyStarted,
        /** @brief 打开、绑定或启动接收失败。 */
        BindFailed,
        /** @brief 已请求停止。 */
        Closed,
    };

    /** @brief UDP 监听启动结果。 */
    struct DatagramStartResult final
    {
        /** @brief 启动结果类别。 */
        DatagramStartCode Code{DatagramStartCode::Invalid};
        /** @brief 启动失败时的底层错误码。 */
        boost::system::error_code Error;

        /**
         * @brief 检查监听是否启动成功。
         * @return 结果类别为 Success 时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Succeeded() const noexcept
            -> bool
        {
            return Code == DatagramStartCode::Success;
        }
    };

    /** @brief UDP 监听接收排空结果。 */
    struct DatagramDrainResult final
    {
        /** @brief 接收处理结束且已尝试执行停止请求时为 true。 */
        bool Completed{false};
        /** @brief 排空返回时累计接收的数据报数。 */
        std::uint64_t PacketsReceived{0};
    };

    /** @brief UDP 监听的状态与计数快照。 */
    struct DatagramListenerHealth final
    {
        /** @brief 是否曾成功完成绑定。 */
        bool Bound{false};
        /** @brief 接收循环是否就绪。 */
        bool Ready{false};
        /** @brief 是否已请求停止接收或关闭 socket。 */
        bool Draining{false};
        /** @brief 累计接收的数据报数。 */
        std::uint64_t PacketsReceived{0};
        /** @brief 监听侧记录的拒绝数据报数。 */
        std::uint64_t PacketsRejected{0};
        /** @brief 最近记录的接收错误。 */
        boost::system::error_code LastError;

        /**
         * @brief 检查快照是否满足监听健康条件。
         * @return 已绑定、就绪、未停止且无错误时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Healthy() const noexcept
            -> bool
        {
            return Bound && Ready && !Draining && !LastError;
        }
    };

    /** @brief 管理一个 UDP socket 的接收、停止请求与排空。 */
    class DatagramListener final
    {
    public:
        /** @brief 仅在回调期间借用接收数据，回调不得保存视图或其引用。 */
        using PacketHandler = std::function<void(const BoundaryPacketView&)>;
        /** @brief 同步接纳有序前缀；抛出前不得接纳。余下包由 listener 按顺序重新分类。 */
        using BatchHandler = std::function<std::size_t(std::span<const BoundaryPacketView>)>;
        /** @brief 接收监听错误的回调。 */
        using ErrorHandler = std::function<void(boost::system::error_code)>;

        /** @brief 监听启动时接管的端点、分类器和回调。 */
        struct StartRequest final
        {
            /** @brief 要绑定的本地端点。 */
            boost::asio::ip::udp::endpoint Endpoint;
            /** @brief 必须提供的数据报分类器。 */
            std::shared_ptr<DatagramClassifier> Demux;
            /** @brief 必须提供的单包回调。 */
            PacketHandler Handler;
            /** @brief 可选的接收错误回调。 */
            ErrorHandler OnError;
            /** @brief 可选的批量回调。 */
            BatchHandler OnBatch;
        };

        /** @brief 监听停止方式。 */
        struct StopRequest final
        {
            /** @brief 为 true 时同时请求关闭 socket。 */
            bool CloseSocket{true};
        };

        /**
         * @brief 在指定执行域创建监听状态。
         * @param Executor 驱动 socket 和接收操作的执行器。
         */
        explicit DatagramListener(Net::any_io_executor Executor);

        /** @brief 请求停止接收并关闭 socket，不等待排空。 */
        ~DatagramListener() noexcept;

        /**
         * @brief 禁止复制 UDP 监听器。
         * @param 1 被禁止复制的监听器。
         */
        DatagramListener(const DatagramListener&) = delete;

        /**
         * @brief 禁止复制赋值 UDP 监听器。
         * @param 1 被禁止复制的监听器。
         * @return 此操作已禁用。
         */
        auto operator=(const DatagramListener&)
            -> DatagramListener& = delete;

        /**
         * @brief 在 socket 执行域绑定并启动接收。
         * @param Request 按值接收的监听配置和回调。
         * @return 等待后返回启动状态和可能的底层错误。
         */
        [[nodiscard]] auto Start(StartRequest Request)
            -> Net::awaitable<DatagramStartResult>;

        /**
         * @brief 从任意线程请求停止接收。
         * @param Request 指定是否同时请求关闭 socket。
         * @details 可将停止接收升级为关闭 socket。
         * @note 取消和关闭在 socket 执行域尝试；本方法不等待完成。
         */
        auto Stop(StopRequest Request) noexcept
            -> void;

        /**
         * @brief 等待接收处理结束并尝试执行已请求的停止操作。
         * @return 等待后返回完成状态和累计接收数；等待出错时完成状态为 false。
         * @note 完成状态不证明 socket 的取消或关闭成功。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<DatagramDrainResult>;

        /**
         * @brief 查询绑定的本地端点。
         * @return 未绑定或已请求关闭 socket 时返回默认端点，否则返回绑定端点。
         */
        [[nodiscard]] auto LocalEndpoint() const
            -> boost::asio::ip::udp::endpoint;

        /**
         * @brief 获取共享的 socket 句柄。
         * @return 保活监听状态的 socket 别名；关闭职责仍由监听器持有。
         */
        [[nodiscard]] auto SharedSocket() const
            -> std::shared_ptr<Net::ip::udp::socket>;

        /**
         * @brief 返回拥有 Boundary socket state 的服务端 UDP sender 句柄。
         * @return 保活监听状态的共享发送端句柄。
         */
        [[nodiscard]] auto SharedSender() const
            -> std::shared_ptr<Prism::Contract::QuicDatagramSender>;

        /**
         * @brief 读取监听绑定、就绪、停止状态及接收统计。
         * @return 包含最近接收错误的监听状态快照。
         * @note 调用方须与监听执行域上的错误更新保持同步，或在更新停止后读取。
         */
        [[nodiscard]] auto Health() const noexcept
            -> DatagramListenerHealth;

        /**
         * @brief 仅借用原子就绪事实，允许管理 executor 查询，不触碰 socket 或错误对象。
         * @return 就绪且未请求停止时为 true，否则为 false。
         */
        [[nodiscard]] auto IsReady() const noexcept
            -> bool;

        /**
         * @brief 查询监听是否曾成功绑定。
         * @return 曾绑定时返回 true，否则返回 false；该值不随停止重置。
         */
        [[nodiscard]] auto IsBound() const noexcept
            -> bool;

    private:
        /** @brief 持有 socket、接收窗口、停止阶段和计数。 */
        struct State;

        /**
         * @brief 在监听执行域绑定 socket 并启动接收。
         * @param StateValue 启动期间持有的监听状态。
         * @param Request 按值接收的端点、分类器和回调。
         * @return 等待结束后返回启动类别和可能的底层错误。
         */
        [[nodiscard]] static auto StartOnExecutor(std::shared_ptr<State> StateValue, StartRequest Request)
            -> Net::awaitable<DatagramStartResult>;

        /**
         * @brief 在监听执行域尝试停止并等待接收处理结束。
         * @param StateValue 等待期间持有的监听状态。
         * @return 等待后返回完成状态和累计接收数；完成不证明取消或关闭成功。
         */
        [[nodiscard]] static auto DrainOnExecutor(std::shared_ptr<State> StateValue)
            -> Net::awaitable<DatagramDrainResult>;

        /**
         * @brief 累计拒绝的数据报并报告接收错误。
         * @param StateValue 调用期间借用的非空监听状态。
         * @param Error 要记录和报告的错误码。
         */
        static auto ReportPacketError(const std::shared_ptr<State>& StateValue,
                                      const boost::system::error_code Error) noexcept
            -> void;

        /** @brief 共享持有的 socket 与监听生命周期状态。 */
        std::shared_ptr<State> State_;
    };

} // namespace Prism::Boundary
