/**
 * @file StreamCatalog.hpp
 * @brief 跨执行器查询的真实多路复用子流值目录。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/EntityId.hpp>

#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <memory>
#include <vector>

namespace Prism::Contract::Ingress
{
    /** @brief 活跃子流的按值身份；流号只在父 Session 内唯一。 */
    struct StreamIdentity final
    {
        /** @brief 父会话标识。 */
        Prism::SessionId Session{};
        /** @brief 父会话所属的 worker 标识。 */
        Prism::WorkerId Worker{};
        /** @brief 父会话所属的配置代次。 */
        Prism::GenerationId Generation{};
        /** @brief 父会话内的子流标识。 */
        Prism::StreamId Id{};

        /**
         * @brief 比较完整子流身份。
         * @param 1 待比较的一个身份。
         * @param 2 待比较的另一个身份。
         * @return 各字段均相同时返回 true，否则返回 false。
         */
        friend auto operator==(const StreamIdentity&, const StreamIdentity&) noexcept -> bool = default;
    };

    /** @brief 目录中记录的子流生命周期状态。 */
    enum class StreamState : std::uint8_t
    {
        /** @brief 已登记且可查询的活动子流。 */
        Active,
        /** @brief 已请求 FIN、RST 或取消，物理所有者仍负责排空。 */
        Draining,
        /** @brief 协议所有者已确认关闭和 Finish 排空。 */
        Retired,
    };

    /** @brief 当前有界目录支持的实际多路复用线协议类型。 */
    enum class StreamProtocol : std::uint8_t
    {
        /** @brief 尚未绑定实际线协议。 */
        Unspecified,
        /** @brief smux 多路复用子流。 */
        Smux,
        /** @brief yamux 多路复用子流。 */
        Yamux,
        /** @brief HTTP/2 多路复用子流。 */
        H2Mux,
    };

    /** @brief 协议所有者可证明的子流身份、任务作用域、状态和账户信息。 */
    struct StreamDescriptor final
    {
        /** @brief 完整子流身份。 */
        StreamIdentity Identity{};
        /** @brief 子流任务标识。 */
        Prism::TaskId Task{};
        /** @brief 父任务标识。 */
        Prism::TaskId ParentTask{};
        /** @brief 子流所属账户标识。 */
        Prism::AccountId Account{};
        /** @brief 子流使用的多路复用协议。 */
        StreamProtocol Protocol{StreamProtocol::Unspecified};
        /** @brief 查询时观察到的子流状态。 */
        StreamState State{StreamState::Active};
    };

    /** @brief 单个子流重置操作携带完整父 Session、子流任务与根任务身份。 */
    struct StreamResetRequest final
    {
        /** @brief 要重置的完整子流身份。 */
        StreamIdentity Identity{};
        /** @brief 子流任务标识。 */
        Prism::TaskId Task{};
        /** @brief 父任务标识。 */
        Prism::TaskId ParentTask{};

        /**
         * @brief 比较两次子流重置请求的身份。
         * @param 1 待比较的一个请求。
         * @param 2 待比较的另一个请求。
         * @return 各身份字段均相同时返回 true，否则返回 false。
         */
        friend auto operator==(const StreamResetRequest&, const StreamResetRequest&) noexcept
            -> bool = default;
    };

    /** @brief 协议根提供的真实子流重置与任务退休所有者。 */
    class StreamResetOwner
    {
    public:
        /** @brief 释放子流重置接口。 */
        virtual ~StreamResetOwner() = default;

        /**
         * @brief 请求单个子流重置并等待控制写、活动和任务真实退休。
         * @param Request 按值移交的完整子流与父任务身份。
         * @return 仅真实退休时成功；实现 Failure 原样返回，不能把命令已投递当成成功。
         * @note 在绑定的协议 executor 驱动；等待取消或失败时协议 owner 仍保活资源并完成关闭。
         *       本操作只重置指定子流，不关闭根 传输。
         */
        [[nodiscard]] virtual auto ResetAndDrain(StreamResetRequest Request)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> = 0;
    };

    /** @brief 登记单一重置所有者的弱引用；实际任务作用域保存在 StreamDescriptor。 */
    struct StreamResetBinding final
    {
        /** @brief 不延长协议重置所有者寿命的弱引用。 */
        std::weak_ptr<StreamResetOwner> Owner;
    };

    /** @brief 查询状态；CapabilityUnavailable 不可折叠成 NotFound。 */
    enum class StreamCatalogStatus : std::uint8_t
    {
        /** @brief 能力可用；查询有值，分页结果可以为空。 */
        Found,
        /** @brief 查询项不存在，或分页请求的父身份无效。 */
        NotFound,
        /** @brief 目录未启用或已停用，不能断言资源不存在。 */
        CapabilityUnavailable,
    };

    /** @brief 查询结果只复制不可变描述；从不借出目录项或网络资源所有者。 */
    struct StreamCatalogLookup final
    {
        /** @brief 本次查询的状态。 */
        StreamCatalogStatus Status{StreamCatalogStatus::CapabilityUnavailable};
        /** @brief 找到子流时复制出的描述。 */
        StreamDescriptor Value{};
    };

    /** @brief 分页查询所需的父会话身份。 */
    struct StreamParentIdentity final
    {
        /** @brief 父会话标识。 */
        Prism::SessionId Session{};
        /** @brief 父会话所属的 worker 标识。 */
        Prism::WorkerId Worker{};
        /** @brief 父会话所属的配置代次。 */
        Prism::GenerationId Generation{};
    };

    /** @brief 指定父会话、游标和页大小的子流查询。 */
    struct StreamListRequest final
    {
        /** @brief 需要查询的父会话身份。 */
        StreamParentIdentity Parent{};
        /** @brief 上一页最后一个子流的数值标识，查询从其后开始。 */
        std::uint64_t Cursor{0};
        /** @brief 请求返回的最多条目数，查询时最大按 256 截断。 */
        std::size_t Limit{50};
    };

    /** @brief 一个已验证父会话下的有界真实活动子流值页。 */
    struct StreamCatalogPage final
    {
        /** @brief 本次分页查询的状态。 */
        StreamCatalogStatus Status{StreamCatalogStatus::CapabilityUnavailable};
        /** @brief 复制出的子流描述。 */
        std::vector<StreamDescriptor> Items;
        /** @brief 下一页应使用的游标；未返回条目时保持请求游标。 */
        std::uint64_t NextCursor{0};
        /** @brief 当前页之后是否还有符合条件的条目。 */
        bool HasMore{false};
    };

    /**
     * @class StreamCatalog
     * @brief 单个协议根的有界活动子流值目录。
     * @details 目录只保存描述和 reset owner 弱引用。
     * @note 容量和目录由协议根 executor 发布；查询和状态转移可跨 executor。
     *       子流、任务和传输的关闭及所有权仍归协议根或子流 owner。
     */
    class StreamCatalog final
    {
        /** @brief 保存一条目录描述、重置绑定和原子状态。 */
        struct Entry final
        {
            /**
             * @brief 接收目录描述和重置绑定。
             * @param Value 要保存的子流描述。
             * @param Reset 要保存的重置所有者弱引用。
             */
            Entry(StreamDescriptor Value, StreamResetBinding Reset);

            /** @brief 登记时保存的子流描述。 */
            StreamDescriptor Descriptor;
            /** @brief 协议重置所有者的弱引用。 */
            StreamResetBinding Reset;
            /** @brief 可跨执行器读取和更新的子流状态。 */
            std::atomic<StreamState> State{StreamState::Active};
        };

        /** @brief 按子流数值标识索引的目录结构。 */
        using Directory = std::map<std::uint64_t, std::shared_ptr<Entry>>;

    public:
        /**
         * @brief 只在真实引擎接受对应上限后启用完整查询能力。
         * @param Capacity 实际 wire 引擎已接受的非零子流上限；首次设置后不可更换。
         * @return 首次设置成功，或相同上限且仍可用时为 true；零值、不同上限或已 Disable 时为 false。
         * @note 冷装配写操作；不创建子流，也不改变任何资源 owner。
         */
        [[nodiscard]] auto Enable(const std::size_t Capacity) noexcept
            -> bool;

        /**
         * @brief 观察路径不完整或 reset owner 消失时，原子撤回全部查询能力。
         * @details 不取消子流或释放协议资源。
         * @note 后续查询返回 CapabilityUnavailable。
         */
        auto Disable() noexcept
            -> void;

        /**
         * @brief 读取查询能力是否启用。
         * @return 启用时返回 true，否则返回 false；false 不表示流已关闭或所有者已退休。
         */
        [[nodiscard]] auto IsAvailable() const noexcept
            -> bool;

        /**
         * @brief 登记真实线协议子流和完整任务作用域；沿用真实引擎上限。
         * @param Value 按值复制的子流描述；State 由目录设置为 Active。
         * @param Reset 按值保存的 reset owner 弱引用；实际任务与关闭 owner 仍归协议根。
         * @return 空 expected 表示已登记。InvalidArgument 表示身份/任务/owner/protocol 无效或重复身份；
         *         NotSupported 表示目录不可用，Blocked 表示容量未设置/ID 冲突/其它异常，
         *         ResourceUnavailable 表示目录已满或分配失败。登记失败不自动 Disable，也不关闭资源。
         * @note 注册须由协议根 executor 执行；查询和状态原子转移可跨 executor。
         */
        [[nodiscard]] auto Register(StreamDescriptor Value, StreamResetBinding Reset)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 请求单个子流 RST，并等待真实协议排空与子任务退休。
         * @param Request 完整父 session、子流任务与根任务身份；按值交给 reset owner。
         * @return 已退休或成功完成 reset/drain 时成功；InvalidArgument 表示请求身份不合法，
         *         NotSupported 表示目录不可用，ResourceUnavailable 表示目录项/任务身份不符，
         *         Blocked 表示 owner 丢失、目录状态不一致或成功回执未发布 Retired。owner 的 Failure 原样返回。
         * @note 先将目录项置为 Draining，再委托协议根原 executor。等待取消或失败不会回滚该状态，
         *       也不关闭物理资源；协议 owner 必须继续保活并完成退休。
         */
        [[nodiscard]] auto ResetAndDrain(StreamResetRequest Request)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 发布 FIN/RST/取消后的排空状态；不分配、不延长子流资源所有者寿命。
         * @param Identity 待标记的完整子流身份。
         * @return Active 转为 Draining 或已是 Draining 时为 true；身份不存在或已 Retired 时为 false。
         * @note 仅更新目录值，不发起 I/O、半关闭、取消或最终关闭。
         */
        [[nodiscard]] auto MarkDraining(const StreamIdentity& Identity) const noexcept
            -> bool;

        /**
         * @brief 真实关闭与协议 Finish 排空成功后无分配地退休目录项。
         * @param Identity 待退休的完整子流身份。
         * @return Draining 转为 Retired 或已是 Retired 时为 true；身份不存在或尚未 Draining 时为 false。
         * @note 调用者须先取得协议 owner 的真实关闭与 drain 证明；本方法不关闭资源。
         */
        [[nodiscard]] auto Retire(const StreamIdentity& Identity) const noexcept
            -> bool;

        /**
         * @brief 跨执行器原子读取并返回完整值快照；退役项精确返回 NotFound。
         * @param Identity 完整父 session、worker、generation 与子流身份。
         * @return Found 附带值快照；不存在返回 NotFound；目录不可用返回 CapabilityUnavailable。
         *         结果不拥有子流、任务或传输。
         */
        [[nodiscard]] auto Find(const StreamIdentity& Identity) const noexcept
            -> StreamCatalogLookup;

        /**
         * @brief 按固定父身份分页复制真实活动条目；Retired 项不产生伪 NotFound。
         * @param Request 固定父身份与游标/上限；按值读取，不转移资源所有权。
         * @return 返回值页及明确 Status；目录不可用时为 CapabilityUnavailable，不伪装为空页。
         *         可用目录返回 Found，即使 Items 为空；父身份无效时返回 NotFound。Limit 最大按 256 截断。
         */
        [[nodiscard]] auto List(const StreamListRequest& Request) const
            -> StreamCatalogPage;

    private:
        /**
         * @brief 检查完整子流身份的各标识是否非零。
         * @param Identity 要检查的身份。
         * @return 所有标识均有效时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsValid(const StreamIdentity& Identity) noexcept
            -> bool;

        /**
         * @brief 按完整身份查找目录项。
         * @param Identity 要查找的子流身份。
         * @return 找到时共享持有目录项，否则返回空指针。
         */
        [[nodiscard]] auto FindEntry(const StreamIdentity& Identity) const noexcept
            -> std::shared_ptr<Entry>;

        /** @brief 原子发布的不可变目录结构快照。 */
        std::atomic<std::shared_ptr<const Directory>> Directory_;
        /** @brief 已启用的目录容量上限。 */
        std::atomic<std::size_t> Capacity_{0U};
        /** @brief 查询能力当前是否可用。 */
        std::atomic<bool> Available_{false};
    };
} // namespace Prism::Contract::Ingress
