import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import type { UseMutationResult, UseQueryResult } from '@tanstack/react-query';
import { useOutletContext, useSearchParams } from 'react-router';
import type { AdminServices } from '../App/AdminSvc';
import type {
    AdminDataSource,
    BootstrapSnapshot,
    CursorPage,
    PageRequest,
} from '../Services/DataSource';

/** @brief 查询缓存中实例身份的键前缀。 */
export const BootstrapIdentityQueryKey = ['operations', 'bootstrap-identity'] as const;

/**
 * @brief 从当前路由上下文取得管理服务。
 * @return 路由提供的管理数据源及模式。
 */
export function useAdminServices(): AdminServices {
    return useOutletContext<AdminServices>();
}

/**
 * @brief 订阅实例身份；真实模式下在前台定期刷新。
 * @return 实例身份查询的状态、数据和错误。
 */
export function useBootstrapIdentity(): UseQueryResult<BootstrapSnapshot, Error> {
    const Services = useAdminServices();
    return useQuery({
        queryKey: [...BootstrapIdentityQueryKey, Services.Mode],
        queryFn: () => Services.Data.GetBootstrap({ Fresh: true }),
        retry: false,
        staleTime: 1_000,
        refetchInterval: Services.Mode === 'live' ? 5_000 : false,
        refetchIntervalInBackground: false,
        refetchOnWindowFocus: true,
    });
}

/**
 * @brief 使用当前管理数据源创建缓存查询。
 * @tparam Value 查询结果类型。
 * @param Name 查询名称，用于缓存键。
 * @param Load 接收管理数据源并读取结果的函数。
 * @param Options 查询启用状态、缓存范围和新鲜期。
 * @return 查询状态、数据和错误；真实模式下在前台定期刷新。
 */
export function useAdminQuery<Value>(
    Name: string,
    Load: (Source: AdminDataSource) => Promise<Value>,
    Options: Readonly<{ Enabled?: boolean; Scope?: readonly unknown[]; StaleTime?: number }> = {},
): UseQueryResult<Value, Error> {
    const Services = useAdminServices();
    return useQuery({
        queryKey: ['operations', Name, ...(Options.Scope ?? [])],
        queryFn: () => Load(Services.Data),
        enabled: Options.Enabled ?? true,
        retry: false,
        staleTime: Options.StaleTime ?? 2_000,
        refetchInterval: Services.Mode === 'live' ? 5_000 : false,
        refetchIntervalInBackground: false,
        refetchOnWindowFocus: true,
    });
}

/**
 * @brief 使用游标分页读取管理资源并按路由条件筛选。
 * @tparam Page 分页结果类型。
 * @param Name 资源名称，用于缓存键及选择筛选条件。
 * @param Load 接收数据源和分页请求的读取函数。
 * @param Scope 附加到缓存键的资源身份。
 * @param Options 是否刷新及可选的筛选参数。
 * @return 无限分页查询状态和已读取的页面。
 */
export function useAdminInfiniteQuery<Page extends CursorPage<unknown>>(
    Name: string,
    Load: (Source: AdminDataSource, PageRequestValue: PageRequest) => Promise<Page>,
    Scope: readonly unknown[] = [],
    Options: Readonly<{ Enabled?: boolean; Refresh?: boolean; FilterParams?: URLSearchParams }> = {},
) {
    const Services = useAdminServices();
    const [RouteParams] = useSearchParams();
    const Params = Options.FilterParams ?? RouteParams;
    const FilteredCollection = [
        'accounts',
        'workers',
        'sessions',
        'groups',
        'ingresses',
        'protocols',
    ].includes(Name);
    const Filter = FilteredCollection
        ? {
              Query: Params.get('q') ?? '',
              State: Params.get('state') ?? '',
              WorkerId: Name === 'sessions' ? (Params.get('worker') ?? '') : '',
              AccountId: Name === 'sessions' ? (Params.get('account') ?? '') : '',
              ProcessId: Name === 'sessions' ? (Params.get('process') ?? '') : '',
              GenerationId: Name === 'sessions' ? (Params.get('generation') ?? '') : '',
              Protocol: Name === 'sessions' ? (Params.get('protocol') ?? '') : '',
              Sort: Params.get('sort') ?? '',
              GroupId: Name === 'accounts' ? (Params.get('group') ?? '') : '',
          }
        : {};
    return useInfiniteQuery({
        queryKey: ['operations', Name, ...Scope, Filter],
        enabled: Options.Enabled ?? true,
        initialPageParam: '0',
        queryFn: ({ pageParam }) => Load(Services.Data, { Cursor: pageParam, Limit: 50, ...Filter }),
        getNextPageParam: PageValue => (PageValue.HasMore ? PageValue.NextCursor : undefined),
        retry: false,
        staleTime: 2_000,
        refetchInterval: Services.Mode === 'live' && Options.Refresh !== false ? 5_000 : false,
        refetchIntervalInBackground: false,
        refetchOnWindowFocus: Options.Refresh !== false,
    });
}

/**
 * @brief 使用当前管理数据源执行操作，成功后使管理查询缓存失效。
 * @tparam Input 操作输入类型。
 * @tparam Value 操作结果类型。
 * @param Run 接收数据源和输入的操作函数。
 * @return 操作状态、结果和执行入口；失败时不自动重试。
 */
export function useAdminMutation<Input, Value>(
    Run: (Source: AdminDataSource, Input: Input) => Promise<Value>,
): UseMutationResult<Value, Error, Input> {
    const Services = useAdminServices();
    const QueryClient = useQueryClient();
    return useMutation({
        mutationFn: (InputValue: Input) => Run(Services.Data, InputValue),
        onSuccess: () => QueryClient.invalidateQueries({ queryKey: ['operations'] }),
        retry: false,
    });
}
