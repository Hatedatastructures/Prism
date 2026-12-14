import { useQuery } from '@tanstack/react-query';
import type { AdminServices } from '../../App/AdminSvc';
import { ReadMonitorSample } from './Monitor';

/** 概览页负责轮询，外壳只订阅同一个结果，线程失败不影响进程读数。 */
export function useMonitor(Services: AdminServices, Enabled: boolean) {
    return useQuery({
        queryKey: ['operations', 'overview-monitor', Services.Mode],
        enabled: Enabled,
        queryFn: async () => {
            const Sample = await ReadMonitorSample(Services.Data);
            if (Sample.Resource.Error) throw Sample.Resource.Error;
            return Sample;
        },
        retry: false,
        staleTime: 0,
        refetchInterval: 5000,
        refetchIntervalInBackground: false,
        refetchOnWindowFocus: true,
    });
}
