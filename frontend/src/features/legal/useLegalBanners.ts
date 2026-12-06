import { useQuery } from '@tanstack/react-query';

import { api } from '@/lib/api-client';
import type { LegalBanners } from '@/lib/types';

/**
 * The scan-page banners. Public text, so it loads with or without a session;
 * an error simply shows no banner, never a broken page.
 */
export function useLegalBanners() {
  return useQuery({
    queryKey: ['legal', 'banners'],
    queryFn: () => api.get<LegalBanners>('/public/legal/banners'),
    staleTime: 60_000,
    retry: false,
  });
}
