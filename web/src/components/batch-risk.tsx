import {useEffect, useRef, useState} from 'react';
import {z} from 'zod';
import {APIError} from '../lib/api';
import {RiskDialog} from './batch-risk-dialog';

const reviewSchema = z.object({
  confirmation: z.string().min(1),
  expires_at: z.string().datetime(),
  domains: z.array(z.object({
    domain_id: z.string(), domain: z.string(), reasons: z.array(z.string()),
    groups: z.array(z.object({
      name: z.string(), type: z.string(), line: z.string(), operation: z.string(),
    })).min(1),
  })).min(1),
});
export type Review = z.infer<typeof reviewSchema>;
// Only an explicit review can repeat the original request. A changed snapshot
// or expired confirmation is reported to the caller, never retried in a loop.
export function useBatchRisk(domainLabels?: ReadonlyMap<string, string>) {
  const [review, setReview] = useState<Review>();
  const resolve = useRef<((approved: boolean) => void) | undefined>(undefined);
  const mounted = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      resolve.current?.(false);
      resolve.current = undefined;
    };
  }, []);
  function finish(approved: boolean) {
    resolve.current?.(approved);
    resolve.current = undefined;
    setReview(undefined);
  }
  async function confirmRisk<T>(send: (confirmation?: string) => Promise<T>): Promise<T> {
    try {
      return await send();
    } catch (error) {
      if (!(error instanceof APIError) || error.status !== 422 || error.code !== 'batch_risk_confirmation_required') throw error;
      const parsed = reviewSchema.safeParse(error.batchRisk);
      if (!parsed.success || !mounted.current || resolve.current) throw error;
      const challenge = parsed.data;
      const approved = await new Promise<boolean>(complete => {
        resolve.current = complete;
        setReview(challenge);
      });
      if (!approved || !mounted.current) throw new Error('已取消高风险批次', {cause: error});
      if (Date.parse(challenge.expires_at) <= Date.now()) throw new Error('确认已过期，请重新提交', {cause: error});
      return send(challenge.confirmation);
    }
  }
  return {confirmRisk, riskDialog: review && <RiskDialog review={review} finish={finish} domainLabels={domainLabels}/>};
}
