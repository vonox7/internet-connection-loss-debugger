import { useEffect, useState } from "react";
import type { RunDetailsResponse } from "../schema/api.ts";

/** The tabs' data of a run, fetched again whenever the analysis it comes from is redone
 *  (`at`, from the meta). */
export function useDetails(id: string, at: number | undefined, wanted: boolean) {
  const [details, setDetails] = useState<RunDetailsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => setDetails(null), [id]);
  useEffect(() => {
    if (!wanted || at === undefined || details?.at === at) return;
    const ac = new AbortController();
    fetch(`/api/runs/${id}/details`, { signal: ac.signal })
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`${r.status} ${r.statusText}`))))
      .then((d: RunDetailsResponse | null) => {
        setDetails(d);
        setError(null);
      }, (e: Error) => ac.signal.aborted || setError(e.message));
    return () => ac.abort();
  }, [id, at, wanted]);
  return { details, error };
}
