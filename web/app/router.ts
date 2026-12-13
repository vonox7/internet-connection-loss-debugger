import { useEffect, useState } from "react";

/** The page from the URL: "/" = run list, "/runs/<id>" = a run. */
export type Route = { page: "list" } | { page: "run"; id: string };

function parse(path: string): Route {
  const m = /^\/runs\/([\w-]+)/.exec(path);
  return m ? { page: "run", id: m[1]! } : { page: "list" };
}

export function useRoute(): Route {
  const [route, setRoute] = useState(() => parse(location.pathname));
  useEffect(() => {
    const on = () => setRoute(parse(location.pathname));
    addEventListener("popstate", on);
    return () => removeEventListener("popstate", on);
  }, []);
  return route;
}

export function navigate(path: string): void {
  history.pushState(null, "", path);
  dispatchEvent(new PopStateEvent("popstate"));
}
