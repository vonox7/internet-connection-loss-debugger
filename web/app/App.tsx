import { useRoute } from "./router.ts";
import { RunList } from "./RunList.tsx";
import { RunPage } from "./RunPage.tsx";

export function App() {
  const route = useRoute();
  return route.page === "run" ? <RunPage id={route.id} /> : <RunList />;
}
