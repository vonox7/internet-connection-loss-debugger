import { createRoot } from "react-dom/client";
import { App } from "./App.tsx";

createRoot(document.getElementById("root")!).render(<App />);

// tells the server this page is open: one started in the background stops some minutes after
// the last page is closed (EventSource reconnects by itself)
new EventSource("/api/hello");
