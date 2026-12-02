import "@fontsource/barlow/400.css";
import "@fontsource/barlow/500.css";
import "@fontsource/barlow/600.css";
import "@fontsource/jetbrains-mono/400.css";
import "@fontsource/jetbrains-mono/500.css";
import { MutationCache, QueryCache, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App.tsx";
import { ApiError } from "./api/client";
import "./index.css";

// A 401 anywhere means the session is gone (expired, or the API restarted: sessions live in
// memory). Re-check it, so the app shows the sign-in screen instead of "Not authenticated"
// in every panel.
const onAuthLost = (error: unknown) => {
  if (error instanceof ApiError && error.status === 401) {
    void queryClient.invalidateQueries({ queryKey: ["session"] });
  }
};
// The session query's own 401 is the signed-out state itself: re-checking it would loop.
const onQueryError = (error: unknown, query: { queryKey: readonly unknown[] }) => {
  if (query.queryKey[0] !== "session") onAuthLost(error);
};

const queryClient: QueryClient = new QueryClient({
  queryCache: new QueryCache({ onError: onQueryError }),
  mutationCache: new MutationCache({ onError: onAuthLost }),
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      // A 4xx will not fix itself; retry only network and server failures.
      retry: (count, error) =>
        count < 2 && !(error instanceof ApiError && error.status >= 400 && error.status < 500),
    },
  },
});

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <App />
    </QueryClientProvider>
  </StrictMode>,
);
