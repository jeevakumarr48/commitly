import { Suspense } from "react";
import { PullRequestsView } from "./view";

export default function Page() {
  return <Suspense fallback={null}><PullRequestsView /></Suspense>;
}
