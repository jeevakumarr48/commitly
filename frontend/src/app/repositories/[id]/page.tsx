import { Suspense } from "react";
import { Loading } from "@/components/ui/states";
import { RepositoryDetail } from "./detail";

export default function Page() {
  return <Suspense fallback={<Loading />}><RepositoryDetail /></Suspense>;
}
