import { Suspense } from "react";
import { Loading } from "@/components/ui/states";
import { FindingDetailView } from "./detail";

export default function Page() {
  return <Suspense fallback={<Loading />}><FindingDetailView /></Suspense>;
}
