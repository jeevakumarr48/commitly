import { Suspense } from "react";
import { Loading } from "@/components/ui/states";
import { SupplyChain } from "./view";

export default function Page() {
  return <Suspense fallback={<Loading />}><SupplyChain /></Suspense>;
}
