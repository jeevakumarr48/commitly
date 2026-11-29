import { Suspense } from "react";
import { Loading } from "@/components/ui/states";
import { FindingsList } from "./list";

export default function Page() {
  return <Suspense fallback={<Loading />}><FindingsList /></Suspense>;
}
