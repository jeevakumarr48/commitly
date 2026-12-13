import { Suspense } from "react";
import { Loading } from "@/components/ui/states";
import { Compliance } from "./view";

export default function Page() {
  return <Suspense fallback={<Loading />}><Compliance /></Suspense>;
}
