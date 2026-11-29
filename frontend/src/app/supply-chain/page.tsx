import { ComingSoon } from "@/components/coming-soon";

export default function Page() {
  return <ComingSoon title="Supply Chain Security" subtitle="SBOM, dependency inventory and known-vulnerability exposure." phase="Phase 4" items={["SBOM generation with Syft (SPDX / CycloneDX export)", "Dependency inventory with licenses when reported", "Dependency changes between scans", "Container image scanning with Trivy"]} />;
}
