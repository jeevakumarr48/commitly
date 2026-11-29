import { ComingSoon } from "@/components/coming-soon";

export default function Page() {
  return <ComingSoon title="Pull Request Security" subtitle="Security gates on pull requests via GitHub webhook." phase="post-MVP (GitHub repositories can already be registered and scanned on demand)" items={["GitHub webhook receiver with signature verification", "Scan on push / pull request events", "Policy decision per pull request"]} />;
}
