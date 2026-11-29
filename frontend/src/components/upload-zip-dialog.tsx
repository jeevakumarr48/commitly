"use client";
import { useState } from "react";
import { toast } from "sonner";
import { Upload } from "lucide-react";
import { api, type Repository } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { Input, Label, Select } from "@/components/ui/input";

const MAX_MB = 50;

/** New ZIP repository, or (when repoId is set) a new version of an existing one. Both trigger a scan. */
export function UploadZipDialog({ repoId, onDone, label }: { repoId?: string; onDone: (r: Repository) => void; label?: string }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [name, setName] = useState("");
  const [crit, setCrit] = useState("medium");
  const [internet, setInternet] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) return toast.error("Choose a .zip file");
    if (!file.name.toLowerCase().endsWith(".zip")) return toast.error("Only .zip archives are accepted");
    if (file.size > MAX_MB * 1024 * 1024) return toast.error(`Archive exceeds ${MAX_MB} MB`);
    const fd = new FormData();
    fd.append("file", file);
    if (!repoId) {
      fd.append("name", name || file.name.replace(/\.zip$/i, "").replace(/[^\w.\- /]/g, "-"));
      fd.append("business_criticality", crit);
      fd.append("internet_facing", String(internet));
    }
    setBusy(true);
    try {
      const repo = await api<Repository>(repoId ? `/api/repositories/${repoId}/upload` : "/api/repositories/upload", { method: "POST", body: fd });
      toast.success(repoId ? "New version uploaded. Scan started." : `Uploaded ${repo.name}. Scan started.`);
      setOpen(false); setFile(null); setName("");
      onDone(repo);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Upload failed");
    } finally { setBusy(false); }
  };

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild><Button size="sm" variant={repoId ? "outline" : "secondary"}><Upload />{label ?? "Upload ZIP"}</Button></DialogTrigger>
      <DialogContent title={repoId ? "Upload a new version" : "Upload a ZIP archive"}
        description={`Max ${MAX_MB} MB. Extracted in an isolated workspace; nothing in the archive is executed.`}>
        <form onSubmit={submit} className="space-y-3">
          <div className="space-y-1"><Label>Archive</Label>
            <Input type="file" accept=".zip,application/zip" onChange={(e) => setFile(e.target.files?.[0] ?? null)} className="pt-1.5" /></div>
          {!repoId && <>
            <div className="space-y-1"><Label>Name</Label><Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Defaults to the file name" /></div>
            <div className="space-y-1"><Label>Business criticality</Label>
              <Select value={crit} onChange={(e) => setCrit(e.target.value)}>{["low", "medium", "high", "critical"].map((c) => <option key={c}>{c}</option>)}</Select></div>
            <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={internet} onChange={(e) => setInternet(e.target.checked)} />Internet-facing service</label>
          </>}
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="ghost" onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" disabled={busy}>{busy ? "Uploading…" : "Upload & scan"}</Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}
