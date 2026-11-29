"use client";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { toast } from "sonner";
import { Plus } from "lucide-react";
import { api, type Repository } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { Input, Label, Select } from "@/components/ui/input";

const schema = z.object({
  name: z.string().min(1).max(200).regex(/^[\w.\- /]+$/, "Letters, numbers, . _ - / and spaces only"),
  url: z.string().regex(/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/?$/, "Use https://github.com/<owner>/<repo>"),
  default_branch: z.string().min(1).max(100).regex(/^[\w.\-/]+$/),
  business_criticality: z.enum(["low", "medium", "high", "critical"]),
  internet_facing: z.boolean(),
});
type Form = z.infer<typeof schema>;

export function AddRepoDialog({ onCreated }: { onCreated: () => void }) {
  const [open, setOpen] = useState(false);
  const { register, handleSubmit, reset, formState: { errors, isSubmitting } } = useForm<Form>({
    resolver: zodResolver(schema),
    defaultValues: { name: "", url: "", default_branch: "main", business_criticality: "medium", internet_facing: false },
  });

  const onSubmit = async (v: Form) => {
    try {
      const repo = await api<Repository>("/api/repositories", { method: "POST", body: JSON.stringify({ ...v, source_type: "github" }) });
      toast.success(`Registered ${repo.name}`);
      reset(); setOpen(false); onCreated();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to register repository");
    }
  };

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild><Button size="sm"><Plus />Register GitHub repo</Button></DialogTrigger>
      <DialogContent title="Register a GitHub repository" description="Public repositories are cloned shallowly at scan time. Requires git on the SentinelForge host.">
        <form onSubmit={handleSubmit(onSubmit)} className="space-y-3">
          <div className="space-y-1"><Label>Name</Label><Input {...register("name")} placeholder="payments-api" />
            {errors.name && <p className="text-xs text-sev-critical">{errors.name.message}</p>}</div>
          <div className="space-y-1"><Label>GitHub URL</Label><Input {...register("url")} placeholder="https://github.com/owner/repo" />
            {errors.url && <p className="text-xs text-sev-critical">{errors.url.message}</p>}</div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1"><Label>Default branch</Label><Input {...register("default_branch")} /></div>
            <div className="space-y-1"><Label>Business criticality</Label>
              <Select {...register("business_criticality")}>{["low", "medium", "high", "critical"].map((c) => <option key={c}>{c}</option>)}</Select></div>
          </div>
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" {...register("internet_facing")} />Internet-facing service</label>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="ghost" onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" disabled={isSubmitting}>{isSubmitting ? "Registering…" : "Register"}</Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}
