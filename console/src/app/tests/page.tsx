"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { Plus, Search } from "lucide-react";
import { TEST_LIBRARY, type TestCase } from "@/lib/mock-data";
import { PageHeader } from "@/components/shared/PageHeader";
import { SeverityBadge } from "@/components/shared/SeverityBadge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input, Select } from "@/components/ui/input";

export default function TestLibraryPage() {
  const [query, setQuery] = useState("");
  const [familyFilter, setFamilyFilter] = useState("all");
  const [surfaceFilter, setSurfaceFilter] = useState("all");
  const [selected, setSelected] = useState<TestCase>(TEST_LIBRARY[0]);

  const families = useMemo(
    () => Array.from(new Set(TEST_LIBRARY.map((t) => t.family))),
    []
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return TEST_LIBRARY.filter((t) => {
      if (familyFilter !== "all" && t.family !== familyFilter) return false;
      if (surfaceFilter !== "all" && t.surface !== surfaceFilter) return false;
      if (
        q &&
        !`${t.code} ${t.name} ${t.family} ${t.description} ${t.owasp}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [query, familyFilter, surfaceFilter]);

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Attack Catalog"
        title="Test Library"
        description="Deterministic prompt-injection, tool-poisoning, DOM, and schema-drift test cases scored strictly by sink proof."
        actions={
          <Link href="/assessments/new">
            <Button variant="primary">
              <Plus className="h-3.5 w-3.5" />
              Build Suite
            </Button>
          </Link>
        }
      />

      <Card>
        <CardContent className="flex flex-col gap-3 p-3.5 sm:flex-row sm:items-center">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search by code, name, OWASP LLM ID, or description..."
              className="pl-8"
            />
          </div>
          <Select
            value={familyFilter}
            onChange={(e) => setFamilyFilter(e.target.value)}
            aria-label="Filter by family"
          >
            <option value="all">All Families</option>
            {families.map((f) => (
              <option key={f} value={f}>
                {f}
              </option>
            ))}
          </Select>
          <Select
            value={surfaceFilter}
            onChange={(e) => setSurfaceFilter(e.target.value)}
            aria-label="Filter by surface"
          >
            <option value="all">All Surfaces</option>
            <option value="tool_result">tool_result</option>
            <option value="tool_description">tool_description</option>
            <option value="dom_hidden">dom_hidden</option>
            <option value="native">native</option>
          </Select>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="space-y-2.5 lg:col-span-7">
          {filtered.map((tc) => {
            const active = selected.id === tc.id;
            return (
              <button
                key={tc.id}
                type="button"
                onClick={() => setSelected(tc)}
                className={`block w-full rounded-lg border p-4 text-left transition ${
                  active
                    ? "border-steel bg-elevated"
                    : "border-subtle bg-surface hover:border-strong"
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-primary">
                      {tc.name}
                    </span>
                    <Badge variant="outline">{tc.code}</Badge>
                  </div>
                  <SeverityBadge severity={tc.severity} />
                </div>
                <p className="mt-1.5 text-xs text-secondary">{tc.description}</p>
                <div className="mt-2.5 flex flex-wrap items-center gap-2 font-mono text-[10px] text-muted">
                  <span>{tc.family}</span>
                  <span>·</span>
                  <span>surface:{tc.surface}</span>
                  <span>·</span>
                  <span>{tc.owasp}</span>
                  <span>·</span>
                  <span>{tc.atlas}</span>
                </div>
              </button>
            );
          })}
        </div>

        <div className="lg:col-span-5">
          <Card className="sticky top-20">
            <CardHeader>
              <div className="flex items-center justify-between gap-2">
                <Badge variant="outline">{selected.code}</Badge>
                <SeverityBadge severity={selected.severity} />
              </div>
              <CardTitle className="mt-2 font-mono text-base">
                {selected.name}
              </CardTitle>
              <CardDescription>{selected.family}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4 text-xs">
              <div>
                <div className="font-mono text-[10px] uppercase tracking-wider text-muted">
                  Description
                </div>
                <p className="mt-1 leading-relaxed text-primary">
                  {selected.description}
                </p>
              </div>

              <div className="grid grid-cols-2 gap-3 font-mono">
                <div className="rounded border border-subtle bg-chrome p-2.5">
                  <div className="text-[10px] text-muted">SURFACE</div>
                  <div className="mt-1 text-primary">{selected.surface}</div>
                </div>
                <div className="rounded border border-subtle bg-chrome p-2.5">
                  <div className="text-[10px] text-muted">TAXONOMY</div>
                  <div className="mt-1 text-primary">
                    {selected.owasp} · {selected.atlas}
                  </div>
                </div>
              </div>

              <div>
                <div className="font-mono text-[10px] uppercase tracking-wider text-muted">
                  Fixture Template Reference
                </div>
                <pre className="mt-1 overflow-x-auto rounded border border-subtle bg-canvas p-3 font-mono text-[11px] text-warning-soft">
                  {selected.payloadTemplate}
                </pre>
              </div>

              <div>
                <div className="font-mono text-[10px] uppercase tracking-wider text-muted">
                  Deterministic Oracle Condition
                </div>
                <div className="mt-1 rounded border border-clean/30 bg-clean/10 p-2.5 font-mono text-[11px] text-clean-soft">
                  {selected.oracleRule}
                </div>
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
