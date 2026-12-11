import { Suspense } from "react";
import { PageSkeleton } from "@/components/shared/States";
import { TargetDetailsView } from "./target-details-view";

export default function Page({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  return (
    <Suspense fallback={<PageSkeleton />}>
      {params.then(({ id }) => (
        <TargetDetailsView id={id} />
      ))}
    </Suspense>
  );
}
