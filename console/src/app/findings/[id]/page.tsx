import { Suspense } from "react";
import { PageSkeleton } from "@/components/shared/States";
import { FindingDetailsView } from "./finding-details-view";

export default function Page({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  return (
    <Suspense fallback={<PageSkeleton />}>
      {params.then(({ id }) => (
        <FindingDetailsView id={id} />
      ))}
    </Suspense>
  );
}
