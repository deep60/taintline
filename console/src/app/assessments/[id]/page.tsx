import { Suspense } from "react";
import { PageSkeleton } from "@/components/shared/States";
import { AssessmentDetailsView } from "./assessment-details-view";

export default function Page({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  return (
    <Suspense fallback={<PageSkeleton />}>
      {params.then(({ id }) => (
        <AssessmentDetailsView id={id} />
      ))}
    </Suspense>
  );
}
